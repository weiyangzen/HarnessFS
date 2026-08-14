#include <harnessfs/store/index/index.hpp>

#include <algorithm>
#include <array>
#include <cerrno>
#include <cstddef>
#include <cstdint>
#include <cstring>
#include <filesystem>
#include <limits>
#include <memory>
#include <span>
#include <string>
#include <system_error>
#include <unordered_map>
#include <unordered_set>
#include <utility>
#include <vector>

#include <fcntl.h>
#include <sys/stat.h>
#include <sys/types.h>
#include <unistd.h>

namespace harnessfs::store::index {
namespace {

using Byte = segment::Byte;
constexpr std::array<Byte, 4> kCheckpointMagic{'H', 'F', 'I', 'C'};
constexpr std::array<Byte, 4> kWalMagic{'H', 'F', 'I', 'W'};
constexpr std::uint16_t kVersion = 1;
constexpr std::size_t kHeaderSize = 64;
constexpr std::size_t kWalEntrySize = 56;
constexpr std::size_t kCheckpointEntrySize = 64;
constexpr std::size_t kChecksumOffset = 60;
constexpr std::uint32_t kCommitSegment = 1;
constexpr std::uint32_t kForgetSegment = 2;

class FileDescriptor {
 public:
  FileDescriptor() = default;
  explicit FileDescriptor(int descriptor) : descriptor_(descriptor) {}
  ~FileDescriptor() { if (descriptor_ >= 0) ::close(descriptor_); }
  FileDescriptor(FileDescriptor&& other) noexcept
      : descriptor_(std::exchange(other.descriptor_, -1)) {}
  FileDescriptor& operator=(FileDescriptor&& other) noexcept {
    if (this != &other) {
      if (descriptor_ >= 0) ::close(descriptor_);
      descriptor_ = std::exchange(other.descriptor_, -1);
    }
    return *this;
  }
  FileDescriptor(const FileDescriptor&) = delete;
  FileDescriptor& operator=(const FileDescriptor&) = delete;
  [[nodiscard]] int get() const noexcept { return descriptor_; }
  [[nodiscard]] explicit operator bool() const noexcept { return descriptor_ >= 0; }

 private:
  int descriptor_{-1};
};

struct IdHash {
  std::size_t operator()(const segment::RecordId& id) const noexcept {
    std::size_t hash = 1469598103934665603ULL;
    for (Byte value : id) {
      hash ^= value;
      hash *= 1099511628211ULL;
    }
    return hash;
  }
};

void put_u16(std::span<Byte> output, std::size_t offset, std::uint16_t value) {
  output[offset] = static_cast<Byte>(value);
  output[offset + 1] = static_cast<Byte>(value >> 8U);
}
void put_u32(std::span<Byte> output, std::size_t offset, std::uint32_t value) {
  for (unsigned shift = 0; shift != 32; shift += 8) {
    output[offset++] = static_cast<Byte>(value >> shift);
  }
}
void put_u64(std::span<Byte> output, std::size_t offset, std::uint64_t value) {
  for (unsigned shift = 0; shift != 64; shift += 8) {
    output[offset++] = static_cast<Byte>(value >> shift);
  }
}
std::uint16_t get_u16(std::span<const Byte> input, std::size_t offset) {
  return static_cast<std::uint16_t>(input[offset]) |
         static_cast<std::uint16_t>(input[offset + 1]) << 8U;
}
std::uint32_t get_u32(std::span<const Byte> input, std::size_t offset) {
  std::uint32_t value = 0;
  for (unsigned shift = 0; shift != 32; shift += 8) {
    value |= static_cast<std::uint32_t>(input[offset++]) << shift;
  }
  return value;
}
std::uint64_t get_u64(std::span<const Byte> input, std::size_t offset) {
  std::uint64_t value = 0;
  for (unsigned shift = 0; shift != 64; shift += 8) {
    value |= static_cast<std::uint64_t>(input[offset++]) << shift;
  }
  return value;
}
std::uint32_t crc32c(std::span<const Byte> input) noexcept {
  std::uint32_t crc = 0xffff'ffffU;
  for (Byte value : input) {
    crc ^= value;
    for (unsigned bit = 0; bit != 8; ++bit) {
      const std::uint32_t mask = 0U - (crc & 1U);
      crc = (crc >> 1U) ^ (0x82f6'3b78U & mask);
    }
  }
  return ~crc;
}
bool read_exact(int descriptor, std::span<Byte> output, std::uint64_t offset) {
  std::size_t done = 0;
  while (done != output.size()) {
    const auto result = ::pread(descriptor, output.data() + done,
                                output.size() - done,
                                static_cast<off_t>(offset + done));
    if (result < 0 && errno == EINTR) continue;
    if (result <= 0) return false;
    done += static_cast<std::size_t>(result);
  }
  return true;
}
bool write_exact(int descriptor, std::span<const Byte> input,
                 std::uint64_t offset) {
  std::size_t done = 0;
  while (done != input.size()) {
    const auto result = ::pwrite(descriptor, input.data() + done,
                                 input.size() - done,
                                 static_cast<off_t>(offset + done));
    if (result < 0 && errno == EINTR) continue;
    if (result <= 0) return false;
    done += static_cast<std::size_t>(result);
  }
  return true;
}
bool zero_id(const segment::RecordId& id) {
  return std::all_of(id.begin(), id.end(), [](Byte value) { return value == 0; });
}
bool valid_record(const segment::RecordLocator& record) {
  if (zero_id(record.id) || record.payload_length == 0 ||
      record.payload_length > segment::kMaximumRecordSize ||
      record.header_offset < segment::kSegmentHeaderSize ||
      record.header_offset >
          segment::kMaximumSegmentSize - segment::kRecordHeaderSize ||
      record.payload_offset != record.header_offset + segment::kRecordHeaderSize) {
    return false;
  }
  return record.payload_offset <= segment::kMaximumSegmentSize -
                                      segment::kRecordFooterSize -
                                      record.payload_length;
}
std::array<Byte, kWalEntrySize> encode_wal_entry(
    const segment::RecordLocator& record) {
  std::array<Byte, kWalEntrySize> output{};
  std::copy(record.id.begin(), record.id.end(), output.begin());
  put_u64(output, 32, record.header_offset);
  put_u64(output, 40, record.payload_offset);
  put_u32(output, 48, record.payload_length);
  put_u32(output, 52, record.sequence);
  return output;
}
segment::RecordLocator decode_wal_entry(std::span<const Byte> input) {
  segment::RecordLocator record;
  std::copy_n(input.begin(), record.id.size(), record.id.begin());
  record.header_offset = get_u64(input, 32);
  record.payload_offset = get_u64(input, 40);
  record.payload_length = get_u32(input, 48);
  record.sequence = get_u32(input, 52);
  return record;
}

}  // namespace

struct DurableIndex::Impl {
  std::filesystem::path directory;
  IndexLimits limits;
  FileDescriptor wal;
  std::unordered_map<segment::RecordId, Location, IdHash> entries;
  std::unordered_set<std::uint64_t> segments;
  std::uint64_t generation{};
  OpenInfo info;
  bool wal_healthy{true};

  [[nodiscard]] Status fail(IndexErrc code, int system_error = 0,
                            std::uint64_t offset = 0) const {
    return {{code, system_error, offset}};
  }

  void apply_commit(std::uint64_t segment_id,
                    std::span<const segment::RecordLocator> records) {
    segments.insert(segment_id);
    for (const auto& record : records) {
      auto found = entries.find(record.id);
      if (found == entries.end() || found->second.segment_id < segment_id) {
        entries[record.id] = {segment_id, record};
      }
    }
  }

  void apply_forget(std::uint64_t segment_id) {
    segments.erase(segment_id);
    for (auto iterator = entries.begin(); iterator != entries.end();) {
      if (iterator->second.segment_id == segment_id) {
        iterator = entries.erase(iterator);
      } else {
        ++iterator;
      }
    }
  }

  [[nodiscard]] Status append_transaction(
      std::uint32_t operation, std::uint64_t segment_id,
      std::span<const segment::RecordLocator> records) {
    if (!wal_healthy) return fail(IndexErrc::io_error, EIO);
    if (generation == std::numeric_limits<std::uint64_t>::max()) {
      return fail(IndexErrc::resource_limit);
    }
    std::vector<Byte> payload(records.size() * kWalEntrySize);
    for (std::size_t index = 0; index != records.size(); ++index) {
      const auto encoded = encode_wal_entry(records[index]);
      std::copy(encoded.begin(), encoded.end(),
                payload.begin() + static_cast<std::ptrdiff_t>(index * kWalEntrySize));
    }
    std::array<Byte, kHeaderSize> header{};
    std::copy(kWalMagic.begin(), kWalMagic.end(), header.begin());
    put_u16(header, 4, kVersion);
    put_u16(header, 6, kHeaderSize);
    put_u64(header, 8, generation + 1);
    put_u32(header, 16, operation);
    put_u32(header, 20, static_cast<std::uint32_t>(records.size()));
    put_u64(header, 24, segment_id);
    put_u64(header, 32, payload.size());
    put_u32(header, 40, crc32c(payload));
    put_u32(header, kChecksumOffset,
            crc32c(std::span<const Byte>(header).first(kChecksumOffset)));

    struct stat metadata {};
    if (::fstat(wal.get(), &metadata) != 0) return fail(IndexErrc::io_error, errno);
    const auto offset = static_cast<std::uint64_t>(metadata.st_size);
    if (!write_exact(wal.get(), header, offset) ||
        !write_exact(wal.get(), payload, offset + header.size()) ||
        ::fdatasync(wal.get()) != 0) {
      wal_healthy = false;
      return fail(IndexErrc::io_error, errno, offset);
    }
    ++generation;
    return {};
  }

  [[nodiscard]] Status validate_commit(
      std::uint64_t segment_id,
      std::span<const segment::RecordLocator> records) const {
    if (segment_id == 0 || records.empty()) return fail(IndexErrc::invalid_argument);
    if (segments.contains(segment_id)) return fail(IndexErrc::already_indexed);
    if (records.size() > limits.maximum_entries ||
        records.size() > std::numeric_limits<std::uint32_t>::max() ||
        records.size() > limits.maximum_wal_transaction_bytes / kWalEntrySize ||
        segments.size() >= limits.maximum_segments) {
      return fail(IndexErrc::resource_limit);
    }
    std::unordered_set<segment::RecordId, IdHash> ids;
    std::unordered_set<std::uint32_t> sequences;
    ids.reserve(records.size());
    sequences.reserve(records.size());
    for (const auto& record : records) {
      if (!valid_record(record) || !ids.insert(record.id).second ||
          !sequences.insert(record.sequence).second) {
        return fail(IndexErrc::invalid_argument);
      }
    }
    std::size_t new_entries = 0;
    for (const auto& id : ids) {
      if (!entries.contains(id)) ++new_entries;
    }
    if (new_entries > limits.maximum_entries - entries.size()) {
      return fail(IndexErrc::resource_limit);
    }
    return {};
  }
};

namespace {

IndexError checkpoint_error(IndexErrc code, int system_error = 0,
                            std::uint64_t offset = 0) {
  return {code, system_error, offset};
}

template <class Implementation>
IndexError load_checkpoint(Implementation& implementation) {
  const auto path = implementation.directory / "segment-index.checkpoint";
  const int raw = ::open(path.c_str(), O_RDONLY | O_CLOEXEC | O_NOFOLLOW);
  if (raw < 0) {
    return errno == ENOENT ? IndexError{} : checkpoint_error(IndexErrc::io_error, errno);
  }
  FileDescriptor descriptor(raw);
  struct stat metadata {};
  if (::fstat(raw, &metadata) != 0) return checkpoint_error(IndexErrc::io_error, errno);
  if (!S_ISREG(metadata.st_mode) || metadata.st_size < static_cast<off_t>(kHeaderSize)) {
    return checkpoint_error(IndexErrc::corrupt_checkpoint);
  }
  std::array<Byte, kHeaderSize> header{};
  if (!read_exact(raw, header, 0)) return checkpoint_error(IndexErrc::io_error, errno);
  if (!std::equal(kCheckpointMagic.begin(), kCheckpointMagic.end(), header.begin()) ||
      get_u32(header, kChecksumOffset) !=
          crc32c(std::span<const Byte>(header).first(kChecksumOffset))) {
    return checkpoint_error(IndexErrc::corrupt_checkpoint);
  }
  if (get_u16(header, 4) != kVersion) {
    return checkpoint_error(IndexErrc::unsupported_version, 0, 4);
  }
  if (get_u16(header, 6) != kHeaderSize) {
    return checkpoint_error(IndexErrc::corrupt_checkpoint, 0, 6);
  }
  const auto generation = get_u64(header, 8);
  const auto segment_count = get_u64(header, 16);
  const auto entry_count = get_u64(header, 24);
  const auto segment_bytes = get_u64(header, 32);
  const auto entry_bytes = get_u64(header, 40);
  if (segment_count > implementation.limits.maximum_segments ||
      entry_count > implementation.limits.maximum_entries) {
    return checkpoint_error(IndexErrc::resource_limit);
  }
  if (segment_count > std::numeric_limits<std::uint64_t>::max() / 8 ||
      entry_count > std::numeric_limits<std::uint64_t>::max() /
                        kCheckpointEntrySize ||
      segment_bytes != segment_count * 8 ||
      entry_bytes != entry_count * kCheckpointEntrySize ||
      segment_bytes > std::numeric_limits<std::uint64_t>::max() - entry_bytes ||
      segment_bytes + entry_bytes !=
          static_cast<std::uint64_t>(metadata.st_size) - kHeaderSize) {
    return checkpoint_error(IndexErrc::corrupt_checkpoint);
  }
  std::vector<Byte> payload(static_cast<std::size_t>(segment_bytes + entry_bytes));
  if (!read_exact(raw, payload, kHeaderSize)) return checkpoint_error(IndexErrc::io_error, errno);
  if (get_u32(header, 48) != crc32c(payload)) {
    return checkpoint_error(IndexErrc::corrupt_checkpoint, 0, kHeaderSize);
  }
  for (std::size_t index = 0; index != segment_count; ++index) {
    const auto id = get_u64(payload, index * 8);
    if (id == 0 || !implementation.segments.insert(id).second) {
      return checkpoint_error(IndexErrc::corrupt_checkpoint,
                              0, kHeaderSize + index * 8);
    }
  }
  for (std::size_t index = 0; index != entry_count; ++index) {
    const auto offset = static_cast<std::size_t>(segment_bytes) +
                        index * kCheckpointEntrySize;
    auto bytes = std::span<const Byte>(payload).subspan(offset, kCheckpointEntrySize);
    segment::RecordLocator record = decode_wal_entry(bytes.first(kWalEntrySize));
    const auto segment_id = get_u64(bytes, 56);
    if (!valid_record(record) || !implementation.segments.contains(segment_id) ||
        !implementation.entries.emplace(record.id, Location{segment_id, record}).second) {
      return checkpoint_error(IndexErrc::corrupt_checkpoint, 0,
                              kHeaderSize + offset);
    }
  }
  implementation.generation = generation;
  implementation.info.checkpoint_loaded = true;
  return {};
}

template <class Implementation>
IndexError replay_wal(Implementation& implementation) {
  struct stat metadata {};
  if (::fstat(implementation.wal.get(), &metadata) != 0) {
    return {IndexErrc::io_error, errno, 0};
  }
  const auto size = static_cast<std::uint64_t>(metadata.st_size);
  std::uint64_t offset = 0;
  std::uint64_t previous_wal_generation = 0;
  while (offset != size) {
    if (size - offset < kHeaderSize) {
      if (::ftruncate(implementation.wal.get(), static_cast<off_t>(offset)) != 0 ||
          ::fdatasync(implementation.wal.get()) != 0) {
        return {IndexErrc::io_error, errno, offset};
      }
      implementation.info.torn_wal_tail_discarded = true;
      break;
    }
    std::array<Byte, kHeaderSize> header{};
    if (!read_exact(implementation.wal.get(), header, offset)) {
      return {IndexErrc::io_error, errno, offset};
    }
    if (!std::equal(kWalMagic.begin(), kWalMagic.end(), header.begin()) ||
        get_u32(header, kChecksumOffset) !=
            crc32c(std::span<const Byte>(header).first(kChecksumOffset))) {
      return {IndexErrc::corrupt_wal, 0, offset};
    }
    if (get_u16(header, 4) != kVersion) {
      return {IndexErrc::unsupported_version, 0, offset + 4};
    }
    const auto wal_generation = get_u64(header, 8);
    const auto operation = get_u32(header, 16);
    const auto record_count = get_u32(header, 20);
    const auto segment_id = get_u64(header, 24);
    const auto payload_size = get_u64(header, 32);
    if (get_u16(header, 6) != kHeaderSize || segment_id == 0 ||
        (operation != kCommitSegment && operation != kForgetSegment) ||
        payload_size != static_cast<std::uint64_t>(record_count) * kWalEntrySize ||
        payload_size > implementation.limits.maximum_wal_transaction_bytes ||
        record_count > implementation.limits.maximum_entries ||
        (operation == kCommitSegment && record_count == 0) ||
        (operation == kForgetSegment && record_count != 0)) {
      return {IndexErrc::corrupt_wal, 0, offset};
    }
    if (previous_wal_generation != 0 && wal_generation != previous_wal_generation + 1) {
      return {IndexErrc::corrupt_wal, 0, offset + 8};
    }
    previous_wal_generation = wal_generation;
    if (payload_size > size - offset - kHeaderSize) {
      if (::ftruncate(implementation.wal.get(), static_cast<off_t>(offset)) != 0 ||
          ::fdatasync(implementation.wal.get()) != 0) {
        return {IndexErrc::io_error, errno, offset};
      }
      implementation.info.torn_wal_tail_discarded = true;
      break;
    }
    std::vector<Byte> payload(static_cast<std::size_t>(payload_size));
    if (!read_exact(implementation.wal.get(), payload, offset + kHeaderSize)) {
      return {IndexErrc::io_error, errno, offset + kHeaderSize};
    }
    if (get_u32(header, 40) != crc32c(payload)) {
      return {IndexErrc::corrupt_wal, 0, offset + kHeaderSize};
    }
    std::vector<segment::RecordLocator> records(record_count);
    std::unordered_set<segment::RecordId, IdHash> ids;
    std::unordered_set<std::uint32_t> sequences;
    for (std::size_t index = 0; index != records.size(); ++index) {
      records[index] = decode_wal_entry(
          std::span<const Byte>(payload).subspan(index * kWalEntrySize, kWalEntrySize));
      if (!valid_record(records[index]) || !ids.insert(records[index].id).second ||
          !sequences.insert(records[index].sequence).second) {
        return {IndexErrc::corrupt_wal, 0,
                offset + kHeaderSize + index * kWalEntrySize};
      }
    }
    if (wal_generation > implementation.generation) {
      if (wal_generation != implementation.generation + 1) {
        return {IndexErrc::corrupt_wal, 0, offset + 8};
      }
      if (operation == kCommitSegment) {
        std::size_t new_entries = 0;
        for (const auto& record : records) {
          if (!implementation.entries.contains(record.id)) ++new_entries;
        }
        if (implementation.segments.contains(segment_id) ||
            implementation.segments.size() >= implementation.limits.maximum_segments ||
            new_entries > implementation.limits.maximum_entries -
                              implementation.entries.size()) {
          return {IndexErrc::corrupt_wal, 0, offset};
        }
        implementation.apply_commit(segment_id, records);
      } else {
        implementation.apply_forget(segment_id);
      }
      implementation.generation = wal_generation;
      ++implementation.info.wal_transactions_replayed;
    }
    offset += kHeaderSize + payload_size;
  }
  return {};
}

}  // namespace

DurableIndex::DurableIndex() noexcept = default;
DurableIndex::~DurableIndex() = default;
DurableIndex::DurableIndex(DurableIndex&&) noexcept = default;
DurableIndex& DurableIndex::operator=(DurableIndex&&) noexcept = default;
DurableIndex::DurableIndex(std::unique_ptr<Impl> implementation) noexcept
    : impl_(std::move(implementation)) {}

Result<DurableIndex> DurableIndex::open(const std::filesystem::path& directory,
                                        IndexLimits limits) {
  if (directory.empty() || limits.maximum_entries == 0 ||
      limits.maximum_segments == 0 ||
      limits.maximum_wal_transaction_bytes < kWalEntrySize) {
    return Result<DurableIndex>::failure(IndexErrc::invalid_argument);
  }
  std::error_code filesystem_error;
  std::filesystem::create_directories(directory, filesystem_error);
  if (filesystem_error) {
    return Result<DurableIndex>::failure(IndexErrc::io_error,
                                         filesystem_error.value());
  }
  auto implementation = std::make_unique<Impl>();
  implementation->directory = directory;
  implementation->limits = limits;
  if (auto error = load_checkpoint(*implementation); error.code != IndexErrc::none) {
    return Result<DurableIndex>::failure(error.code, error.system_error, error.offset);
  }
  const auto wal_path = directory / "segment-index.wal";
  implementation->wal = FileDescriptor(
      ::open(wal_path.c_str(), O_RDWR | O_CREAT | O_CLOEXEC | O_NOFOLLOW, 0600));
  if (!implementation->wal) {
    return Result<DurableIndex>::failure(IndexErrc::io_error, errno);
  }
  if (auto error = replay_wal(*implementation); error.code != IndexErrc::none) {
    return Result<DurableIndex>::failure(error.code, error.system_error, error.offset);
  }
  return Result<DurableIndex>::success(
      DurableIndex(std::move(implementation)));
}

Status DurableIndex::commit_segment(
    std::uint64_t segment_id,
    std::span<const segment::RecordLocator> records) {
  if (!impl_) return {{IndexErrc::invalid_argument, 0, 0}};
  if (auto status = impl_->validate_commit(segment_id, records); !status) return status;
  if (auto status = impl_->append_transaction(kCommitSegment, segment_id, records);
      !status) return status;
  impl_->apply_commit(segment_id, records);
  return {};
}

Status DurableIndex::forget_segment(std::uint64_t segment_id) {
  if (!impl_ || segment_id == 0) return {{IndexErrc::invalid_argument, 0, 0}};
  if (!impl_->segments.contains(segment_id)) return {{IndexErrc::not_found, 0, 0}};
  if (auto status = impl_->append_transaction(kForgetSegment, segment_id, {});
      !status) return status;
  impl_->apply_forget(segment_id);
  return {};
}

Status DurableIndex::checkpoint() {
  if (!impl_) return {{IndexErrc::invalid_argument, 0, 0}};
  std::vector<std::uint64_t> segment_ids(impl_->segments.begin(), impl_->segments.end());
  std::sort(segment_ids.begin(), segment_ids.end());
  auto locations = entries();
  std::vector<Byte> payload(segment_ids.size() * 8 +
                            locations.size() * kCheckpointEntrySize);
  for (std::size_t index = 0; index != segment_ids.size(); ++index) {
    put_u64(payload, index * 8, segment_ids[index]);
  }
  const auto entries_offset = segment_ids.size() * 8;
  for (std::size_t index = 0; index != locations.size(); ++index) {
    auto output = std::span<Byte>(payload).subspan(
        entries_offset + index * kCheckpointEntrySize, kCheckpointEntrySize);
    const auto encoded = encode_wal_entry(locations[index].record);
    std::copy(encoded.begin(), encoded.end(), output.begin());
    put_u64(output, 56, locations[index].segment_id);
  }
  std::array<Byte, kHeaderSize> header{};
  std::copy(kCheckpointMagic.begin(), kCheckpointMagic.end(), header.begin());
  put_u16(header, 4, kVersion);
  put_u16(header, 6, kHeaderSize);
  put_u64(header, 8, impl_->generation);
  put_u64(header, 16, segment_ids.size());
  put_u64(header, 24, locations.size());
  put_u64(header, 32, segment_ids.size() * 8);
  put_u64(header, 40, locations.size() * kCheckpointEntrySize);
  put_u32(header, 48, crc32c(payload));
  put_u32(header, kChecksumOffset,
          crc32c(std::span<const Byte>(header).first(kChecksumOffset)));

  const auto temporary = impl_->directory /
      (".segment-index.checkpoint.tmp-" + std::to_string(::getpid()));
  FileDescriptor output(::open(temporary.c_str(), O_WRONLY | O_CREAT | O_EXCL |
                               O_CLOEXEC | O_NOFOLLOW, 0600));
  if (!output) return {{IndexErrc::io_error, errno, 0}};
  if (!write_exact(output.get(), header, 0) ||
      !write_exact(output.get(), payload, header.size()) ||
      ::fdatasync(output.get()) != 0) {
    const int error = errno;
    ::unlink(temporary.c_str());
    return {{IndexErrc::io_error, error, 0}};
  }
  const auto checkpoint_path = impl_->directory / "segment-index.checkpoint";
  if (::rename(temporary.c_str(), checkpoint_path.c_str()) != 0) {
    const int error = errno;
    ::unlink(temporary.c_str());
    return {{IndexErrc::io_error, error, 0}};
  }
  FileDescriptor directory_fd(
      ::open(impl_->directory.c_str(), O_RDONLY | O_DIRECTORY | O_CLOEXEC));
  if (!directory_fd || ::fsync(directory_fd.get()) != 0) {
    return {{IndexErrc::io_error, errno, 0}};
  }
  if (::ftruncate(impl_->wal.get(), 0) != 0 || ::fdatasync(impl_->wal.get()) != 0) {
    return {{IndexErrc::io_error, errno, 0}};
  }
  impl_->wal_healthy = true;
  return {};
}

Result<Location> DurableIndex::lookup(const segment::RecordId& id) const {
  if (!impl_ || zero_id(id)) return Result<Location>::failure(IndexErrc::invalid_argument);
  const auto found = impl_->entries.find(id);
  if (found == impl_->entries.end()) return Result<Location>::failure(IndexErrc::not_found);
  return Result<Location>::success(found->second);
}

std::vector<Location> DurableIndex::entries() const {
  std::vector<Location> output;
  if (!impl_) return output;
  output.reserve(impl_->entries.size());
  for (const auto& [identity, location] : impl_->entries) {
    static_cast<void>(identity);
    output.push_back(location);
  }
  std::sort(output.begin(), output.end(), [](const Location& left, const Location& right) {
    return left.record.id < right.record.id;
  });
  return output;
}

std::vector<std::uint64_t> DurableIndex::segments() const {
  std::vector<std::uint64_t> output;
  if (!impl_) return output;
  output.assign(impl_->segments.begin(), impl_->segments.end());
  std::sort(output.begin(), output.end());
  return output;
}

std::size_t DurableIndex::size() const noexcept { return impl_ ? impl_->entries.size() : 0; }
std::uint64_t DurableIndex::generation() const noexcept {
  return impl_ ? impl_->generation : 0;
}
const OpenInfo& DurableIndex::open_info() const noexcept {
  static const OpenInfo empty;
  return impl_ ? impl_->info : empty;
}
const std::filesystem::path& DurableIndex::state_directory() const noexcept {
  static const std::filesystem::path empty;
  return impl_ ? impl_->directory : empty;
}

}  // namespace harnessfs::store::index
