#include <harnessfs/locator/journal.hpp>

#include <algorithm>
#include <array>
#include <cerrno>
#include <cstddef>
#include <cstdint>
#include <cstring>
#include <filesystem>
#include <limits>
#include <mutex>
#include <span>
#include <unordered_map>
#include <unordered_set>
#include <utility>
#include <vector>

#include <fcntl.h>
#include <sys/file.h>
#include <sys/stat.h>
#include <sys/types.h>
#include <unistd.h>

namespace harnessfs::locator {
namespace {

constexpr std::array<Byte, 4> kWalMagic{'H', 'F', 'L', 'W'};
constexpr std::array<Byte, 4> kCheckpointMagic{'H', 'F', 'L', 'C'};
constexpr std::uint16_t kFormatVersion = 1;
constexpr std::size_t kHeaderSize = 64;
constexpr std::size_t kHeaderChecksumOffset = 44;
constexpr std::size_t kEncodingHeaderSize = 56;
constexpr std::size_t kPhysicalShardSize = 96;
constexpr std::size_t kKeySize = 40;
constexpr std::size_t kWalFixedPayloadSize = kKeySize + 16;
constexpr std::size_t kCheckpointFixedEntrySize = kKeySize + 8;

template <std::size_t Size>
bool all_zero(const std::array<Byte, Size>& value) noexcept {
  return std::all_of(value.begin(), value.end(),
                     [](Byte byte) { return byte == 0; });
}

class FileDescriptor {
 public:
  FileDescriptor() noexcept = default;
  explicit FileDescriptor(int value) noexcept : value_(value) {}
  ~FileDescriptor() {
    if (value_ >= 0) ::close(value_);
  }
  FileDescriptor(FileDescriptor&& other) noexcept
      : value_(std::exchange(other.value_, -1)) {}
  FileDescriptor& operator=(FileDescriptor&& other) noexcept {
    if (this != &other) {
      if (value_ >= 0) ::close(value_);
      value_ = std::exchange(other.value_, -1);
    }
    return *this;
  }
  FileDescriptor(const FileDescriptor&) = delete;
  FileDescriptor& operator=(const FileDescriptor&) = delete;
  [[nodiscard]] int get() const noexcept { return value_; }
  [[nodiscard]] explicit operator bool() const noexcept { return value_ >= 0; }

 private:
  int value_{-1};
};

struct KeyHash {
  static std::uint64_t stable(const ObjectKey& key) noexcept {
    std::uint64_t hash = 1469598103934665603ULL;
    for (Byte byte : key.content_id) {
      hash ^= byte;
      hash *= 1099511628211ULL;
    }
    std::uint64_t generation = key.object_generation;
    for (unsigned index = 0; index != 8; ++index) {
      hash ^= static_cast<Byte>(generation);
      hash *= 1099511628211ULL;
      generation >>= 8U;
    }
    return hash;
  }
  std::size_t operator()(const ObjectKey& key) const noexcept {
    return static_cast<std::size_t>(stable(key));
  }
};

template <std::size_t Size>
struct ArrayHash {
  std::size_t operator()(const std::array<Byte, Size>& value) const noexcept {
    std::size_t hash = 1469598103934665603ULL;
    for (Byte byte : value) {
      hash ^= byte;
      hash *= 1099511628211ULL;
    }
    return hash;
  }
};

void put_u16(std::span<Byte> output, std::size_t offset,
             std::uint16_t value) noexcept {
  output[offset] = static_cast<Byte>(value);
  output[offset + 1] = static_cast<Byte>(value >> 8U);
}
void put_u32(std::span<Byte> output, std::size_t offset,
             std::uint32_t value) noexcept {
  for (unsigned shift = 0; shift != 32; shift += 8) {
    output[offset++] = static_cast<Byte>(value >> shift);
  }
}
void put_u64(std::span<Byte> output, std::size_t offset,
             std::uint64_t value) noexcept {
  for (unsigned shift = 0; shift != 64; shift += 8) {
    output[offset++] = static_cast<Byte>(value >> shift);
  }
}
std::uint16_t get_u16(std::span<const Byte> input,
                      std::size_t offset) noexcept {
  return static_cast<std::uint16_t>(input[offset]) |
         static_cast<std::uint16_t>(input[offset + 1]) << 8U;
}
std::uint32_t get_u32(std::span<const Byte> input,
                      std::size_t offset) noexcept {
  std::uint32_t value = 0;
  for (unsigned shift = 0; shift != 32; shift += 8) {
    value |= static_cast<std::uint32_t>(input[offset++]) << shift;
  }
  return value;
}
std::uint64_t get_u64(std::span<const Byte> input,
                      std::size_t offset) noexcept {
  std::uint64_t value = 0;
  for (unsigned shift = 0; shift != 64; shift += 8) {
    value |= static_cast<std::uint64_t>(input[offset++]) << shift;
  }
  return value;
}

std::uint32_t crc32c(std::span<const Byte> input) noexcept {
  std::uint32_t crc = 0xffff'ffffU;
  for (Byte byte : input) {
    crc ^= byte;
    for (unsigned bit = 0; bit != 8; ++bit) {
      const std::uint32_t mask = 0U - (crc & 1U);
      crc = (crc >> 1U) ^ (0x82f6'3b78U & mask);
    }
  }
  return ~crc;
}

bool read_exact(int descriptor, std::span<Byte> output,
                std::uint64_t offset) noexcept {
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
                 std::uint64_t offset) noexcept {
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

void append_u32(std::vector<Byte>& output, std::uint32_t value) {
  const auto offset = output.size();
  output.resize(offset + 4);
  put_u32(output, offset, value);
}
void append_u64(std::vector<Byte>& output, std::uint64_t value) {
  const auto offset = output.size();
  output.resize(offset + 8);
  put_u64(output, offset, value);
}
template <std::size_t Size>
void append_fixed(std::vector<Byte>& output,
                  const std::array<Byte, Size>& value) {
  output.insert(output.end(), value.begin(), value.end());
}

void append_key(std::vector<Byte>& output, const ObjectKey& key) {
  append_fixed(output, key.content_id);
  append_u64(output, key.object_generation);
}

void append_encoding(std::vector<Byte>& output,
                     const SealedEncoding& encoding) {
  append_fixed(output, encoding.cluster_uuid());
  append_u64(output, encoding.layout_epoch());
  append_u64(output, encoding.extent_index());
  append_u64(output, encoding.generation());
  append_u32(output, encoding.data_shards());
  append_u32(output, encoding.parity_shards());
  append_u32(output, static_cast<std::uint32_t>(encoding.shards().size()));
  append_u32(output, 0);
  for (const auto& shard : encoding.shards()) {
    append_fixed(output, shard.storage_node);
    append_fixed(output, shard.device);
    append_u64(output, shard.segment_id);
    append_u64(output, shard.byte_offset);
    append_u32(output, shard.byte_length);
    append_u32(output, shard.shard_index);
    append_fixed(output, shard.payload_digest);
    append_u64(output, shard.seal_sequence);
  }
}

Result<ObjectKey> decode_key(std::span<const Byte> bytes,
                             std::size_t& offset) {
  if (bytes.size() - offset < kKeySize) {
    return Result<ObjectKey>::failure(LocatorErrc::corrupt_journal);
  }
  ObjectKey key;
  std::copy_n(bytes.begin() + static_cast<std::ptrdiff_t>(offset),
              key.content_id.size(), key.content_id.begin());
  offset += key.content_id.size();
  key.object_generation = get_u64(bytes, offset);
  offset += 8;
  if (all_zero(key.content_id) || key.object_generation == 0) {
    return Result<ObjectKey>::failure(LocatorErrc::corrupt_journal);
  }
  return Result<ObjectKey>::success(key);
}

Result<SealedEncoding> decode_encoding(std::span<const Byte> bytes,
                                       std::size_t& offset,
                                       const JournalLimits& limits,
                                       const ObjectKey& object) {
  if (bytes.size() - offset < kEncodingHeaderSize) {
    return Result<SealedEncoding>::failure(LocatorErrc::corrupt_journal);
  }
  EncodingCandidate candidate;
  candidate.object = object;
  std::copy_n(bytes.begin() + static_cast<std::ptrdiff_t>(offset),
              candidate.cluster_uuid.size(), candidate.cluster_uuid.begin());
  candidate.layout_epoch = get_u64(bytes, offset + 16);
  candidate.extent_index = get_u64(bytes, offset + 24);
  candidate.encoding_generation = get_u64(bytes, offset + 32);
  candidate.data_shards = get_u32(bytes, offset + 40);
  candidate.parity_shards = get_u32(bytes, offset + 44);
  const auto count = get_u32(bytes, offset + 48);
  if (get_u32(bytes, offset + 52) != 0 ||
      count > limits.maximum_shards_per_encoding ||
      count > (bytes.size() - offset - kEncodingHeaderSize) /
                  kPhysicalShardSize) {
    return Result<SealedEncoding>::failure(LocatorErrc::corrupt_journal);
  }
  offset += kEncodingHeaderSize;
  candidate.shards.reserve(count);
  for (std::uint32_t index = 0; index != count; ++index) {
    PhysicalShard shard;
    std::copy_n(bytes.begin() + static_cast<std::ptrdiff_t>(offset),
                shard.storage_node.size(), shard.storage_node.begin());
    offset += shard.storage_node.size();
    std::copy_n(bytes.begin() + static_cast<std::ptrdiff_t>(offset),
                shard.device.size(), shard.device.begin());
    offset += shard.device.size();
    shard.segment_id = get_u64(bytes, offset);
    shard.byte_offset = get_u64(bytes, offset + 8);
    shard.byte_length = get_u32(bytes, offset + 16);
    shard.shard_index = get_u32(bytes, offset + 20);
    offset += 24;
    std::copy_n(bytes.begin() + static_cast<std::ptrdiff_t>(offset),
                shard.payload_digest.size(), shard.payload_digest.begin());
    offset += shard.payload_digest.size();
    shard.seal_sequence = get_u64(bytes, offset);
    offset += 8;
    DurableReceipt receipt;
    receipt.cluster_uuid = candidate.cluster_uuid;
    receipt.object_id = object.content_id;
    receipt.data_generation = object.object_generation;
    receipt.extent_index = candidate.extent_index;
    receipt.layout_epoch = candidate.layout_epoch;
    receipt.storage_node_uuid = shard.storage_node;
    receipt.device_uuid = shard.device;
    receipt.shard_index = static_cast<std::uint8_t>(shard.shard_index);
    receipt.k = static_cast<std::uint8_t>(candidate.data_shards);
    receipt.m = static_cast<std::uint8_t>(candidate.parity_shards);
    receipt.payload_length = shard.byte_length;
    receipt.payload_blake3 = shard.payload_digest;
    receipt.seal_sequence = shard.seal_sequence;
    candidate.shards.push_back({shard, receipt});
  }
  auto sealed = SealedEncoding::seal(candidate);
  if (!sealed) {
    return Result<SealedEncoding>::failure(LocatorErrc::corrupt_journal);
  }
  return sealed;
}

std::array<Byte, kHeaderSize> make_header(
    const std::array<Byte, 4>& magic, std::uint64_t sequence,
    std::uint32_t pg_id, std::uint32_t pg_count, std::uint64_t record_count,
    std::span<const Byte> payload) {
  std::array<Byte, kHeaderSize> header{};
  std::copy(magic.begin(), magic.end(), header.begin());
  put_u16(header, 4, kFormatVersion);
  put_u16(header, 6, kHeaderSize);
  put_u64(header, 8, sequence);
  put_u32(header, 16, pg_id);
  put_u32(header, 20, pg_count);
  put_u64(header, 24, record_count);
  put_u64(header, 32, payload.size());
  put_u32(header, 40, crc32c(payload));
  put_u32(header, kHeaderChecksumOffset,
          crc32c(std::span<const Byte>(header).first(kHeaderChecksumOffset)));
  return header;
}

LocatorErrc validate_header(std::span<const Byte> header,
                            const std::array<Byte, 4>& magic,
                            std::uint32_t pg_id,
                            std::uint32_t pg_count) noexcept {
  if (!std::equal(magic.begin(), magic.end(), header.begin()) ||
      get_u32(header, kHeaderChecksumOffset) !=
          crc32c(header.first(kHeaderChecksumOffset))) {
    return LocatorErrc::corrupt_journal;
  }
  if (get_u16(header, 4) != kFormatVersion) {
    return LocatorErrc::unsupported_version;
  }
  if (get_u16(header, 6) != kHeaderSize || get_u32(header, 16) != pg_id ||
      get_u32(header, 20) != pg_count) {
    return LocatorErrc::corrupt_journal;
  }
  return LocatorErrc::none;
}

struct DecodedUpdate {
  ObjectKey key;
  LocatorEpoch expected_epoch{};
  LocatorEpoch new_epoch{};
  SealedEncoding encoding;
};

Result<DecodedUpdate> decode_update(std::span<const Byte> payload,
                                    const JournalLimits& limits) {
  std::size_t offset = 0;
  auto key = decode_key(payload, offset);
  if (!key || payload.size() - offset < 16) {
    return Result<DecodedUpdate>::failure(LocatorErrc::corrupt_journal);
  }
  const auto expected = get_u64(payload, offset);
  const auto next = get_u64(payload, offset + 8);
  offset += 16;
  auto encoding = decode_encoding(payload, offset, limits, key.value());
  if (!encoding || offset != payload.size()) {
    return Result<DecodedUpdate>::failure(LocatorErrc::corrupt_journal);
  }
  return Result<DecodedUpdate>::success(
      {key.value(), expected, next, std::move(encoding).value()});
}

bool valid_limits(const JournalLimits& limits) noexcept {
  return limits.maximum_objects != 0 &&
         limits.maximum_shards_per_encoding != 0 &&
         limits.maximum_transaction_bytes >=
             kWalFixedPayloadSize + kEncodingHeaderSize + kPhysicalShardSize &&
         limits.maximum_checkpoint_bytes >= kHeaderSize;
}

}  // namespace

SealedEncoding::SealedEncoding(ObjectKey object, Uuid cluster_uuid,
                               std::uint64_t layout_epoch,
                               std::uint64_t extent_index,
                               std::uint64_t generation,
                               std::uint32_t data_shards,
                               std::uint32_t parity_shards,
                               std::vector<PhysicalShard> shards)
    : object_(object),
      cluster_uuid_(cluster_uuid),
      layout_epoch_(layout_epoch),
      extent_index_(extent_index),
      generation_(generation),
      data_shards_(data_shards),
      parity_shards_(parity_shards),
      shards_(std::move(shards)) {}

Result<SealedEncoding> SealedEncoding::seal(
    const EncodingCandidate& candidate) {
  if (all_zero(candidate.object.content_id) ||
      candidate.object.object_generation == 0 ||
      all_zero(candidate.cluster_uuid) || candidate.layout_epoch == 0 ||
      candidate.encoding_generation == 0 || candidate.data_shards == 0 ||
      candidate.parity_shards == 0 ||
      candidate.data_shards > std::numeric_limits<std::uint8_t>::max() ||
      candidate.parity_shards > std::numeric_limits<std::uint8_t>::max() ||
      candidate.data_shards >
          std::numeric_limits<std::uint32_t>::max() -
              candidate.parity_shards ||
      candidate.shards.size() !=
          static_cast<std::size_t>(candidate.data_shards) +
              candidate.parity_shards) {
    return Result<SealedEncoding>::failure(LocatorErrc::invalid_argument);
  }

  std::unordered_set<Uuid, ArrayHash<16>> nodes;
  std::unordered_set<Uuid, ArrayHash<16>> devices;
  std::vector<PhysicalShard> shards;
  shards.reserve(candidate.shards.size());
  for (const auto& seal : candidate.shards) {
    auto shard = seal.location;
    if (seal.receipt.seal_sequence == 0) {
      return Result<SealedEncoding>::failure(
          LocatorErrc::unsealed_encoding);
    }
    const auto canonical_receipt = format::encode_receipt(seal.receipt);
    if (!canonical_receipt) {
      return Result<SealedEncoding>::failure(LocatorErrc::invalid_receipt);
    }
    if (all_zero(shard.storage_node) || all_zero(shard.device) ||
        all_zero(shard.payload_digest) || shard.segment_id == 0 ||
        shard.byte_length == 0 ||
        shard.byte_offset > std::numeric_limits<std::uint64_t>::max() -
                                shard.byte_length ||
        shard.shard_index >= candidate.shards.size() ||
        !nodes.insert(shard.storage_node).second ||
        !devices.insert(shard.device).second) {
      return Result<SealedEncoding>::failure(LocatorErrc::invalid_argument);
    }
    const auto& receipt = seal.receipt;
    if (receipt.cluster_uuid != candidate.cluster_uuid ||
        receipt.object_id != candidate.object.content_id ||
        receipt.data_generation != candidate.object.object_generation ||
        receipt.extent_index != candidate.extent_index ||
        receipt.layout_epoch != candidate.layout_epoch ||
        receipt.storage_node_uuid != shard.storage_node ||
        receipt.device_uuid != shard.device ||
        receipt.shard_index != shard.shard_index ||
        receipt.k != candidate.data_shards ||
        receipt.m != candidate.parity_shards ||
        receipt.payload_length != shard.byte_length ||
        receipt.payload_blake3 != shard.payload_digest ||
        (shard.seal_sequence != 0 &&
         shard.seal_sequence != receipt.seal_sequence)) {
      return Result<SealedEncoding>::failure(LocatorErrc::receipt_mismatch);
    }
    shard.seal_sequence = receipt.seal_sequence;
    shards.push_back(shard);
  }
  std::sort(shards.begin(), shards.end(),
            [](const PhysicalShard& left, const PhysicalShard& right) {
              return left.shard_index < right.shard_index;
            });
  for (std::size_t index = 0; index != shards.size(); ++index) {
    if (shards[index].shard_index != index) {
      return Result<SealedEncoding>::failure(LocatorErrc::invalid_argument);
    }
  }
  return Result<SealedEncoding>::success(
      SealedEncoding(candidate.object, candidate.cluster_uuid,
                     candidate.layout_epoch, candidate.extent_index,
                     candidate.encoding_generation, candidate.data_shards,
                     candidate.parity_shards, std::move(shards)));
}

PinnedLocator::PinnedLocator(
    std::shared_ptr<const LocatorVersion> version) noexcept
    : version_(std::move(version)) {}
const ObjectKey& PinnedLocator::key() const noexcept { return version_->key; }
LocatorEpoch PinnedLocator::epoch() const noexcept { return version_->epoch; }
const SealedEncoding& PinnedLocator::encoding() const noexcept {
  return version_->encoding;
}

struct PgLocatorJournal::Impl {
  struct Retired {
    std::weak_ptr<const LocatorVersion> pin;
    ObjectKey key;
    LocatorEpoch epoch;
    SealedEncoding encoding;
  };

  std::filesystem::path directory;
  std::uint32_t pg_id{};
  std::uint32_t pg_count{};
  JournalLimits limits;
  FileDescriptor directory_descriptor;
  FileDescriptor wal;
  mutable std::mutex mutex;
  std::unordered_map<ObjectKey, std::shared_ptr<const LocatorVersion>, KeyHash>
      current;
  std::vector<Retired> retired;
  std::uint64_t sequence{};
  OpenInfo info;
  bool wal_healthy{true};

  Impl(std::filesystem::path path, std::uint32_t id, std::uint32_t count,
       JournalLimits journal_limits, FileDescriptor directory_fd,
       FileDescriptor wal_fd)
      : directory(std::move(path)),
        pg_id(id),
        pg_count(count),
        limits(journal_limits),
        directory_descriptor(std::move(directory_fd)),
        wal(std::move(wal_fd)) {}

  [[nodiscard]] LocatorErrc validate_transition(
      const ObjectKey& key, LocatorEpoch expected, LocatorEpoch next,
      const SealedEncoding& replacement) const noexcept {
    if (all_zero(key.content_id) || key.object_generation == 0) {
      return LocatorErrc::invalid_argument;
    }
    if (PgLocatorJournal::pg_for(key, pg_count) != pg_id) {
      return LocatorErrc::wrong_pg;
    }
    if (replacement.object() != key) return LocatorErrc::receipt_mismatch;
    const auto found = current.find(key);
    if (found == current.end()) {
      if (expected != 0) return LocatorErrc::stale_epoch;
      if (current.size() >= limits.maximum_objects) {
        return LocatorErrc::resource_limit;
      }
    } else {
      if (found->second->epoch != expected) return LocatorErrc::stale_epoch;
      if (replacement.generation() <= found->second->encoding.generation()) {
        return LocatorErrc::encoding_generation_conflict;
      }
      if (replacement.cluster_uuid() !=
              found->second->encoding.cluster_uuid() ||
          replacement.layout_epoch() <
              found->second->encoding.layout_epoch()) {
        return LocatorErrc::placement_epoch_conflict;
      }
    }
    if (expected == std::numeric_limits<LocatorEpoch>::max()) {
      return LocatorErrc::epoch_exhausted;
    }
    if (next != expected + 1) return LocatorErrc::corrupt_journal;
    if (replacement.shards().size() > limits.maximum_shards_per_encoding) {
      return LocatorErrc::resource_limit;
    }
    return LocatorErrc::none;
  }

  void apply_transition(const ObjectKey& key, LocatorEpoch next,
                        const SealedEncoding& replacement,
                        bool retain_old) {
    auto version = std::make_shared<const LocatorVersion>(
        LocatorVersion{key, next, replacement});
    auto found = current.find(key);
    if (found == current.end()) {
      current.emplace(key, std::move(version));
      return;
    }
    if (retain_old) {
      retired.push_back(
          {found->second, key, found->second->epoch, found->second->encoding});
    }
    found->second = std::move(version);
  }

  [[nodiscard]] Status append_update(const ObjectKey& key,
                                     LocatorEpoch expected,
                                     LocatorEpoch next,
                                     const SealedEncoding& replacement) {
    if (!wal_healthy) return {{LocatorErrc::io_error, EIO, 0}};
    if (sequence == std::numeric_limits<std::uint64_t>::max()) {
      return {{LocatorErrc::epoch_exhausted, 0, 0}};
    }
    std::vector<Byte> payload;
    payload.reserve(kWalFixedPayloadSize + kEncodingHeaderSize +
                    replacement.shards().size() * kPhysicalShardSize);
    append_key(payload, key);
    append_u64(payload, expected);
    append_u64(payload, next);
    append_encoding(payload, replacement);
    if (payload.size() > limits.maximum_transaction_bytes) {
      return {{LocatorErrc::resource_limit, 0, 0}};
    }
    const auto header = make_header(kWalMagic, sequence + 1, pg_id, pg_count,
                                    1, payload);
    struct stat metadata {};
    if (::fstat(wal.get(), &metadata) != 0 || !S_ISREG(metadata.st_mode) ||
        metadata.st_size < 0) {
      return {{LocatorErrc::io_error, errno, 0}};
    }
    const auto offset = static_cast<std::uint64_t>(metadata.st_size);
    if (!write_exact(wal.get(), header, offset) ||
        !write_exact(wal.get(), payload, offset + header.size()) ||
        ::fdatasync(wal.get()) != 0) {
      const int error = errno == 0 ? EIO : errno;
      wal_healthy = false;
      return {{LocatorErrc::io_error, error, offset}};
    }
    ++sequence;
    return {};
  }
};

namespace {

template <class Implementation>
LocatorError load_checkpoint(Implementation& implementation) {
  const auto path = implementation.directory / "locator.checkpoint";
  const int raw = ::open(path.c_str(), O_RDONLY | O_CLOEXEC | O_NOFOLLOW);
  if (raw < 0) {
    return errno == ENOENT
               ? LocatorError{}
               : LocatorError{LocatorErrc::io_error, errno, 0};
  }
  FileDescriptor descriptor(raw);
  struct stat metadata {};
  if (::fstat(raw, &metadata) != 0) {
    return {LocatorErrc::io_error, errno, 0};
  }
  if (!S_ISREG(metadata.st_mode) ||
      metadata.st_size < static_cast<off_t>(kHeaderSize)) {
    return {LocatorErrc::corrupt_checkpoint, 0, 0};
  }
  std::array<Byte, kHeaderSize> header{};
  if (!read_exact(raw, header, 0)) {
    return {LocatorErrc::io_error, errno, 0};
  }
  auto header_error = validate_header(header, kCheckpointMagic,
                                      implementation.pg_id,
                                      implementation.pg_count);
  if (header_error != LocatorErrc::none) {
    return {header_error == LocatorErrc::corrupt_journal
                ? LocatorErrc::corrupt_checkpoint
                : header_error,
            0, 0};
  }
  const auto count = get_u64(header, 24);
  const auto payload_size = get_u64(header, 32);
  if (count > implementation.limits.maximum_objects ||
      payload_size > implementation.limits.maximum_checkpoint_bytes -
                         kHeaderSize ||
      payload_size != static_cast<std::uint64_t>(metadata.st_size) -
                          kHeaderSize ||
      payload_size > std::numeric_limits<std::size_t>::max()) {
    return {LocatorErrc::corrupt_checkpoint, 0, 0};
  }
  std::vector<Byte> payload(static_cast<std::size_t>(payload_size));
  if (!payload.empty() && !read_exact(raw, payload, kHeaderSize)) {
    return {LocatorErrc::io_error, errno, kHeaderSize};
  }
  if (get_u32(header, 40) != crc32c(payload)) {
    return {LocatorErrc::corrupt_checkpoint, 0, kHeaderSize};
  }
  std::size_t offset = 0;
  for (std::uint64_t index = 0; index != count; ++index) {
    auto key = decode_key(payload, offset);
    if (!key || payload.size() - offset < 8) {
      return {LocatorErrc::corrupt_checkpoint, 0, kHeaderSize + offset};
    }
    const auto epoch = get_u64(payload, offset);
    offset += 8;
    auto encoding = decode_encoding(payload, offset, implementation.limits,
                                    key.value());
    if (!encoding || epoch == 0 ||
        PgLocatorJournal::pg_for(key.value(), implementation.pg_count) !=
            implementation.pg_id ||
        implementation.current.contains(key.value())) {
      return {LocatorErrc::corrupt_checkpoint, 0, kHeaderSize + offset};
    }
    auto version = std::make_shared<const LocatorVersion>(LocatorVersion{
        key.value(), epoch, std::move(encoding).value()});
    implementation.current.emplace(key.value(), std::move(version));
  }
  if (offset != payload.size()) {
    return {LocatorErrc::corrupt_checkpoint, 0, kHeaderSize + offset};
  }
  implementation.sequence = get_u64(header, 8);
  implementation.info.checkpoint_loaded = true;
  return {};
}

template <class Implementation>
LocatorError replay_wal(Implementation& implementation) {
  struct stat metadata {};
  if (::fstat(implementation.wal.get(), &metadata) != 0) {
    return {LocatorErrc::io_error, errno, 0};
  }
  if (!S_ISREG(metadata.st_mode) || metadata.st_size < 0) {
    return {LocatorErrc::io_error, 0, 0};
  }
  const auto file_size = static_cast<std::uint64_t>(metadata.st_size);
  std::uint64_t offset = 0;
  std::uint64_t previous_file_sequence = 0;
  bool have_previous = false;
  while (offset != file_size) {
    if (file_size - offset < kHeaderSize) {
      implementation.info.torn_journal_tail_discarded = true;
      break;
    }
    std::array<Byte, kHeaderSize> header{};
    if (!read_exact(implementation.wal.get(), header, offset)) {
      return {LocatorErrc::io_error, errno, offset};
    }
    const auto header_error = validate_header(
        header, kWalMagic, implementation.pg_id, implementation.pg_count);
    if (header_error != LocatorErrc::none) {
      return {header_error, 0, offset};
    }
    const auto record_sequence = get_u64(header, 8);
    const auto record_count = get_u64(header, 24);
    const auto payload_size = get_u64(header, 32);
    if (record_sequence == 0 || record_count != 1 ||
        payload_size > implementation.limits.maximum_transaction_bytes) {
      return {LocatorErrc::corrupt_journal, 0, offset};
    }
    if (payload_size > file_size - offset - kHeaderSize) {
      implementation.info.torn_journal_tail_discarded = true;
      break;
    }
    if ((have_previous && record_sequence != previous_file_sequence + 1) ||
        (!have_previous && record_sequence > implementation.sequence + 1)) {
      return {LocatorErrc::corrupt_journal, 0, offset};
    }
    std::vector<Byte> payload(static_cast<std::size_t>(payload_size));
    if (!payload.empty() &&
        !read_exact(implementation.wal.get(), payload, offset + kHeaderSize)) {
      return {LocatorErrc::io_error, errno, offset + kHeaderSize};
    }
    if (get_u32(header, 40) != crc32c(payload)) {
      return {LocatorErrc::corrupt_journal, 0, offset + kHeaderSize};
    }
    auto update = decode_update(payload, implementation.limits);
    if (!update) {
      return {LocatorErrc::corrupt_journal, 0, offset + kHeaderSize};
    }
    if (record_sequence > implementation.sequence) {
      if (record_sequence != implementation.sequence + 1) {
        return {LocatorErrc::corrupt_journal, 0, offset};
      }
      const auto transition = implementation.validate_transition(
          update.value().key, update.value().expected_epoch,
          update.value().new_epoch, update.value().encoding);
      if (transition != LocatorErrc::none) {
        return {LocatorErrc::corrupt_journal, 0, offset};
      }
      implementation.apply_transition(update.value().key,
                                      update.value().new_epoch,
                                      update.value().encoding, false);
      implementation.sequence = record_sequence;
      ++implementation.info.journal_records_replayed;
    }
    previous_file_sequence = record_sequence;
    have_previous = true;
    offset += kHeaderSize + payload_size;
  }
  if (offset != file_size) {
    if (::ftruncate(implementation.wal.get(), static_cast<off_t>(offset)) != 0 ||
        ::fdatasync(implementation.wal.get()) != 0) {
      return {LocatorErrc::io_error, errno, offset};
    }
  }
  return {};
}

}  // namespace

PgLocatorJournal::PgLocatorJournal() noexcept = default;
PgLocatorJournal::~PgLocatorJournal() = default;
PgLocatorJournal::PgLocatorJournal(PgLocatorJournal&&) noexcept = default;
PgLocatorJournal& PgLocatorJournal::operator=(PgLocatorJournal&&) noexcept =
    default;
PgLocatorJournal::PgLocatorJournal(
    std::unique_ptr<Impl> implementation) noexcept
    : impl_(std::move(implementation)) {}

Result<PgLocatorJournal> PgLocatorJournal::open(
    const std::filesystem::path& state_directory, std::uint32_t pg_id,
    std::uint32_t pg_count, JournalLimits limits) {
  if (state_directory.empty() || pg_count == 0 || pg_id >= pg_count ||
      !valid_limits(limits)) {
    return Result<PgLocatorJournal>::failure(LocatorErrc::invalid_config);
  }
  std::error_code filesystem_error;
  std::filesystem::create_directories(state_directory, filesystem_error);
  if (filesystem_error) {
    return Result<PgLocatorJournal>::failure(
        LocatorErrc::io_error, filesystem_error.value());
  }
  const int raw_directory = ::open(state_directory.c_str(),
                                   O_RDONLY | O_CLOEXEC | O_DIRECTORY |
                                       O_NOFOLLOW);
  if (raw_directory < 0) {
    return Result<PgLocatorJournal>::failure(LocatorErrc::io_error, errno);
  }
  FileDescriptor directory_descriptor(raw_directory);
  const auto wal_path = state_directory / "locator.wal";
  const int raw_wal = ::open(wal_path.c_str(),
                             O_RDWR | O_CREAT | O_CLOEXEC | O_NOFOLLOW, 0600);
  if (raw_wal < 0) {
    return Result<PgLocatorJournal>::failure(LocatorErrc::io_error, errno);
  }
  FileDescriptor wal(raw_wal);
  if (::flock(raw_wal, LOCK_EX | LOCK_NB) != 0) {
    return Result<PgLocatorJournal>::failure(
        errno == EWOULDBLOCK ? LocatorErrc::busy : LocatorErrc::io_error,
        errno);
  }
  struct stat wal_metadata {};
  if (::fstat(raw_wal, &wal_metadata) != 0 ||
      !S_ISREG(wal_metadata.st_mode)) {
    return Result<PgLocatorJournal>::failure(LocatorErrc::io_error, errno);
  }

  auto implementation = std::make_unique<Impl>(
      std::filesystem::absolute(state_directory), pg_id, pg_count, limits,
      std::move(directory_descriptor), std::move(wal));
  const auto checkpoint_error = load_checkpoint(*implementation);
  if (checkpoint_error.code != LocatorErrc::none) {
    return Result<PgLocatorJournal>::failure(
        checkpoint_error.code, checkpoint_error.system_error,
        checkpoint_error.offset);
  }
  const auto wal_error = replay_wal(*implementation);
  if (wal_error.code != LocatorErrc::none) {
    return Result<PgLocatorJournal>::failure(
        wal_error.code, wal_error.system_error, wal_error.offset);
  }
  return Result<PgLocatorJournal>::success(
      PgLocatorJournal(std::move(implementation)));
}

std::uint32_t PgLocatorJournal::pg_for(const ObjectKey& key,
                                      std::uint32_t pg_count) noexcept {
  if (pg_count == 0) return 0;
  return static_cast<std::uint32_t>(KeyHash::stable(key) % pg_count);
}

Result<LocatorEpoch> PgLocatorJournal::compare_exchange(
    const ObjectKey& key, LocatorEpoch expected_epoch,
    const SealedEncoding& replacement) {
  if (!impl_) {
    return Result<LocatorEpoch>::failure(LocatorErrc::invalid_config);
  }
  std::lock_guard lock(impl_->mutex);
  const auto next = expected_epoch == std::numeric_limits<LocatorEpoch>::max()
                        ? expected_epoch
                        : expected_epoch + 1;
  const auto validation =
      impl_->validate_transition(key, expected_epoch, next, replacement);
  if (validation != LocatorErrc::none) {
    return Result<LocatorEpoch>::failure(validation);
  }
  const auto appended =
      impl_->append_update(key, expected_epoch, next, replacement);
  if (!appended) {
    return Result<LocatorEpoch>::failure(
        appended.error.code, appended.error.system_error,
        appended.error.offset);
  }
  impl_->apply_transition(key, next, replacement, true);
  return Result<LocatorEpoch>::success(next);
}

Result<LocatorEpoch> PgLocatorJournal::relocate(
    const ObjectKey& key, LocatorEpoch expected_epoch,
    const EncodingCandidate& replacement) {
  auto sealed = SealedEncoding::seal(replacement);
  if (!sealed) {
    return Result<LocatorEpoch>::failure(
        sealed.error().code, sealed.error().system_error,
        sealed.error().offset);
  }
  return compare_exchange(key, expected_epoch, sealed.value());
}

Result<PinnedLocator> PgLocatorJournal::pin(const ObjectKey& key) const {
  if (!impl_) {
    return Result<PinnedLocator>::failure(LocatorErrc::invalid_config);
  }
  std::lock_guard lock(impl_->mutex);
  if (pg_for(key, impl_->pg_count) != impl_->pg_id) {
    return Result<PinnedLocator>::failure(LocatorErrc::wrong_pg);
  }
  const auto found = impl_->current.find(key);
  if (found == impl_->current.end()) {
    return Result<PinnedLocator>::failure(LocatorErrc::not_found);
  }
  return Result<PinnedLocator>::success(PinnedLocator(found->second));
}

std::vector<RetiredLocator> PgLocatorJournal::collect_retired() {
  std::vector<RetiredLocator> result;
  if (!impl_) return result;
  std::lock_guard lock(impl_->mutex);
  for (auto iterator = impl_->retired.begin();
       iterator != impl_->retired.end();) {
    if (iterator->pin.expired()) {
      result.push_back(
          {iterator->key, iterator->epoch, iterator->encoding});
      iterator = impl_->retired.erase(iterator);
    } else {
      ++iterator;
    }
  }
  return result;
}

Status PgLocatorJournal::checkpoint() {
  if (!impl_) return {{LocatorErrc::invalid_config, 0, 0}};
  std::lock_guard lock(impl_->mutex);
  if (!impl_->wal_healthy) return {{LocatorErrc::io_error, EIO, 0}};

  std::vector<std::shared_ptr<const LocatorVersion>> ordered;
  ordered.reserve(impl_->current.size());
  for (const auto& [key, version] : impl_->current) {
    static_cast<void>(key);
    ordered.push_back(version);
  }
  std::sort(ordered.begin(), ordered.end(),
            [](const auto& left, const auto& right) {
              return left->key < right->key;
            });
  std::vector<Byte> payload;
  for (const auto& version : ordered) {
    const auto required = kCheckpointFixedEntrySize + kEncodingHeaderSize +
                          version->encoding.shards().size() *
                              kPhysicalShardSize;
    if (required > impl_->limits.maximum_checkpoint_bytes - kHeaderSize ||
        payload.size() > impl_->limits.maximum_checkpoint_bytes - kHeaderSize -
                             required) {
      return {{LocatorErrc::resource_limit, 0, 0}};
    }
    append_key(payload, version->key);
    append_u64(payload, version->epoch);
    append_encoding(payload, version->encoding);
  }
  const auto header = make_header(kCheckpointMagic, impl_->sequence,
                                  impl_->pg_id, impl_->pg_count, ordered.size(),
                                  payload);
  const auto temporary_path = impl_->directory / "locator.checkpoint.tmp";
  const auto checkpoint_path = impl_->directory / "locator.checkpoint";
  if (::unlink(temporary_path.c_str()) != 0 && errno != ENOENT) {
    return {{LocatorErrc::io_error, errno, 0}};
  }
  const int raw = ::open(temporary_path.c_str(),
                         O_WRONLY | O_CREAT | O_EXCL | O_CLOEXEC | O_NOFOLLOW,
                         0600);
  if (raw < 0) return {{LocatorErrc::io_error, errno, 0}};
  FileDescriptor temporary(raw);
  if (!write_exact(raw, header, 0) ||
      (!payload.empty() && !write_exact(raw, payload, header.size())) ||
      ::fchmod(raw, 0400) != 0 || ::fdatasync(raw) != 0) {
    const int error = errno == 0 ? EIO : errno;
    static_cast<void>(::unlink(temporary_path.c_str()));
    return {{LocatorErrc::io_error, error, 0}};
  }
  if (::rename(temporary_path.c_str(), checkpoint_path.c_str()) != 0 ||
      ::fsync(impl_->directory_descriptor.get()) != 0) {
    const int error = errno;
    static_cast<void>(::unlink(temporary_path.c_str()));
    return {{LocatorErrc::io_error, error, 0}};
  }
  if (::ftruncate(impl_->wal.get(), 0) != 0 ||
      ::fdatasync(impl_->wal.get()) != 0) {
    const int error = errno;
    impl_->wal_healthy = false;
    return {{LocatorErrc::io_error, error, 0}};
  }
  return {};
}

std::size_t PgLocatorJournal::size() const noexcept {
  if (!impl_) return 0;
  std::lock_guard lock(impl_->mutex);
  return impl_->current.size();
}
std::uint64_t PgLocatorJournal::journal_sequence() const noexcept {
  if (!impl_) return 0;
  std::lock_guard lock(impl_->mutex);
  return impl_->sequence;
}
std::uint32_t PgLocatorJournal::pg_id() const noexcept {
  return impl_ ? impl_->pg_id : 0;
}
std::uint32_t PgLocatorJournal::pg_count() const noexcept {
  return impl_ ? impl_->pg_count : 0;
}
const OpenInfo& PgLocatorJournal::open_info() const noexcept {
  static const OpenInfo empty;
  return impl_ ? impl_->info : empty;
}
const std::filesystem::path& PgLocatorJournal::state_directory() const noexcept {
  static const std::filesystem::path empty;
  return impl_ ? impl_->directory : empty;
}

}  // namespace harnessfs::locator
