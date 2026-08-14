#include <harnessfs/store/segment/segment.hpp>

#include <algorithm>
#include <array>
#include <atomic>
#include <cerrno>
#include <cstddef>
#include <cstdint>
#include <cstring>
#include <filesystem>
#include <iomanip>
#include <limits>
#include <memory>
#include <sstream>
#include <span>
#include <string>
#include <system_error>
#include <unordered_map>
#include <unordered_set>
#include <utility>
#include <vector>

#include <fcntl.h>
#include <sys/stat.h>
#include <sys/syscall.h>
#include <sys/types.h>
#include <unistd.h>

namespace harnessfs::store::segment {
namespace {

constexpr std::array<Byte, 4> kSegmentMagic{'H', 'F', 'S', 'G'};
constexpr std::array<Byte, 4> kRecordHeaderMagic{'H', 'F', 'S', 'R'};
constexpr std::array<Byte, 4> kRecordFooterMagic{'H', 'F', 'S', 'E'};
constexpr std::array<Byte, 4> kSegmentFooterMagic{'H', 'F', 'S', 'X'};
constexpr std::uint16_t kFormatVersion = 1;
constexpr std::uint32_t kSealedFlag = 1;
constexpr std::size_t kChecksumOffset = 60;

std::atomic<std::uint64_t> temporary_sequence{0};

class FileDescriptor {
 public:
  FileDescriptor() = default;
  explicit FileDescriptor(int descriptor) : descriptor_(descriptor) {}
  ~FileDescriptor() {
    if (descriptor_ >= 0) {
      ::close(descriptor_);
    }
  }
  FileDescriptor(FileDescriptor&& other) noexcept
      : descriptor_(std::exchange(other.descriptor_, -1)) {}
  FileDescriptor& operator=(FileDescriptor&& other) noexcept {
    if (this != &other) {
      if (descriptor_ >= 0) {
        ::close(descriptor_);
      }
      descriptor_ = std::exchange(other.descriptor_, -1);
    }
    return *this;
  }
  FileDescriptor(const FileDescriptor&) = delete;
  FileDescriptor& operator=(const FileDescriptor&) = delete;

  [[nodiscard]] int get() const noexcept { return descriptor_; }
  [[nodiscard]] explicit operator bool() const noexcept {
    return descriptor_ >= 0;
  }
  void reset() noexcept {
    if (descriptor_ >= 0) {
      ::close(descriptor_);
      descriptor_ = -1;
    }
  }

 private:
  int descriptor_{-1};
};

struct RecordIdHash {
  std::size_t operator()(const RecordId& id) const noexcept {
    std::size_t hash = 1469598103934665603ULL;
    for (const Byte byte : id) {
      hash ^= byte;
      hash *= 1099511628211ULL;
    }
    return hash;
  }
};

void put_u16(std::span<Byte> output, std::size_t offset,
             std::uint16_t value) {
  output[offset] = static_cast<Byte>(value);
  output[offset + 1] = static_cast<Byte>(value >> 8U);
}

void put_u32(std::span<Byte> output, std::size_t offset,
             std::uint32_t value) {
  for (unsigned shift = 0; shift != 32; shift += 8) {
    output[offset++] = static_cast<Byte>(value >> shift);
  }
}

void put_u64(std::span<Byte> output, std::size_t offset,
             std::uint64_t value) {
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
  for (const Byte byte : input) {
    crc ^= byte;
    for (unsigned bit = 0; bit != 8; ++bit) {
      const std::uint32_t mask = 0U - (crc & 1U);
      crc = (crc >> 1U) ^ (0x82f6'3b78U & mask);
    }
  }
  return ~crc;
}

bool write_exact(int descriptor, std::span<const Byte> input,
                 std::uint64_t offset) {
  std::size_t done = 0;
  while (done != input.size()) {
    const auto result = ::pwrite(
        descriptor, input.data() + done, input.size() - done,
        static_cast<off_t>(offset + static_cast<std::uint64_t>(done)));
    if (result < 0 && errno == EINTR) {
      continue;
    }
    if (result <= 0) {
      return false;
    }
    done += static_cast<std::size_t>(result);
  }
  return true;
}

bool read_exact(int descriptor, std::span<Byte> output, std::uint64_t offset) {
  std::size_t done = 0;
  while (done != output.size()) {
    const auto result = ::pread(
        descriptor, output.data() + done, output.size() - done,
        static_cast<off_t>(offset + static_cast<std::uint64_t>(done)));
    if (result < 0 && errno == EINTR) {
      continue;
    }
    if (result <= 0) {
      return false;
    }
    done += static_cast<std::size_t>(result);
  }
  return true;
}

bool all_zero(const RecordId& id) noexcept {
  return std::all_of(id.begin(), id.end(), [](Byte value) { return value == 0; });
}

std::string sealed_filename(std::uint64_t id) {
  std::ostringstream output;
  output << "segment-" << std::hex << std::nouppercase << std::setw(16)
         << std::setfill('0') << id << ".hfsseg";
  return output.str();
}

std::optional<std::uint64_t> parse_sealed_filename(std::string_view name) {
  constexpr std::string_view prefix = "segment-";
  constexpr std::string_view suffix = ".hfsseg";
  if (name.size() != prefix.size() + 16 + suffix.size() ||
      name.substr(0, prefix.size()) != prefix ||
      name.substr(name.size() - suffix.size()) != suffix) {
    return std::nullopt;
  }
  std::uint64_t value = 0;
  for (const char character : name.substr(prefix.size(), 16)) {
    std::uint8_t digit = 0;
    if (character >= '0' && character <= '9') {
      digit = static_cast<std::uint8_t>(character - '0');
    } else if (character >= 'a' && character <= 'f') {
      digit = static_cast<std::uint8_t>(character - 'a' + 10);
    } else {
      return std::nullopt;
    }
    value = (value << 4U) | digit;
  }
  return value;
}

std::array<Byte, kSegmentHeaderSize> encode_segment_header(
    std::uint64_t segment_id) {
  std::array<Byte, kSegmentHeaderSize> output{};
  std::copy(kSegmentMagic.begin(), kSegmentMagic.end(), output.begin());
  put_u16(output, 4, kFormatVersion);
  put_u16(output, 6, static_cast<std::uint16_t>(kSegmentHeaderSize));
  put_u64(output, 8, segment_id);
  put_u64(output, 16, kMaximumSegmentSize);
  put_u32(output, 24, static_cast<std::uint32_t>(kRecordHeaderSize));
  put_u32(output, 28, static_cast<std::uint32_t>(kRecordFooterSize));
  put_u32(output, 32, static_cast<std::uint32_t>(kIndexEntrySize));
  put_u32(output, 36, static_cast<std::uint32_t>(kSegmentFooterSize));
  put_u32(output, kChecksumOffset,
          crc32c(std::span<const Byte>(output).first(kChecksumOffset)));
  return output;
}

std::array<Byte, kRecordHeaderSize> encode_record_delimiter(
    const std::array<Byte, 4>& magic, const RecordLocator& locator,
    std::uint32_t payload_crc) {
  std::array<Byte, kRecordHeaderSize> output{};
  std::copy(magic.begin(), magic.end(), output.begin());
  put_u16(output, 4, kFormatVersion);
  put_u16(output, 6, static_cast<std::uint16_t>(kRecordHeaderSize));
  put_u64(output, 8, kRecordHeaderSize + locator.payload_length +
                         kRecordFooterSize);
  std::copy(locator.id.begin(), locator.id.end(), output.begin() + 16);
  put_u32(output, 48, locator.payload_length);
  put_u32(output, 52, payload_crc);
  put_u32(output, 56, locator.sequence);
  put_u32(output, kChecksumOffset,
          crc32c(std::span<const Byte>(output).first(kChecksumOffset)));
  return output;
}

std::vector<Byte> encode_index(std::span<const RecordLocator> records) {
  std::vector<Byte> output(records.size() * kIndexEntrySize);
  for (std::size_t index = 0; index != records.size(); ++index) {
    auto entry = std::span<Byte>(output).subspan(index * kIndexEntrySize,
                                                 kIndexEntrySize);
    std::copy(records[index].id.begin(), records[index].id.end(), entry.begin());
    put_u64(entry, 32, records[index].header_offset);
    put_u32(entry, 40, records[index].payload_length);
    put_u32(entry, 44, records[index].sequence);
  }
  return output;
}

std::array<Byte, kSegmentFooterSize> encode_segment_footer(
    std::uint64_t segment_id, std::uint64_t segment_size,
    std::uint32_t record_count, std::uint64_t index_offset,
    std::uint32_t index_crc) {
  std::array<Byte, kSegmentFooterSize> output{};
  std::copy(kSegmentFooterMagic.begin(), kSegmentFooterMagic.end(),
            output.begin());
  put_u16(output, 4, kFormatVersion);
  put_u16(output, 6, static_cast<std::uint16_t>(kSegmentFooterSize));
  put_u64(output, 8, segment_id);
  put_u64(output, 16, segment_size);
  put_u32(output, 24, record_count);
  put_u32(output, 28, static_cast<std::uint32_t>(kIndexEntrySize));
  put_u64(output, 32, index_offset);
  put_u64(output, 40, index_offset);
  put_u32(output, 48, index_crc);
  put_u32(output, 52, kSealedFlag);
  put_u32(output, kChecksumOffset,
          crc32c(std::span<const Byte>(output).first(kChecksumOffset)));
  return output;
}

SegmentError check_delimiter(std::span<const Byte> bytes,
                             const std::array<Byte, 4>& magic,
                             const RecordLocator& locator,
                             std::uint64_t offset,
                             std::uint32_t& payload_crc,
                             SegmentErrc checksum_error) {
  if (!std::equal(magic.begin(), magic.end(), bytes.begin())) {
    return {SegmentErrc::bad_magic, 0, offset};
  }
  if (get_u32(bytes, kChecksumOffset) !=
      crc32c(bytes.first(kChecksumOffset))) {
    return {checksum_error, 0, offset + kChecksumOffset};
  }
  if (get_u16(bytes, 4) != kFormatVersion) {
    return {SegmentErrc::unsupported_version, 0, offset + 4};
  }
  if (get_u16(bytes, 6) != kRecordHeaderSize ||
      get_u64(bytes, 8) !=
          kRecordHeaderSize + locator.payload_length + kRecordFooterSize ||
      !std::equal(locator.id.begin(), locator.id.end(), bytes.begin() + 16) ||
      get_u32(bytes, 48) != locator.payload_length ||
      get_u32(bytes, 56) != locator.sequence) {
    return {SegmentErrc::malformed_segment, 0, offset};
  }
  payload_crc = get_u32(bytes, 52);
  return {};
}

SegmentError validate_record(int descriptor, const RecordLocator& locator,
                             std::uint32_t& payload_crc) {
  std::array<Byte, kRecordHeaderSize> header{};
  if (!read_exact(descriptor, header, locator.header_offset)) {
    return {SegmentErrc::io_error, errno, locator.header_offset};
  }
  auto error = check_delimiter(header, kRecordHeaderMagic, locator,
                               locator.header_offset, payload_crc,
                               SegmentErrc::header_checksum_mismatch);
  if (error.code != SegmentErrc::none) {
    return error;
  }
  std::array<Byte, kRecordFooterSize> footer{};
  const auto footer_offset = locator.payload_offset + locator.payload_length;
  if (!read_exact(descriptor, footer, footer_offset)) {
    return {SegmentErrc::io_error, errno, footer_offset};
  }
  std::uint32_t footer_payload_crc = 0;
  error = check_delimiter(footer, kRecordFooterMagic, locator, footer_offset,
                          footer_payload_crc,
                          SegmentErrc::footer_checksum_mismatch);
  if (error.code != SegmentErrc::none) {
    return error;
  }
  if (footer_payload_crc != payload_crc) {
    return {SegmentErrc::malformed_segment, 0, footer_offset + 52};
  }
  return {};
}

struct PublishResult {
  bool published{};
  int error{};
};

PublishResult publish_no_replace(int directory_descriptor,
                                 const std::string& temporary_name,
                                 const std::string& final_name) {
#if defined(SYS_renameat2) && defined(RENAME_NOREPLACE)
  if (::syscall(SYS_renameat2, directory_descriptor, temporary_name.c_str(),
                directory_descriptor, final_name.c_str(),
                RENAME_NOREPLACE) == 0) {
    return {true, 0};
  }
  if (errno != ENOSYS && errno != EINVAL) {
    return {false, errno};
  }
#endif
  if (::linkat(directory_descriptor, temporary_name.c_str(),
               directory_descriptor, final_name.c_str(), 0) != 0) {
    return {false, errno};
  }
  if (::unlinkat(directory_descriptor, temporary_name.c_str(), 0) != 0) {
    return {true, errno};
  }
  return {true, 0};
}

}  // namespace

struct SegmentWriter::Impl {
  struct PendingRecord {
    RecordLocator locator;
    std::uint32_t payload_crc{};
  };

  FileDescriptor directory_descriptor;
  FileDescriptor temporary_descriptor;
  std::filesystem::path directory;
  std::filesystem::path temporary_path;
  std::string temporary_name;
  std::string final_name;
  std::uint64_t id{};
  std::uint64_t end_offset{kSegmentHeaderSize};
  bool is_sealed{};
  std::vector<PendingRecord> pending;
  std::unordered_set<RecordId, RecordIdHash> ids;
};

SegmentWriter::SegmentWriter() noexcept = default;

SegmentWriter::SegmentWriter(std::unique_ptr<Impl> implementation) noexcept
    : impl_(std::move(implementation)) {}

SegmentWriter::~SegmentWriter() { static_cast<void>(abort()); }

SegmentWriter::SegmentWriter(SegmentWriter&&) noexcept = default;

SegmentWriter& SegmentWriter::operator=(SegmentWriter&& other) noexcept {
  if (this != &other) {
    static_cast<void>(abort());
    impl_ = std::move(other.impl_);
  }
  return *this;
}

Result<SegmentWriter> SegmentWriter::create(
    const std::filesystem::path& directory, std::uint64_t segment_id) {
  if (directory.empty() || segment_id == 0) {
    return Result<SegmentWriter>::failure(SegmentErrc::invalid_argument);
  }
  FileDescriptor directory_descriptor(
      ::open(directory.c_str(), O_RDONLY | O_DIRECTORY | O_CLOEXEC));
  if (!directory_descriptor) {
    return Result<SegmentWriter>::failure(SegmentErrc::io_error, errno);
  }

  const auto final_name = sealed_filename(segment_id);
  struct stat existing {};
  if (::fstatat(directory_descriptor.get(), final_name.c_str(), &existing,
                AT_SYMLINK_NOFOLLOW) == 0) {
    return Result<SegmentWriter>::failure(SegmentErrc::already_exists);
  }
  if (errno != ENOENT) {
    return Result<SegmentWriter>::failure(SegmentErrc::io_error, errno);
  }

  const auto nonce = temporary_sequence.fetch_add(1, std::memory_order_relaxed);
  const auto temporary_name = final_name + ".tmp-" +
                              std::to_string(static_cast<long long>(::getpid())) +
                              "-" + std::to_string(nonce);
  FileDescriptor temporary_descriptor(
      ::openat(directory_descriptor.get(), temporary_name.c_str(),
               O_RDWR | O_CREAT | O_EXCL | O_CLOEXEC | O_NOFOLLOW, 0600));
  if (!temporary_descriptor) {
    return Result<SegmentWriter>::failure(SegmentErrc::io_error, errno);
  }
  const auto header = encode_segment_header(segment_id);
  if (!write_exact(temporary_descriptor.get(), header, 0)) {
    const int error = errno;
    ::unlinkat(directory_descriptor.get(), temporary_name.c_str(), 0);
    return Result<SegmentWriter>::failure(SegmentErrc::io_error, error);
  }

  auto implementation = std::make_unique<Impl>();
  implementation->directory_descriptor = std::move(directory_descriptor);
  implementation->temporary_descriptor = std::move(temporary_descriptor);
  implementation->directory = directory;
  implementation->temporary_path = directory / temporary_name;
  implementation->temporary_name = temporary_name;
  implementation->final_name = final_name;
  implementation->id = segment_id;
  return Result<SegmentWriter>::success(
      SegmentWriter(std::move(implementation)));
}

Result<RecordLocator> SegmentWriter::append(const RecordId& id,
                                            std::span<const Byte> payload) {
  if (!impl_) {
    return Result<RecordLocator>::failure(SegmentErrc::invalid_argument);
  }
  if (impl_->is_sealed) {
    return Result<RecordLocator>::failure(SegmentErrc::already_sealed);
  }
  if (all_zero(id) || payload.empty()) {
    return Result<RecordLocator>::failure(SegmentErrc::invalid_argument);
  }
  if (payload.size() > kMaximumRecordSize ||
      payload.size() > std::numeric_limits<std::uint32_t>::max()) {
    return Result<RecordLocator>::failure(SegmentErrc::record_too_large);
  }
  if (impl_->ids.contains(id)) {
    return Result<RecordLocator>::failure(SegmentErrc::duplicate_record);
  }
  if (impl_->pending.size() == std::numeric_limits<std::uint32_t>::max()) {
    return Result<RecordLocator>::failure(SegmentErrc::segment_full);
  }

  const auto payload_length = static_cast<std::uint32_t>(payload.size());
  const auto new_end = impl_->end_offset + kRecordHeaderSize + payload_length +
                       kRecordFooterSize;
  const auto new_count = impl_->pending.size() + 1;
  const auto final_size = new_end + new_count * kIndexEntrySize +
                          kSegmentFooterSize;
  if (final_size > kMaximumSegmentSize) {
    return Result<RecordLocator>::failure(SegmentErrc::segment_full);
  }

  RecordLocator locator{id, impl_->end_offset,
                        impl_->end_offset + kRecordHeaderSize, payload_length,
                        static_cast<std::uint32_t>(impl_->pending.size())};
  const auto payload_crc = crc32c(payload);
  const auto header =
      encode_record_delimiter(kRecordHeaderMagic, locator, payload_crc);
  const auto footer =
      encode_record_delimiter(kRecordFooterMagic, locator, payload_crc);
  if (!write_exact(impl_->temporary_descriptor.get(), header,
                   locator.header_offset) ||
      !write_exact(impl_->temporary_descriptor.get(), payload,
                   locator.payload_offset) ||
      !write_exact(impl_->temporary_descriptor.get(), footer,
                   locator.payload_offset + locator.payload_length)) {
    return Result<RecordLocator>::failure(SegmentErrc::io_error, errno,
                                          locator.header_offset);
  }
  impl_->end_offset = new_end;
  impl_->pending.push_back({locator, payload_crc});
  impl_->ids.insert(id);
  return Result<RecordLocator>::success(locator);
}

Result<SealInfo> SegmentWriter::seal() {
  if (!impl_) {
    return Result<SealInfo>::failure(SegmentErrc::invalid_argument);
  }
  if (impl_->is_sealed) {
    return Result<SealInfo>::failure(SegmentErrc::already_sealed);
  }
  if (impl_->pending.empty()) {
    return Result<SealInfo>::failure(SegmentErrc::invalid_argument);
  }

  std::array<Byte, kSegmentHeaderSize> stored_segment_header{};
  if (!read_exact(impl_->temporary_descriptor.get(), stored_segment_header,
                  0)) {
    return Result<SealInfo>::failure(SegmentErrc::io_error, errno);
  }
  if (!std::equal(kSegmentMagic.begin(), kSegmentMagic.end(),
                  stored_segment_header.begin())) {
    return Result<SealInfo>::failure(SegmentErrc::bad_magic);
  }
  if (get_u32(stored_segment_header, kChecksumOffset) !=
      crc32c(std::span<const Byte>(stored_segment_header)
                 .first(kChecksumOffset))) {
    return Result<SealInfo>::failure(
        SegmentErrc::header_checksum_mismatch, 0, kChecksumOffset);
  }
  if (stored_segment_header != encode_segment_header(impl_->id)) {
    return Result<SealInfo>::failure(SegmentErrc::malformed_segment);
  }

  std::vector<RecordLocator> locators;
  locators.reserve(impl_->pending.size());
  for (const auto& pending : impl_->pending) {
    std::uint32_t delimiter_crc = 0;
    const auto error = validate_record(impl_->temporary_descriptor.get(),
                                       pending.locator, delimiter_crc);
    if (error.code != SegmentErrc::none) {
      return Result<SealInfo>::failure(error.code, error.system_error,
                                       error.offset);
    }
    if (delimiter_crc != pending.payload_crc) {
      return Result<SealInfo>::failure(SegmentErrc::malformed_segment, 0,
                                       pending.locator.header_offset + 52);
    }
    Bytes payload(pending.locator.payload_length);
    if (!read_exact(impl_->temporary_descriptor.get(), payload,
                    pending.locator.payload_offset)) {
      return Result<SealInfo>::failure(SegmentErrc::io_error, errno,
                                       pending.locator.payload_offset);
    }
    if (crc32c(payload) != pending.payload_crc) {
      return Result<SealInfo>::failure(
          SegmentErrc::payload_checksum_mismatch, 0,
          pending.locator.payload_offset);
    }
    locators.push_back(pending.locator);
  }

  const auto index = encode_index(locators);
  const auto segment_size = impl_->end_offset + index.size() +
                            kSegmentFooterSize;
  const auto index_crc = crc32c(index);
  const auto footer = encode_segment_footer(
      impl_->id, segment_size, static_cast<std::uint32_t>(locators.size()),
      impl_->end_offset, index_crc);
  if (!write_exact(impl_->temporary_descriptor.get(), index,
                   impl_->end_offset) ||
      !write_exact(impl_->temporary_descriptor.get(), footer,
                   segment_size - kSegmentFooterSize)) {
    return Result<SealInfo>::failure(SegmentErrc::io_error, errno,
                                     impl_->end_offset);
  }
  if (::ftruncate(impl_->temporary_descriptor.get(),
                  static_cast<off_t>(segment_size)) != 0 ||
      ::fdatasync(impl_->temporary_descriptor.get()) != 0) {
    return Result<SealInfo>::failure(SegmentErrc::io_error, errno);
  }
  if (::fchmod(impl_->temporary_descriptor.get(), 0444) != 0 ||
      ::fsync(impl_->temporary_descriptor.get()) != 0) {
    const int error = errno;
    ::fchmod(impl_->temporary_descriptor.get(), 0600);
    return Result<SealInfo>::failure(SegmentErrc::io_error, error);
  }

  const auto publication = publish_no_replace(
      impl_->directory_descriptor.get(), impl_->temporary_name,
      impl_->final_name);
  if (!publication.published) {
    const int error = publication.error;
    ::fchmod(impl_->temporary_descriptor.get(), 0600);
    const auto code = error == EEXIST ? SegmentErrc::already_exists
                                     : SegmentErrc::io_error;
    return Result<SealInfo>::failure(code, error);
  }
  impl_->is_sealed = true;
  impl_->temporary_descriptor.reset();
  if (publication.error != 0 ||
      ::fsync(impl_->directory_descriptor.get()) != 0) {
    return Result<SealInfo>::failure(
        SegmentErrc::io_error,
        publication.error != 0 ? publication.error : errno);
  }
  return Result<SealInfo>::success(
      {impl_->directory / impl_->final_name, impl_->id, segment_size,
       static_cast<std::uint32_t>(locators.size())});
}

Status SegmentWriter::abort() noexcept {
  if (!impl_) {
    return {};
  }
  if (impl_->is_sealed) {
    impl_.reset();
    return {{SegmentErrc::already_sealed, 0, 0}};
  }
  impl_->temporary_descriptor.reset();
  SegmentError error{};
  if (::unlinkat(impl_->directory_descriptor.get(),
                 impl_->temporary_name.c_str(), 0) != 0 &&
      errno != ENOENT) {
    error = {SegmentErrc::io_error, errno, 0};
  }
  impl_.reset();
  return {error};
}

const std::filesystem::path& SegmentWriter::temporary_path() const noexcept {
  static const std::filesystem::path empty;
  return impl_ ? impl_->temporary_path : empty;
}

std::filesystem::path SegmentWriter::sealed_path() const {
  return impl_ ? impl_->directory / impl_->final_name
               : std::filesystem::path{};
}

std::uint64_t SegmentWriter::segment_id() const noexcept {
  return impl_ ? impl_->id : 0;
}

bool SegmentWriter::sealed() const noexcept {
  return impl_ && impl_->is_sealed;
}

struct SegmentReader::Impl {
  FileDescriptor descriptor;
  std::filesystem::path file_path;
  std::uint64_t id{};
  std::uint64_t file_size{};
  std::vector<RecordLocator> locators;
  std::unordered_map<RecordId, std::size_t, RecordIdHash> by_id;
};

SegmentReader::SegmentReader() noexcept = default;
SegmentReader::~SegmentReader() = default;
SegmentReader::SegmentReader(SegmentReader&&) noexcept = default;
SegmentReader& SegmentReader::operator=(SegmentReader&&) noexcept = default;

SegmentReader::SegmentReader(std::unique_ptr<Impl> implementation) noexcept
    : impl_(std::move(implementation)) {}

Result<SegmentReader> SegmentReader::open(const std::filesystem::path& path) {
  const auto name_id = parse_sealed_filename(path.filename().string());
  if (!name_id || *name_id == 0) {
    return Result<SegmentReader>::failure(SegmentErrc::incomplete_segment);
  }
  FileDescriptor descriptor(::open(path.c_str(), O_RDONLY | O_CLOEXEC |
                                                     O_NOFOLLOW));
  if (!descriptor) {
    return Result<SegmentReader>::failure(SegmentErrc::io_error, errno);
  }
  struct stat metadata {};
  if (::fstat(descriptor.get(), &metadata) != 0) {
    return Result<SegmentReader>::failure(SegmentErrc::io_error, errno);
  }
  if (!S_ISREG(metadata.st_mode)) {
    return Result<SegmentReader>::failure(SegmentErrc::malformed_segment);
  }
  if ((metadata.st_mode & (S_IWUSR | S_IWGRP | S_IWOTH)) != 0) {
    return Result<SegmentReader>::failure(SegmentErrc::not_immutable);
  }
  if (metadata.st_size < 0) {
    return Result<SegmentReader>::failure(SegmentErrc::malformed_segment);
  }
  const auto file_size = static_cast<std::uint64_t>(metadata.st_size);
  if (file_size < kSegmentHeaderSize + kSegmentFooterSize ||
      file_size > kMaximumSegmentSize) {
    return Result<SegmentReader>::failure(SegmentErrc::incomplete_segment);
  }

  std::array<Byte, kSegmentHeaderSize> header{};
  if (!read_exact(descriptor.get(), header, 0)) {
    return Result<SegmentReader>::failure(SegmentErrc::io_error, errno);
  }
  if (!std::equal(kSegmentMagic.begin(), kSegmentMagic.end(), header.begin())) {
    return Result<SegmentReader>::failure(SegmentErrc::bad_magic);
  }
  if (get_u32(header, kChecksumOffset) !=
      crc32c(std::span<const Byte>(header).first(kChecksumOffset))) {
    return Result<SegmentReader>::failure(
        SegmentErrc::header_checksum_mismatch, 0, kChecksumOffset);
  }
  if (get_u16(header, 4) != kFormatVersion) {
    return Result<SegmentReader>::failure(SegmentErrc::unsupported_version, 0,
                                          4);
  }
  const auto segment_id = get_u64(header, 8);
  if (get_u16(header, 6) != kSegmentHeaderSize || segment_id != *name_id ||
      get_u64(header, 16) != kMaximumSegmentSize ||
      get_u32(header, 24) != kRecordHeaderSize ||
      get_u32(header, 28) != kRecordFooterSize ||
      get_u32(header, 32) != kIndexEntrySize ||
      get_u32(header, 36) != kSegmentFooterSize ||
      std::any_of(header.begin() + 40, header.begin() + kChecksumOffset,
                  [](Byte value) { return value != 0; })) {
    return Result<SegmentReader>::failure(SegmentErrc::malformed_segment);
  }

  const auto footer_offset = file_size - kSegmentFooterSize;
  std::array<Byte, kSegmentFooterSize> footer{};
  if (!read_exact(descriptor.get(), footer, footer_offset)) {
    return Result<SegmentReader>::failure(SegmentErrc::io_error, errno,
                                          footer_offset);
  }
  if (!std::equal(kSegmentFooterMagic.begin(), kSegmentFooterMagic.end(),
                  footer.begin())) {
    return Result<SegmentReader>::failure(SegmentErrc::bad_magic, 0,
                                          footer_offset);
  }
  if (get_u32(footer, kChecksumOffset) !=
      crc32c(std::span<const Byte>(footer).first(kChecksumOffset))) {
    return Result<SegmentReader>::failure(
        SegmentErrc::footer_checksum_mismatch, 0,
        footer_offset + kChecksumOffset);
  }
  if (get_u16(footer, 4) != kFormatVersion) {
    return Result<SegmentReader>::failure(SegmentErrc::unsupported_version, 0,
                                          footer_offset + 4);
  }
  const auto record_count = get_u32(footer, 24);
  const auto index_offset = get_u64(footer, 32);
  const auto index_size = static_cast<std::uint64_t>(record_count) *
                          kIndexEntrySize;
  if (get_u16(footer, 6) != kSegmentFooterSize ||
      get_u64(footer, 8) != segment_id || get_u64(footer, 16) != file_size ||
      get_u32(footer, 28) != kIndexEntrySize ||
      get_u64(footer, 40) != index_offset ||
      get_u32(footer, 52) != kSealedFlag || get_u32(footer, 56) != 0 ||
      record_count == 0 || index_offset < kSegmentHeaderSize ||
      index_offset + index_size != footer_offset) {
    return Result<SegmentReader>::failure(SegmentErrc::malformed_segment, 0,
                                          footer_offset);
  }

  std::vector<Byte> index(static_cast<std::size_t>(index_size));
  if (!read_exact(descriptor.get(), index, index_offset)) {
    return Result<SegmentReader>::failure(SegmentErrc::io_error, errno,
                                          index_offset);
  }
  if (crc32c(index) != get_u32(footer, 48)) {
    return Result<SegmentReader>::failure(
        SegmentErrc::index_checksum_mismatch, 0, index_offset);
  }

  auto implementation = std::make_unique<Impl>();
  implementation->descriptor = std::move(descriptor);
  implementation->file_path = path;
  implementation->id = segment_id;
  implementation->file_size = file_size;
  implementation->locators.reserve(record_count);
  std::uint64_t expected_offset = kSegmentHeaderSize;
  for (std::uint32_t sequence = 0; sequence != record_count; ++sequence) {
    const auto entry = std::span<const Byte>(index).subspan(
        static_cast<std::size_t>(sequence) * kIndexEntrySize, kIndexEntrySize);
    RecordLocator locator;
    std::copy_n(entry.begin(), locator.id.size(), locator.id.begin());
    locator.header_offset = get_u64(entry, 32);
    locator.payload_offset = locator.header_offset + kRecordHeaderSize;
    locator.payload_length = get_u32(entry, 40);
    locator.sequence = get_u32(entry, 44);
    const auto next_offset = locator.payload_offset + locator.payload_length +
                             kRecordFooterSize;
    if (all_zero(locator.id) || locator.header_offset != expected_offset ||
        locator.payload_length == 0 ||
        locator.payload_length > kMaximumRecordSize ||
        locator.sequence != sequence || next_offset > index_offset ||
        implementation->by_id.contains(locator.id)) {
      return Result<SegmentReader>::failure(SegmentErrc::malformed_segment, 0,
                                            index_offset +
                                                static_cast<std::uint64_t>(
                                                    sequence) *
                                                    kIndexEntrySize);
    }
    std::uint32_t payload_crc = 0;
    const auto error = validate_record(implementation->descriptor.get(),
                                       locator, payload_crc);
    if (error.code != SegmentErrc::none) {
      return Result<SegmentReader>::failure(error.code, error.system_error,
                                            error.offset);
    }
    implementation->by_id.emplace(locator.id,
                                   implementation->locators.size());
    implementation->locators.push_back(locator);
    expected_offset = next_offset;
  }
  if (expected_offset != index_offset) {
    return Result<SegmentReader>::failure(SegmentErrc::malformed_segment, 0,
                                          expected_offset);
  }
  return Result<SegmentReader>::success(
      SegmentReader(std::move(implementation)));
}

Result<std::vector<std::filesystem::path>> SegmentReader::discover(
    const std::filesystem::path& directory) {
  std::error_code error;
  std::filesystem::directory_iterator iterator(directory, error);
  if (error) {
    return Result<std::vector<std::filesystem::path>>::failure(
        SegmentErrc::io_error, error.value());
  }
  std::vector<std::filesystem::path> paths;
  for (const auto& entry : iterator) {
    const auto candidate = entry.path();
    if (!parse_sealed_filename(candidate.filename().string())) {
      continue;
    }
    auto reader = open(candidate);
    if (!reader) {
      return Result<std::vector<std::filesystem::path>>::failure(
          reader.error().code, reader.error().system_error,
          reader.error().offset);
    }
    paths.push_back(candidate);
  }
  std::sort(paths.begin(), paths.end());
  return Result<std::vector<std::filesystem::path>>::success(std::move(paths));
}

Result<RecordLocator> SegmentReader::lookup(const RecordId& id) const {
  if (!impl_) {
    return Result<RecordLocator>::failure(SegmentErrc::invalid_argument);
  }
  const auto iterator = impl_->by_id.find(id);
  if (iterator == impl_->by_id.end()) {
    return Result<RecordLocator>::failure(SegmentErrc::not_found);
  }
  return Result<RecordLocator>::success(impl_->locators[iterator->second]);
}

Result<Bytes> SegmentReader::read(const RecordId& id) const {
  auto locator = lookup(id);
  if (!locator) {
    return Result<Bytes>::failure(locator.error().code,
                                  locator.error().system_error,
                                  locator.error().offset);
  }
  return read(locator.value());
}

Result<Bytes> SegmentReader::read(const RecordLocator& locator) const {
  if (!impl_) {
    return Result<Bytes>::failure(SegmentErrc::invalid_argument);
  }
  const auto known = impl_->by_id.find(locator.id);
  if (known == impl_->by_id.end()) {
    return Result<Bytes>::failure(SegmentErrc::not_found);
  }
  if (impl_->locators[known->second] != locator) {
    return Result<Bytes>::failure(SegmentErrc::invalid_argument);
  }
  struct stat metadata {};
  if (::fstat(impl_->descriptor.get(), &metadata) != 0) {
    return Result<Bytes>::failure(SegmentErrc::io_error, errno);
  }
  if (metadata.st_size < 0 ||
      static_cast<std::uint64_t>(metadata.st_size) != impl_->file_size ||
      (metadata.st_mode & (S_IWUSR | S_IWGRP | S_IWOTH)) != 0) {
    return Result<Bytes>::failure(SegmentErrc::not_immutable);
  }
  std::uint32_t expected_crc = 0;
  auto error = validate_record(impl_->descriptor.get(), locator, expected_crc);
  if (error.code != SegmentErrc::none) {
    return Result<Bytes>::failure(error.code, error.system_error, error.offset);
  }
  Bytes payload(locator.payload_length);
  if (!read_exact(impl_->descriptor.get(), payload, locator.payload_offset)) {
    return Result<Bytes>::failure(SegmentErrc::io_error, errno,
                                  locator.payload_offset);
  }
  if (crc32c(payload) != expected_crc) {
    return Result<Bytes>::failure(SegmentErrc::payload_checksum_mismatch, 0,
                                  locator.payload_offset);
  }
  std::uint32_t second_crc = 0;
  error = validate_record(impl_->descriptor.get(), locator, second_crc);
  if (error.code != SegmentErrc::none) {
    return Result<Bytes>::failure(error.code, error.system_error, error.offset);
  }
  if (second_crc != expected_crc || ::fstat(impl_->descriptor.get(), &metadata) != 0 ||
      metadata.st_size < 0 ||
      static_cast<std::uint64_t>(metadata.st_size) != impl_->file_size ||
      (metadata.st_mode & (S_IWUSR | S_IWGRP | S_IWOTH)) != 0) {
    return Result<Bytes>::failure(SegmentErrc::not_immutable);
  }
  return Result<Bytes>::success(std::move(payload));
}

std::span<const RecordLocator> SegmentReader::records() const noexcept {
  return impl_ ? std::span<const RecordLocator>(impl_->locators)
               : std::span<const RecordLocator>{};
}

std::uint64_t SegmentReader::segment_id() const noexcept {
  return impl_ ? impl_->id : 0;
}

std::uint64_t SegmentReader::size() const noexcept {
  return impl_ ? impl_->file_size : 0;
}

const std::filesystem::path& SegmentReader::path() const noexcept {
  static const std::filesystem::path empty;
  return impl_ ? impl_->file_path : empty;
}

}  // namespace harnessfs::store::segment
