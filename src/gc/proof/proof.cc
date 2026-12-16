#include <harnessfs/gc/proof/proof.hpp>

#include <harnessfs/format/v2.hpp>
#include <harnessfs/platform/crypto/blake3.hpp>
#include <harnessfs/platform/crypto/crc32c.hpp>

#include <algorithm>
#include <array>
#include <atomic>
#include <cerrno>
#include <cstddef>
#include <fcntl.h>
#include <limits>
#include <span>
#include <string>
#include <system_error>
#include <vector>

#include <sys/file.h>
#include <sys/stat.h>
#include <sys/types.h>
#include <unistd.h>

namespace harnessfs::gc::proof {
namespace {

using Bytes = std::vector<std::uint8_t>;
constexpr std::array<std::uint8_t, 4> kIntentJournalV2Magic{'H', 'F', 'G', 'I'};
constexpr format::SchemaVersion kIntentJournalV2Version{2, 0};
constexpr std::size_t kIntentPayloadV2Size = 592;
constexpr std::size_t kIntentFrameV2Size =
    format::detail::kFramePrefixSize + kIntentPayloadV2Size +
    format::detail::kFrameChecksumSize;  // 608 B
constexpr std::size_t kLegacyV1RecordSize = format::kLegacyGcProofRecordSize;
constexpr std::string_view kProofFpDomain{"HFS-GC-PROOF-FP-v2\0", 19};
constexpr std::string_view kAuthFpDomain{"HFS-GC-AUTH-FP-v2\0", 18};

template <class Value>
bool all_zero(const Value& value) noexcept {
  return std::all_of(value.begin(), value.end(),
                     [](auto byte) { return byte == 0; });
}

bool valid_id(const IntentId& value) noexcept { return !all_zero(value); }

bool valid_target(const ObjectGeneration& target) noexcept {
  return !all_zero(target.content_id) && target.generation != 0;
}

bool valid_tombstone(const Tombstone& tombstone) noexcept {
  return valid_target(tombstone.target) && tombstone.tombstone_sequence != 0 &&
         tombstone.not_before_sequence >= tombstone.tombstone_sequence &&
         tombstone.cluster_epoch != 0;
}

std::uint8_t population(std::uint64_t value) noexcept {
  std::uint8_t result = 0;
  while (value != 0) {
    result = static_cast<std::uint8_t>(result + (value & 1U));
    value >>= 1U;
  }
  return result;
}

void hash_target(platform::crypto::Blake3Hasher& hasher,
                 const ObjectGeneration& target) noexcept {
  hasher.update(target.content_id);
  hasher.update_le64(target.generation);
}

void hash_fence(platform::crypto::Blake3Hasher& hasher,
                const ReferenceFence& fence) noexcept {
  hasher.update_le64(fence.checked_at_sequence);
  hasher.update_le64(fence.references);
}

class Writer {
 public:
  void u8(std::uint8_t value) { bytes_.push_back(value); }
  void u64(std::uint64_t value) {
    for (unsigned shift = 0; shift != 64; shift += 8) {
      u8(static_cast<std::uint8_t>(value >> shift));
    }
  }
  template <std::size_t Size>
  void fixed(const std::array<std::uint8_t, Size>& value) {
    bytes_.insert(bytes_.end(), value.begin(), value.end());
  }
  [[nodiscard]] const Bytes& bytes() const noexcept { return bytes_; }

 private:
  Bytes bytes_;
};

class Reader {
 public:
  explicit Reader(std::span<const std::uint8_t> bytes) : bytes_(bytes) {}

  bool u8(std::uint8_t& value) noexcept {
    if (offset_ == bytes_.size()) return false;
    value = bytes_[offset_++];
    return true;
  }
  bool u64(std::uint64_t& value) noexcept {
    value = 0;
    for (unsigned shift = 0; shift != 64; shift += 8) {
      std::uint8_t byte{};
      if (!u8(byte)) return false;
      value |= static_cast<std::uint64_t>(byte) << shift;
    }
    return true;
  }
  template <std::size_t Size>
  bool fixed(std::array<std::uint8_t, Size>& value) noexcept {
    if (bytes_.size() - offset_ < value.size()) return false;
    std::copy_n(bytes_.begin() + static_cast<std::ptrdiff_t>(offset_),
                value.size(), value.begin());
    offset_ += value.size();
    return true;
  }
  [[nodiscard]] bool done() const noexcept { return offset_ == bytes_.size(); }

 private:
  std::span<const std::uint8_t> bytes_;
  std::size_t offset_{};
};

void append_target(Writer& output, const ObjectGeneration& target) {
  output.fixed(target.content_id);
  output.u64(target.generation);
}

bool read_target(Reader& input, ObjectGeneration& target) noexcept {
  return input.fixed(target.content_id) && input.u64(target.generation);
}

void append_fence(Writer& output, const ReferenceFence& fence) {
  output.u64(fence.checked_at_sequence);
  output.u64(fence.references);
}

bool read_fence(Reader& input, ReferenceFence& fence) noexcept {
  return input.u64(fence.checked_at_sequence) && input.u64(fence.references);
}

void append_tombstone(Writer& output, const Tombstone& tombstone) {
  append_target(output, tombstone.target);
  output.u64(tombstone.tombstone_sequence);
  output.u64(tombstone.not_before_sequence);
  output.u64(tombstone.cluster_epoch);
}

bool read_tombstone(Reader& input, Tombstone& tombstone) noexcept {
  return read_target(input, tombstone.target) &&
         input.u64(tombstone.tombstone_sequence) &&
         input.u64(tombstone.not_before_sequence) &&
         input.u64(tombstone.cluster_epoch);
}

void append_proof(Writer& output, const ReachabilityProof& proof) {
  append_target(output, proof.target);
  output.u64(proof.tombstone_sequence);
  output.u64(proof.cluster_epoch);
  output.u64(proof.membership_epoch);
  output.u64(proof.metadata_term);
  output.u64(proof.frozen_sequence);
  output.u64(proof.reader_epoch);
  output.u64(proof.grace_drained_epoch);
  append_fence(output, proof.snapshots);
  append_fence(output, proof.open_pins);
  append_fence(output, proof.directory_versions);
  append_fence(output, proof.manifests);
  append_fence(output, proof.locators);
  output.fixed(proof.frozen_state_digest);
}

bool read_proof(Reader& input, ReachabilityProof& proof) noexcept {
  return read_target(input, proof.target) &&
         input.u64(proof.tombstone_sequence) &&
         input.u64(proof.cluster_epoch) &&
         input.u64(proof.membership_epoch) &&
         input.u64(proof.metadata_term) &&
         input.u64(proof.frozen_sequence) && input.u64(proof.reader_epoch) &&
         input.u64(proof.grace_drained_epoch) &&
         read_fence(input, proof.snapshots) &&
         read_fence(input, proof.open_pins) &&
         read_fence(input, proof.directory_versions) &&
         read_fence(input, proof.manifests) &&
         read_fence(input, proof.locators) &&
         input.fixed(proof.frozen_state_digest);
}

void append_authorization(Writer& output,
                          const QuorumAuthorization& authorization) {
  output.fixed(authorization.intent_id);
  output.fixed(authorization.proof_digest);
  output.u64(authorization.cluster_epoch);
  output.u64(authorization.membership_epoch);
  output.u64(authorization.metadata_term);
  output.u64(authorization.commit_sequence);
  output.u64(authorization.voter_bitmap);
  output.u8(authorization.voter_count);
  output.u8(authorization.configuration_voters);
  output.u8(authorization.quorum_size);
  for (unsigned index = 0; index != 5; ++index) output.u8(0);
  output.fixed(authorization.configuration_digest);
}

bool read_authorization(Reader& input,
                        QuorumAuthorization& authorization) noexcept {
  std::array<std::uint8_t, 5> reserved{};
  return input.fixed(authorization.intent_id) &&
         input.fixed(authorization.proof_digest) &&
         input.u64(authorization.cluster_epoch) &&
         input.u64(authorization.membership_epoch) &&
         input.u64(authorization.metadata_term) &&
         input.u64(authorization.commit_sequence) &&
         input.u64(authorization.voter_bitmap) &&
         input.u8(authorization.voter_count) &&
         input.u8(authorization.configuration_voters) &&
         input.u8(authorization.quorum_size) && input.fixed(reserved) &&
         all_zero(reserved) &&
         input.fixed(authorization.configuration_digest);
}

void append_receipt(Writer& output, const DeletionReceipt& receipt) {
  output.fixed(receipt.intent_id);
  append_target(output, receipt.target);
  output.fixed(receipt.authorization_digest);
  output.fixed(receipt.storage_node);
  output.u64(receipt.receipt_sequence);
  output.u8(static_cast<std::uint8_t>(receipt.outcome));
  for (unsigned index = 0; index != 7; ++index) output.u8(0);
}

bool read_receipt(Reader& input, DeletionReceipt& receipt) noexcept {
  std::uint8_t outcome{};
  std::array<std::uint8_t, 7> reserved{};
  if (!input.fixed(receipt.intent_id) || !read_target(input, receipt.target) ||
      !input.fixed(receipt.authorization_digest) ||
      !input.fixed(receipt.storage_node) ||
      !input.u64(receipt.receipt_sequence) || !input.u8(outcome) ||
      !input.fixed(reserved) || !all_zero(reserved)) {
    return false;
  }
  receipt.outcome = (outcome == 0 && receipt.receipt_sequence == 0)
                        ? ReceiptOutcome::deleted
                        : static_cast<ReceiptOutcome>(outcome);
  return true;
}

Bytes encode_body(const IntentRecord& record) {
  Writer output;
  output.u8(static_cast<std::uint8_t>(record.phase));
  for (unsigned index = 0; index != 7; ++index) output.u8(0);
  output.fixed(record.intent_id);
  append_tombstone(output, record.tombstone);
  append_proof(output, record.proof);
  append_authorization(output, record.authorization);
  append_receipt(output, record.receipt);
  return output.bytes();
}

Bytes encode(const IntentRecord& record) {
  const auto body = encode_body(record);
  return format::detail::encode_framed_with(
      kIntentJournalV2Magic, kIntentJournalV2Version, body.size(),
      [&](format::Writer& w) { w.raw(body); });
}

bool valid_receipt(const IntentRecord& record) noexcept {
  return record.receipt.intent_id == record.intent_id &&
         record.receipt.target == record.tombstone.target &&
         record.receipt.authorization_digest ==
             fingerprint(record.authorization) &&
         !all_zero(record.receipt.storage_node) &&
         record.receipt.receipt_sequence != 0 &&
         (record.receipt.outcome == ReceiptOutcome::deleted ||
          record.receipt.outcome == ReceiptOutcome::already_deleted);
}

Errc validate_record(const IntentRecord& record) noexcept {
  if (!valid_id(record.intent_id) || !valid_tombstone(record.tombstone)) {
    return Errc::invalid_argument;
  }
  const ReachabilityProof empty_proof{};
  const QuorumAuthorization empty_authorization{};
  const DeletionReceipt empty_receipt{};
  if (record.phase == IntentPhase::prepared) {
    return record.proof == empty_proof &&
                   record.authorization == empty_authorization &&
                   record.receipt == empty_receipt
               ? Errc::none
               : Errc::corrupt_state;
  }
  if (record.phase != IntentPhase::authorized &&
      record.phase != IntentPhase::complete) {
    return Errc::corrupt_state;
  }
  const auto proof_error = validate(record.tombstone, record.proof);
  if (proof_error != Errc::none) return Errc::corrupt_state;
  const auto authorization_error =
      validate(record.intent_id, record.proof, record.authorization);
  if (authorization_error != Errc::none) return Errc::corrupt_state;
  if (record.phase == IntentPhase::authorized) {
    return record.receipt == empty_receipt ? Errc::none : Errc::corrupt_state;
  }
  return valid_receipt(record) ? Errc::none : Errc::corrupt_state;
}

Result<IntentRecord> decode_body(std::span<const std::uint8_t> payload) {
  Reader input(payload);
  IntentRecord record;
  std::uint8_t phase{};
  std::array<std::uint8_t, 7> reserved{};
  if (!input.u8(phase) || !input.fixed(reserved) || !all_zero(reserved) ||
      !input.fixed(record.intent_id) ||
      !read_tombstone(input, record.tombstone) ||
      !read_proof(input, record.proof) ||
      !read_authorization(input, record.authorization) ||
      !read_receipt(input, record.receipt) || !input.done()) {
    return Result<IntentRecord>::failure(Errc::corrupt_state);
  }
  record.phase = static_cast<IntentPhase>(phase);
  const auto error = validate_record(record);
  return error == Errc::none
             ? Result<IntentRecord>::success(record)
             : Result<IntentRecord>::failure(error);
}

Result<IntentRecord> decode(std::span<const std::uint8_t> bytes) {
  if (bytes.size() >= format::kLegacyGcProofMagic.size() &&
      std::equal(format::kLegacyGcProofMagic.begin(),
                 format::kLegacyGcProofMagic.begin() + 6, bytes.begin())) {
    return decode_legacy_hfs_gcp_v1_record(bytes);
  }
  auto frame = format::detail::decode_frame(
      bytes, kIntentJournalV2Magic, {2, 0, 0}, kIntentPayloadV2Size);
  if (!frame) {
    if (frame.error().code == format::FormatErrc::unsupported_version) {
      return Result<IntentRecord>::failure(Errc::unsupported_version);
    }
    return Result<IntentRecord>::failure(Errc::corrupt_state);
  }
  if (frame.value().payload.size() != kIntentPayloadV2Size) {
    return Result<IntentRecord>::failure(Errc::corrupt_state);
  }
  return decode_body(frame.value().payload);
}

std::string hex(const IntentId& id) {
  constexpr char digits[] = "0123456789abcdef";
  std::string output;
  output.reserve(id.size() * 2);
  for (auto byte : id) {
    output.push_back(digits[byte >> 4U]);
    output.push_back(digits[byte & 0x0fU]);
  }
  return output;
}

std::string state_name(const IntentId& id) {
  return "gc-intent-" + hex(id) + ".state";
}

bool read_exact(int descriptor, std::span<std::uint8_t> output) noexcept {
  std::size_t offset = 0;
  while (offset != output.size()) {
    const auto count = ::pread(descriptor, output.data() + offset,
                               output.size() - offset,
                               static_cast<off_t>(offset));
    if (count < 0 && errno == EINTR) continue;
    if (count <= 0) return false;
    offset += static_cast<std::size_t>(count);
  }
  return true;
}

bool write_exact(int descriptor,
                 std::span<const std::uint8_t> input) noexcept {
  std::size_t offset = 0;
  while (offset != input.size()) {
    const auto count = ::write(descriptor, input.data() + offset,
                               input.size() - offset);
    if (count < 0 && errno == EINTR) continue;
    if (count <= 0) return false;
    offset += static_cast<std::size_t>(count);
  }
  return true;
}

template <class T>
Result<T> failure(const Error& error) {
  return Result<T>::failure(error.code, error.system_error, error.detail);
}

bool trips(FaultHook& hook, CutPoint point) {
  return hook && hook(point);
}

}  // namespace

Digest256 fingerprint(const ReachabilityProof& proof) noexcept {
  platform::crypto::Blake3Hasher hasher;
  hasher.update(kProofFpDomain);
  hash_target(hasher, proof.target);
  hasher.update_le64(proof.tombstone_sequence);
  hasher.update_le64(proof.cluster_epoch);
  hasher.update_le64(proof.membership_epoch);
  hasher.update_le64(proof.metadata_term);
  hasher.update_le64(proof.frozen_sequence);
  hasher.update_le64(proof.reader_epoch);
  hasher.update_le64(proof.grace_drained_epoch);
  hash_fence(hasher, proof.snapshots);
  hash_fence(hasher, proof.open_pins);
  hash_fence(hasher, proof.directory_versions);
  hash_fence(hasher, proof.manifests);
  hash_fence(hasher, proof.locators);
  hasher.update(proof.frozen_state_digest);
  return hasher.finalize();
}

Digest256 fingerprint(
    const QuorumAuthorization& authorization) noexcept {
  platform::crypto::Blake3Hasher hasher;
  hasher.update(kAuthFpDomain);
  hasher.update(authorization.intent_id);
  hasher.update(authorization.proof_digest);
  hasher.update_le64(authorization.cluster_epoch);
  hasher.update_le64(authorization.membership_epoch);
  hasher.update_le64(authorization.metadata_term);
  hasher.update_le64(authorization.commit_sequence);
  hasher.update_le64(authorization.voter_bitmap);
  const std::array<std::uint8_t, 3> counts{
      authorization.voter_count,
      authorization.configuration_voters,
      authorization.quorum_size,
  };
  hasher.update(counts);
  hasher.update(authorization.configuration_digest);
  return hasher.finalize();
}

Result<IntentRecord> decode_legacy_hfs_gcp_v1_record(
    std::span<const std::uint8_t> bytes) {
  auto legacy = format::decode_legacy_hfs_gcp_v1(bytes);
  if (!legacy) {
    if (legacy.error().code == format::FormatErrc::unsupported_version) {
      return Result<IntentRecord>::failure(Errc::unsupported_version);
    }
    return Result<IntentRecord>::failure(Errc::corrupt_state);
  }
  return decode_body(bytes.subspan(
      format::kLegacyGcProofMagic.size(),
      kLegacyV1RecordSize - format::kLegacyGcProofMagic.size() - 4));
}

Errc validate(const Tombstone& tombstone,
              const ReachabilityProof& proof) noexcept {
  if (!valid_tombstone(tombstone)) return Errc::invalid_argument;
  if (proof.target != tombstone.target ||
      proof.tombstone_sequence != tombstone.tombstone_sequence ||
      proof.cluster_epoch != tombstone.cluster_epoch ||
      proof.membership_epoch == 0 || proof.metadata_term == 0 ||
      proof.frozen_sequence == 0 || proof.reader_epoch == 0 ||
      all_zero(proof.frozen_state_digest)) {
    return Errc::stale_proof;
  }
  const std::array<ReferenceFence, 5> fences{
      proof.snapshots, proof.open_pins, proof.directory_versions,
      proof.manifests, proof.locators};
  if (std::any_of(fences.begin(), fences.end(), [&](const auto& fence) {
        return fence.checked_at_sequence != proof.frozen_sequence;
      })) {
    return Errc::stale_proof;
  }
  if (proof.frozen_sequence < tombstone.not_before_sequence ||
      proof.grace_drained_epoch < proof.reader_epoch ||
      std::any_of(fences.begin(), fences.end(),
                  [](const auto& fence) { return fence.references != 0; })) {
    return Errc::incomplete_proof;
  }
  return Errc::none;
}

Errc validate(const IntentId& intent_id, const ReachabilityProof& proof,
              const QuorumAuthorization& authorization) noexcept {
  if (!valid_id(intent_id)) return Errc::invalid_argument;
  if (authorization.intent_id != intent_id ||
      authorization.proof_digest != fingerprint(proof) ||
      authorization.cluster_epoch != proof.cluster_epoch ||
      authorization.membership_epoch != proof.membership_epoch ||
      authorization.metadata_term < proof.metadata_term ||
      authorization.commit_sequence < proof.frozen_sequence ||
      authorization.configuration_voters < 2 ||
      authorization.configuration_voters > 64 ||
      authorization.quorum_size !=
          authorization.configuration_voters / 2U + 1U ||
      authorization.voter_count != population(authorization.voter_bitmap) ||
      authorization.voter_count < authorization.quorum_size ||
      (authorization.configuration_voters < 64 &&
       (authorization.voter_bitmap >>
        authorization.configuration_voters) != 0) ||
      all_zero(authorization.configuration_digest)) {
    return Errc::quorum_rejected;
  }
  return Errc::none;
}

struct FileIntentJournal::Impl {
  std::filesystem::path path;
  int directory{-1};
  int lock{-1};
  std::atomic<std::uint64_t> serial{1};

  ~Impl() {
    if (lock >= 0) ::close(lock);
    if (directory >= 0) ::close(directory);
  }
};

FileIntentJournal::FileIntentJournal() noexcept = default;
FileIntentJournal::~FileIntentJournal() = default;
FileIntentJournal::FileIntentJournal(FileIntentJournal&&) noexcept = default;
FileIntentJournal& FileIntentJournal::operator=(
    FileIntentJournal&&) noexcept = default;

FileIntentJournal::FileIntentJournal(
    std::unique_ptr<Impl> implementation) noexcept
    : impl_(std::move(implementation)) {}

Result<FileIntentJournal> FileIntentJournal::open(
    const std::filesystem::path& state_directory) {
  if (state_directory.empty()) {
    return Result<FileIntentJournal>::failure(Errc::invalid_argument);
  }
  std::error_code error;
  std::filesystem::create_directories(state_directory, error);
  if (error || !std::filesystem::is_directory(state_directory, error) || error) {
    return Result<FileIntentJournal>::failure(Errc::io_error, error.value());
  }
  auto implementation = std::make_unique<Impl>();
  implementation->path = state_directory;
  implementation->directory = ::open(
      state_directory.c_str(), O_RDONLY | O_DIRECTORY | O_CLOEXEC | O_NOFOLLOW);
  if (implementation->directory < 0) {
    return Result<FileIntentJournal>::failure(Errc::io_error, errno);
  }
  implementation->lock = ::openat(
      implementation->directory, ".gc-proof.lock",
      O_RDWR | O_CREAT | O_CLOEXEC | O_NOFOLLOW, 0600);
  if (implementation->lock < 0) {
    return Result<FileIntentJournal>::failure(Errc::io_error, errno);
  }
  if (::flock(implementation->lock, LOCK_EX | LOCK_NB) != 0) {
    return Result<FileIntentJournal>::failure(
        errno == EWOULDBLOCK ? Errc::busy : Errc::io_error, errno);
  }
  return Result<FileIntentJournal>::success(
      FileIntentJournal(std::move(implementation)));
}

Result<std::optional<IntentRecord>> FileIntentJournal::load(
    const IntentId& intent_id) const {
  if (!impl_ || !valid_id(intent_id)) {
    return Result<std::optional<IntentRecord>>::failure(
        Errc::invalid_argument);
  }
  const auto name = state_name(intent_id);
  const int descriptor = ::openat(impl_->directory, name.c_str(),
                                  O_RDONLY | O_CLOEXEC | O_NOFOLLOW);
  if (descriptor < 0) {
    if (errno == ENOENT) {
      return Result<std::optional<IntentRecord>>::success(std::nullopt);
    }
    return Result<std::optional<IntentRecord>>::failure(Errc::io_error, errno);
  }
  struct stat metadata {};
  const bool stat_ok = ::fstat(descriptor, &metadata) == 0 &&
                       S_ISREG(metadata.st_mode) &&
                       (metadata.st_size ==
                            static_cast<off_t>(kIntentFrameV2Size) ||
                        metadata.st_size ==
                            static_cast<off_t>(kLegacyV1RecordSize));
  Bytes bytes(stat_ok ? static_cast<std::size_t>(metadata.st_size) : 0U);
  const bool valid_file = stat_ok && read_exact(descriptor, bytes);
  const int read_error = valid_file ? 0 : errno;
  const bool closed = ::close(descriptor) == 0;
  if (!valid_file || !closed) {
    return Result<std::optional<IntentRecord>>::failure(
        valid_file ? Errc::io_error : Errc::corrupt_state,
        valid_file ? errno : read_error);
  }
  auto record = decode(bytes);
  if (!record) return failure<std::optional<IntentRecord>>(record.error());
  if (record.value().intent_id != intent_id) {
    return Result<std::optional<IntentRecord>>::failure(Errc::corrupt_state);
  }
  return Result<std::optional<IntentRecord>>::success(
      std::optional<IntentRecord>{std::move(record).value()});
}

Status FileIntentJournal::store(const IntentRecord& record) {
  if (!impl_) return Status::failure(Errc::invalid_argument);
  const auto record_error = validate_record(record);
  if (record_error != Errc::none) return Status::failure(record_error);
  auto existing = load(record.intent_id);
  if (!existing) {
    return Status::failure(existing.error().code,
                           existing.error().system_error,
                           existing.error().detail);
  }
  if (existing.value()) {
    if (existing.value()->tombstone != record.tombstone ||
        static_cast<std::uint8_t>(record.phase) <
            static_cast<std::uint8_t>(existing.value()->phase)) {
      return Status::failure(Errc::intent_conflict);
    }
    if (existing.value()->phase == IntentPhase::complete) {
      return *existing.value() == record
                 ? Status::success()
                 : Status::failure(Errc::intent_conflict);
    }
  }
  const auto bytes = encode(record);
  if (bytes.size() != kIntentFrameV2Size) {
    return Status::failure(Errc::corrupt_state);
  }
  const auto name = state_name(record.intent_id);
  const auto temporary = ".gc-intent.tmp-" + std::to_string(::getpid()) +
                         "-" + std::to_string(impl_->serial.fetch_add(1));
  const int descriptor = ::openat(
      impl_->directory, temporary.c_str(),
      O_WRONLY | O_CREAT | O_EXCL | O_CLOEXEC | O_NOFOLLOW, 0600);
  if (descriptor < 0) return Status::failure(Errc::io_error, errno);
#if defined(__APPLE__)
  bool written = write_exact(descriptor, bytes) && ::fsync(descriptor) == 0;
#else
  bool written = write_exact(descriptor, bytes) && ::fdatasync(descriptor) == 0;
#endif
  int saved_error = written ? 0 : errno;
  if (::close(descriptor) != 0 && written) {
    written = false;
    saved_error = errno;
  }
  if (!written || ::renameat(impl_->directory, temporary.c_str(),
                             impl_->directory, name.c_str()) != 0 ||
      ::fsync(impl_->directory) != 0) {
    if (saved_error == 0) saved_error = errno;
    static_cast<void>(::unlinkat(impl_->directory, temporary.c_str(), 0));
    return Status::failure(Errc::io_error, saved_error);
  }
  return Status::success();
}

std::filesystem::path FileIntentJournal::state_path(
    const IntentId& intent_id) const {
  return impl_ ? impl_->path / state_name(intent_id)
               : std::filesystem::path{};
}

Coordinator::Coordinator(FileIntentJournal& journal, MetadataQuorum& metadata,
                         DeletionTarget& target) noexcept
    : journal_(&journal), metadata_(&metadata), target_(&target) {}

Result<GcReport> Coordinator::start(const IntentId& intent_id,
                                    const Tombstone& tombstone,
                                    FaultHook fault_hook) {
  if (!valid_id(intent_id) || !valid_tombstone(tombstone)) {
    return Result<GcReport>::failure(Errc::invalid_argument);
  }
  auto loaded = journal_->load(intent_id);
  if (!loaded) return failure<GcReport>(loaded.error());
  if (loaded.value()) {
    if (loaded.value()->tombstone != tombstone) {
      return Result<GcReport>::failure(Errc::intent_conflict);
    }
    return drive(*loaded.value(), true, fault_hook);
  }
  IntentRecord record;
  record.intent_id = intent_id;
  record.tombstone = tombstone;
  const auto stored = journal_->store(record);
  if (!stored) return failure<GcReport>(stored.error);
  if (trips(fault_hook, CutPoint::intent_durable)) {
    return Result<GcReport>::failure(Errc::injected_crash);
  }
  return drive(record, false, fault_hook);
}

Result<GcReport> Coordinator::resume(const IntentId& intent_id,
                                     FaultHook fault_hook) {
  auto loaded = journal_->load(intent_id);
  if (!loaded) return failure<GcReport>(loaded.error());
  if (!loaded.value()) return Result<GcReport>::failure(Errc::no_intent);
  return drive(*loaded.value(), true, fault_hook);
}

Result<GcReport> Coordinator::drive(IntentRecord record, bool resumed,
                                    FaultHook& fault_hook) {
  if (record.phase == IntentPhase::complete) {
    return Result<GcReport>::success(
        {record.intent_id, record.phase, resumed, true, record.receipt});
  }
  auto proof = metadata_->freeze(record.tombstone);
  if (!proof) return failure<GcReport>(proof.error());
  const auto proof_error = validate(record.tombstone, proof.value());
  if (proof_error != Errc::none) {
    return Result<GcReport>::failure(proof_error);
  }
  if (trips(fault_hook, CutPoint::proof_frozen)) {
    return Result<GcReport>::failure(Errc::injected_crash);
  }
  auto authorization = metadata_->commit(record.intent_id, proof.value());
  if (!authorization) return failure<GcReport>(authorization.error());
  const auto authorization_error =
      validate(record.intent_id, proof.value(), authorization.value());
  if (authorization_error != Errc::none) {
    return Result<GcReport>::failure(authorization_error);
  }
  record.phase = IntentPhase::authorized;
  record.proof = proof.value();
  record.authorization = authorization.value();
  record.receipt = {};
  const auto authorized = journal_->store(record);
  if (!authorized) return failure<GcReport>(authorized.error);
  if (trips(fault_hook, CutPoint::authorization_durable)) {
    return Result<GcReport>::failure(Errc::injected_crash);
  }
  if (trips(fault_hook, CutPoint::before_delete)) {
    return Result<GcReport>::failure(Errc::injected_crash);
  }
  auto current = metadata_->confirm_current(
      record.tombstone, record.proof, record.authorization);
  if (!current) return failure<GcReport>(current.error());
  if (!current.value()) {
    return Result<GcReport>::failure(Errc::stale_authorization);
  }
  DeleteCommand command{record.tombstone, fingerprint(record.proof),
                        record.authorization};
  auto receipt = target_->erase_once(command);
  if (!receipt) return failure<GcReport>(receipt.error());
  record.receipt = receipt.value();
  if (!valid_receipt(record)) {
    return Result<GcReport>::failure(Errc::receipt_mismatch);
  }
  if (trips(fault_hook, CutPoint::target_deleted)) {
    return Result<GcReport>::failure(Errc::injected_crash);
  }
  record.phase = IntentPhase::complete;
  const auto completed = journal_->store(record);
  if (!completed) return failure<GcReport>(completed.error);
  if (trips(fault_hook, CutPoint::receipt_durable)) {
    return Result<GcReport>::failure(Errc::injected_crash);
  }
  return Result<GcReport>::success(
      {record.intent_id, record.phase, resumed, true, record.receipt});
}

}  // namespace harnessfs::gc::proof
