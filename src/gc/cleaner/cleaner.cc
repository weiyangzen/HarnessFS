#include <harnessfs/gc/cleaner/cleaner.hpp>

#include <harnessfs/format/v2.hpp>
#include <harnessfs/platform/crypto/blake3.hpp>
#include <harnessfs/platform/crypto/crc32c.hpp>
#include <harnessfs/platform/wal/wal.hpp>

#include <algorithm>
#include <array>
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
#include <string_view>
#include <system_error>
#include <unordered_map>
#include <utility>
#include <vector>

#include <fcntl.h>
#include <sys/stat.h>
#if defined(__linux__)
#include <sys/syscall.h>
#endif
#include <sys/types.h>
#include <unistd.h>

namespace harnessfs::gc::cleaner {
namespace {

using Byte = store::segment::Byte;
using RecordId = store::segment::RecordId;
using RecordLocator = store::segment::RecordLocator;

constexpr std::array<Byte, 4> kIntentMagic{'H', 'F', 'C', 'L'};
constexpr std::uint16_t kIntentVersion = 1;
constexpr std::size_t kIntentSize = 160;
constexpr std::size_t kIntentChecksumOffset = 156;
constexpr std::string_view kIntentName = "segment-cleaner.intent";
constexpr std::string_view kLockName = "segment-cleaner.lock";

enum class DurablePhase : std::uint32_t {
  selected = 1,
  copied = 2,
  relocated = 3,
  authorized = 4,
  forgotten = 5,
  retired = 6,
  unlinked = 7,
};

struct Intent {
  DurablePhase phase{DurablePhase::selected};
  CleanRequest request;
  std::uint64_t starting_generation{};
  std::uint64_t committed_generation{};
  std::uint64_t copied_records{};
  std::uint64_t copied_bytes{};
  std::uint64_t skipped_records{};
  std::array<std::uint64_t, 4> digest{};
};

struct RecordIdHash {
  std::size_t operator()(const RecordId& id) const noexcept {
    return std::hash<std::string_view>{}(std::string_view(
        reinterpret_cast<const char*>(id.data()), id.size()));
  }
};

struct BudgetLeaseGuard {
  platform::ports::SchedulerBudgetPort* scheduler{nullptr};
  std::uint64_t lease_id{0};
  bool active{false};
  ~BudgetLeaseGuard() {
    if (active && scheduler != nullptr) {
      static_cast<void>(scheduler->release_budget(lease_id));
    }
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

CleanerError from_wal(const platform::wal::WalError& error) {
  if (error.code == platform::wal::WalErrc::lock_busy) {
    return {CleanerErrc::busy, error.sys_errno};
  }
  return {CleanerErrc::io_error, error.sys_errno};
}

std::string hexadecimal_id(std::uint64_t id) {
  std::ostringstream output;
  output << std::hex << std::nouppercase << std::setw(16)
         << std::setfill('0') << id;
  return output.str();
}

std::string segment_name(std::uint64_t id) {
  return "segment-" + hexadecimal_id(id) + ".hfsseg";
}

std::string retired_name(const CleanRequest& request) {
  return ".segment-cleaner-retired-" + hexadecimal_id(request.source_segment) +
         "-" + hexadecimal_id(request.target_segment);
}

std::array<Byte, kIntentSize> encode_intent(const Intent& intent) {
  std::array<Byte, kIntentSize> output{};
  std::copy(kIntentMagic.begin(), kIntentMagic.end(), output.begin());
  put_u16(output, 4, kIntentVersion);
  put_u16(output, 6, static_cast<std::uint16_t>(kIntentSize));
  put_u32(output, 8, static_cast<std::uint32_t>(intent.phase));
  put_u64(output, 16, intent.request.source_segment);
  put_u64(output, 24, intent.request.target_segment);
  put_u64(output, 32, intent.starting_generation);
  put_u64(output, 40, intent.committed_generation);
  put_u64(output, 48, intent.copied_records);
  put_u64(output, 56, intent.copied_bytes);
  put_u64(output, 64, intent.skipped_records);
  for (std::size_t index = 0; index != intent.digest.size(); ++index) {
    put_u64(output, 72 + index * 8, intent.digest[index]);
  }
  put_u32(output, kIntentChecksumOffset,
          platform::crypto::crc32c(
              std::span<const Byte>(output).first(kIntentChecksumOffset)));
  return output;
}

Result<Intent> decode_intent(std::span<const Byte> input,
                             const CleanerLimits& limits) {
  if (input.size() != kIntentSize ||
      !std::equal(kIntentMagic.begin(), kIntentMagic.end(), input.begin()) ||
      get_u32(input, kIntentChecksumOffset) !=
          platform::crypto::crc32c(input.first(kIntentChecksumOffset))) {
    return Result<Intent>::failure(CleanerErrc::corrupt_intent);
  }
  if (get_u16(input, 4) != kIntentVersion) {
    return Result<Intent>::failure(CleanerErrc::unsupported_version, 0, 4);
  }
  const auto phase_value = get_u32(input, 8);
  Intent intent;
  intent.phase = static_cast<DurablePhase>(phase_value);
  intent.request.source_segment = get_u64(input, 16);
  intent.request.target_segment = get_u64(input, 24);
  intent.starting_generation = get_u64(input, 32);
  intent.committed_generation = get_u64(input, 40);
  intent.copied_records = get_u64(input, 48);
  intent.copied_bytes = get_u64(input, 56);
  intent.skipped_records = get_u64(input, 64);
  for (std::size_t index = 0; index != intent.digest.size(); ++index) {
    intent.digest[index] = get_u64(input, 72 + index * 8);
  }
  const bool reserved_zero = std::all_of(
      input.begin() + 12, input.begin() + 16,
      [](Byte value) { return value == 0; }) &&
      std::all_of(input.begin() + 104,
                  input.begin() + kIntentChecksumOffset,
                  [](Byte value) { return value == 0; });
  if (get_u16(input, 6) != kIntentSize || !reserved_zero ||
      phase_value < static_cast<std::uint32_t>(DurablePhase::selected) ||
      phase_value > static_cast<std::uint32_t>(DurablePhase::unlinked) ||
      intent.request.source_segment == 0 ||
      intent.request.target_segment <= intent.request.source_segment ||
      intent.copied_records > limits.maximum_records ||
      intent.copied_bytes > limits.maximum_live_bytes) {
    return Result<Intent>::failure(CleanerErrc::corrupt_intent);
  }
  return Result<Intent>::success(intent);
}

CleanerError from_segment(const store::segment::SegmentError& error) {
  if (error.code == store::segment::SegmentErrc::io_error) {
    return {CleanerErrc::io_error, error.system_error, error.offset};
  }
  return {CleanerErrc::corrupt_segment, error.system_error, error.offset};
}

CleanerError from_index(const store::index::IndexError& error) {
  using IndexErrc = store::index::IndexErrc;
  switch (error.code) {
    case IndexErrc::resource_limit:
      return {CleanerErrc::resource_limit, error.system_error, error.offset};
    case IndexErrc::io_error:
      return {CleanerErrc::io_error, error.system_error, error.offset};
    case IndexErrc::corrupt_checkpoint:
    case IndexErrc::corrupt_wal:
    case IndexErrc::unsupported_version:
      return {CleanerErrc::locator_conflict, error.system_error, error.offset};
    case IndexErrc::none:
    case IndexErrc::invalid_argument:
    case IndexErrc::already_indexed:
    case IndexErrc::not_found:
      return {CleanerErrc::locator_conflict, error.system_error, error.offset};
  }
  return {CleanerErrc::locator_conflict, error.system_error, error.offset};
}

template <class T>
Result<T> failure(const CleanerError& error) {
  return Result<T>::failure(error.code, error.system_error, error.detail,
                            error.cut_point);
}

Result<std::array<std::uint64_t, 4>> digest_records(
    const store::segment::SegmentReader& reader,
    std::span<const RecordLocator> records) {
  platform::crypto::Blake3Hasher hasher;
  hasher.update(std::string_view{"HFS-CLEANER-DIGEST-V2"});
  hasher.update_le64(records.size());
  for (const auto& record : records) {
    hasher.update(record.id);
    hasher.update_le64(record.header_offset);
    hasher.update_le64(record.payload_offset);
    hasher.update_le32(record.payload_length);
    auto payload = reader.read(record);
    if (!payload) {
      return failure<std::array<std::uint64_t, 4>>(
          from_segment(payload.error()));
    }
    hasher.update(payload.value());
  }
  const auto raw = hasher.finalize();
  std::array<std::uint64_t, 4> digest{};
  for (std::size_t i = 0; i != digest.size(); ++i) {
    digest[i] = get_u64(raw, i * 8);
  }
  return Result<std::array<std::uint64_t, 4>>::success(digest);
}

bool contains_segment(const store::index::DurableIndex& index,
                      std::uint64_t segment_id) {
  const auto segments = index.segments();
  return std::binary_search(segments.begin(), segments.end(), segment_id);
}

bool path_exists(const std::filesystem::path& path, std::error_code& error) {
  const bool exists = std::filesystem::exists(path, error);
  return exists && !error;
}

}  // namespace

struct SegmentCleaner::Impl {
  std::filesystem::path segments_path;
  std::filesystem::path state_path;
  CleanerLimits limits;
  CleanerDependencies deps;
  store::index::DurableIndex* index{};
  platform::wal::UniqueFd segment_directory;
  platform::wal::UniqueFd state_directory;
  platform::wal::FileLock lock;
  std::optional<Intent> intent;

  [[nodiscard]] std::filesystem::path source_path() const {
    return segments_path / segment_name(intent->request.source_segment);
  }
  [[nodiscard]] std::filesystem::path target_path() const {
    return segments_path / segment_name(intent->request.target_segment);
  }
  [[nodiscard]] std::filesystem::path retired_path() const {
    return segments_path / retired_name(intent->request);
  }

  [[nodiscard]] CleanerError persist() {
    const auto bytes = encode_intent(*intent);
    const auto st = platform::wal::write_atomic_file(
        state_directory.get(), kIntentName,
        std::as_bytes(std::span<const Byte>(bytes)), "cln-intent",
        platform::wal::SyncMode::full_barrier);
    return st ? CleanerError{} : from_wal(st.error());
  }

  [[nodiscard]] CleanerError clear_intent() {
    if (::unlinkat(state_directory.get(), kIntentName.data(), 0) != 0 &&
        errno != ENOENT) {
      return {CleanerErrc::io_error, errno};
    }
    const auto sync_st = platform::wal::sync_dir(
        state_directory.get(), platform::wal::SyncMode::full_barrier);
    if (!sync_st) return from_wal(sync_st.error());
    intent.reset();
    return {};
  }

  [[nodiscard]] std::optional<CleanerError> inject(
      const FaultHook& hook, CutPoint point) const {
    if (hook && hook(point)) {
      return CleanerError{CleanerErrc::injected_crash, 0,
                          static_cast<std::uint64_t>(point), point};
    }
    return std::nullopt;
  }

  [[nodiscard]] Result<bool> is_record_manifest_referenced(
      const RecordLocator& record,
      const store::segment::SegmentReader* source) const {
    if (deps.manifest_reader == nullptr) return Result<bool>::success(true);
    std::optional<std::pair<format::Digest256, std::uint64_t>> obj_ref;
    if (auto rcpt = index->lookup_receipt(record.id); rcpt) {
      if (rcpt.value().data_generation != 0 &&
          !std::all_of(rcpt.value().object_id.begin(),
                       rcpt.value().object_id.end(),
                       [](Byte b) { return b == 0; })) {
        obj_ref = {rcpt.value().object_id, rcpt.value().data_generation};
      }
    }
    if (!obj_ref && source != nullptr &&
        record.payload_length >= format::kPersistentV2FrameSize) {
      auto bytes = source->read(record);
      if (!bytes) return failure<bool>(from_segment(bytes.error()));
      if (std::equal(format::kPersistentMagic.begin(),
                     format::kPersistentMagic.end(), bytes.value().begin())) {
        auto hdr = format::decode_persistent_v2(
            std::span<const Byte>(bytes.value())
                .first(format::kPersistentV2FrameSize),
            format::kWave6V22FullMask, format::kWave6V22FullMask);
        if (hdr) {
          obj_ref = {hdr.value().object_id, hdr.value().data_generation};
        }
      }
    }
    if (!obj_ref) return Result<bool>::success(true);
    auto ref = deps.manifest_reader->is_object_referenced(
        obj_ref->first, obj_ref->second);
    if (!ref) {
      if (ref.error().code == platform::ports::PortErrc::not_found) {
        return Result<bool>::success(false);
      }
      return Result<bool>::failure(CleanerErrc::io_error, ref.error().sys_errno,
                                   ref.error().detail);
    }
    return Result<bool>::success(ref.value());
  }

  [[nodiscard]] CleanerError no_source_locators() const {
    std::optional<store::segment::SegmentReader> source;
    for (const auto& entry : index->entries()) {
      if (entry.segment_id != intent->request.source_segment) continue;
      if (deps.manifest_reader == nullptr) {
        return {CleanerErrc::locator_conflict, 0,
                intent->request.source_segment};
      }
      if (!source &&
          !index->lookup_receipt(entry.record.id) &&
          entry.record.payload_length >= format::kPersistentV2FrameSize) {
        auto opened = store::segment::SegmentReader::open(source_path());
        if (!opened) return from_segment(opened.error());
        source.emplace(std::move(opened).value());
      }
      auto ref = is_record_manifest_referenced(
          entry.record, source ? &*source : nullptr);
      if (!ref) return ref.error();
      if (ref.value()) {
        return {CleanerErrc::locator_conflict, 0,
                intent->request.source_segment};
      }
    }
    return {};
  }

  [[nodiscard]] Result<std::vector<RecordLocator>> live_records(
      const store::segment::SegmentReader& source) const {
    if (source.records().size() > limits.maximum_records) {
      return Result<std::vector<RecordLocator>>::failure(
          CleanerErrc::resource_limit, 0, source.records().size());
    }
    std::vector<RecordLocator> live;
    live.reserve(source.records().size());
    for (const auto& record : source.records()) {
      auto location = index->lookup(record.id);
      if (!location) {
        if (location.error().code == store::index::IndexErrc::not_found) {
          continue;
        }
        return failure<std::vector<RecordLocator>>(from_index(location.error()));
      }
      if (location.value().segment_id != intent->request.source_segment) {
        continue;
      }
      if (location.value().record != record) {
        return Result<std::vector<RecordLocator>>::failure(
            CleanerErrc::locator_conflict, 0,
            intent->request.source_segment);
      }
      if (deps.manifest_reader != nullptr) {
        auto ref = is_record_manifest_referenced(record, &source);
        if (!ref) return failure<std::vector<RecordLocator>>(ref.error());
        if (!ref.value()) continue;
      }
      live.push_back(record);
    }
    return Result<std::vector<RecordLocator>>::success(std::move(live));
  }

  [[nodiscard]] CleanerError validate_target_payloads(
      const store::segment::SegmentReader& source,
      const store::segment::SegmentReader& target) const {
    if (target.segment_id() != intent->request.target_segment ||
        target.records().size() > limits.maximum_records) {
      return {CleanerErrc::target_conflict, 0,
              intent->request.target_segment};
    }
    for (const auto& target_record : target.records()) {
      auto source_record = source.lookup(target_record.id);
      if (!source_record) return {CleanerErrc::target_conflict};
      auto source_payload = source.read(source_record.value());
      auto target_payload = target.read(target_record);
      if (!source_payload) return from_segment(source_payload.error());
      if (!target_payload) return from_segment(target_payload.error());
      if (source_payload.value() != target_payload.value()) {
        return {CleanerErrc::target_conflict, 0,
                intent->request.target_segment};
      }
    }
    return {};
  }

  [[nodiscard]] CleanerError target_matches_live(
      const store::segment::SegmentReader& source,
      const store::segment::SegmentReader& target,
      std::span<const RecordLocator> live) const {
    if (target.records().size() != live.size()) {
      return {CleanerErrc::target_conflict, 0,
              intent->request.target_segment};
    }
    std::unordered_map<RecordId, std::uint32_t, RecordIdHash> expected;
    expected.reserve(live.size());
    for (const auto& record : live) {
      expected.emplace(record.id, record.payload_length);
    }
    for (const auto& record : target.records()) {
      const auto found = expected.find(record.id);
      if (found == expected.end() || found->second != record.payload_length) {
        return {CleanerErrc::target_conflict, 0,
                intent->request.target_segment};
      }
    }
    return validate_target_payloads(source, target);
  }

  [[nodiscard]] CleanerError check_live_limits(
      std::span<const RecordLocator> records) const {
    std::uint64_t bytes = 0;
    for (const auto& record : records) {
      if (record.payload_length > limits.maximum_live_bytes - bytes) {
        return {CleanerErrc::resource_limit, 0, record.payload_length};
      }
      bytes += record.payload_length;
    }
    return {};
  }

  [[nodiscard]] CleanerError set_copy_metrics(
      const store::segment::SegmentReader& digest_reader,
      std::span<const RecordLocator> records,
      std::uint64_t source_record_count) {
    std::uint64_t bytes = 0;
    for (const auto& record : records) {
      if (record.payload_length > limits.maximum_live_bytes - bytes) {
        return {CleanerErrc::resource_limit, 0, record.payload_length};
      }
      bytes += record.payload_length;
    }
    auto computed = digest_records(digest_reader, records);
    if (!computed) return computed.error();
    intent->copied_records = records.size();
    intent->copied_bytes = bytes;
    intent->skipped_records = source_record_count - records.size();
    intent->digest = computed.value();
    return {};
  }

  [[nodiscard]] CleanerError verify_stored_target(
      const store::segment::SegmentReader& source,
      const store::segment::SegmentReader& target) const {
    if (auto error = validate_target_payloads(source, target);
        error.code != CleanerErrc::none) {
      return error;
    }
    std::uint64_t bytes = 0;
    for (const auto& record : target.records()) bytes += record.payload_length;
    auto computed = digest_records(target, target.records());
    if (!computed) return computed.error();
    if (target.records().size() != intent->copied_records ||
        bytes != intent->copied_bytes ||
        computed.value() != intent->digest) {
      return {CleanerErrc::target_conflict, 0,
              intent->request.target_segment};
    }
    return {};
  }

  [[nodiscard]] CleanerError verify_target_metrics(
      const store::segment::SegmentReader& target) const {
    std::uint64_t bytes = 0;
    for (const auto& record : target.records()) {
      if (record.payload_length > limits.maximum_live_bytes - bytes) {
        return {CleanerErrc::resource_limit, 0, record.payload_length};
      }
      bytes += record.payload_length;
      auto current = index->lookup(record.id);
      if (!current || current.value().segment_id < target.segment_id()) {
        return {CleanerErrc::locator_conflict, 0, target.segment_id()};
      }
    }
    auto computed = digest_records(target, target.records());
    if (!computed) return computed.error();
    if (target.segment_id() != intent->request.target_segment ||
        target.records().size() != intent->copied_records ||
        bytes != intent->copied_bytes ||
        computed.value() != intent->digest) {
      return {CleanerErrc::target_conflict, 0,
              intent->request.target_segment};
    }
    return {};
  }

  [[nodiscard]] CleanerError reclamation_preconditions() const {
    if (auto error = no_source_locators(); error.code != CleanerErrc::none) {
      return error;
    }
    if (intent->copied_records == 0) return {};
    auto target = store::segment::SegmentReader::open(target_path());
    if (!target) return from_segment(target.error());
    return verify_target_metrics(target.value());
  }

  [[nodiscard]] CleanerError remove_target_temporaries() const {
    const auto prefix = segment_name(intent->request.target_segment) + ".tmp-";
    std::error_code filesystem_error;
    std::filesystem::directory_iterator iterator(segments_path,
                                                 filesystem_error);
    if (filesystem_error) {
      return {CleanerErrc::io_error, filesystem_error.value()};
    }
    const std::filesystem::directory_iterator end;
    bool removed = false;
    while (iterator != end) {
      const auto name = iterator->path().filename().string();
      if (name.starts_with(prefix)) {
        if (::unlinkat(segment_directory.get(), name.c_str(), 0) != 0 &&
            errno != ENOENT) {
          return {CleanerErrc::io_error, errno};
        }
        removed = true;
      }
      iterator.increment(filesystem_error);
      if (filesystem_error) {
        return {CleanerErrc::io_error, filesystem_error.value()};
      }
    }
    if (removed) {
      const auto sync_st = platform::wal::sync_dir(
          segment_directory.get(), platform::wal::SyncMode::full_barrier);
      if (!sync_st) return from_wal(sync_st.error());
    }
    return {};
  }

  [[nodiscard]] CleanerError forget_and_evict_source(std::uint64_t source_segment) {
    if (contains_segment(*index, source_segment)) {
      const auto status = index->forget_segment(source_segment);
      if (!status) return from_index(status.error);
    }
    if (deps.on_forget_evict_readers) {
      if (auto err = deps.on_forget_evict_readers(source_segment);
          err.code != CleanerErrc::none) {
        return err;
      }
    }
    if (deps.storage_target != nullptr) {
      const auto st = deps.storage_target->forget_segment(source_segment);
      if (!st && st.error().code != platform::ports::PortErrc::not_found) {
        return {CleanerErrc::io_error, st.error().sys_errno, st.error().detail};
      }
    }
    return {};
  }

  [[nodiscard]] CleanerError retire_source() {
    struct stat source_metadata {};
    struct stat retired_metadata {};
    const auto source = segment_name(intent->request.source_segment);
    const auto retired = retired_name(intent->request);
    const bool source_exists =
        ::fstatat(segment_directory.get(), source.c_str(), &source_metadata,
                  AT_SYMLINK_NOFOLLOW) == 0;
    const int source_error = source_exists ? 0 : errno;
    const bool retired_exists =
        ::fstatat(segment_directory.get(), retired.c_str(), &retired_metadata,
                  AT_SYMLINK_NOFOLLOW) == 0;
    const int retired_error = retired_exists ? 0 : errno;
    if ((!source_exists && source_error != ENOENT) ||
        (!retired_exists && retired_error != ENOENT)) {
      return {CleanerErrc::io_error,
              source_error != ENOENT ? source_error : retired_error};
    }
    if (source_exists && retired_exists) {
      if (source_metadata.st_dev != retired_metadata.st_dev ||
          source_metadata.st_ino != retired_metadata.st_ino) {
        return {CleanerErrc::target_conflict};
      }
      if (::unlinkat(segment_directory.get(), source.c_str(), 0) != 0) {
        return {CleanerErrc::io_error, errno};
      }
      const auto sync_st = platform::wal::sync_dir(
          segment_directory.get(), platform::wal::SyncMode::full_barrier);
      return sync_st ? CleanerError{} : from_wal(sync_st.error());
    }
    if (!source_exists && retired_exists) return {};
    if (!source_exists) return {CleanerErrc::source_not_found};

#if defined(__linux__) && defined(SYS_renameat2) && defined(RENAME_NOREPLACE)
    if (::syscall(SYS_renameat2, segment_directory.get(), source.c_str(),
                  segment_directory.get(), retired.c_str(),
                  RENAME_NOREPLACE) != 0) {
      return {errno == EEXIST ? CleanerErrc::target_conflict
                              : CleanerErrc::io_error,
              errno};
    }
#else
    if (::linkat(segment_directory.get(), source.c_str(),
                 segment_directory.get(), retired.c_str(), 0) != 0) {
      return {errno == EEXIST ? CleanerErrc::target_conflict
                              : CleanerErrc::io_error,
              errno};
    }
    if (const auto sync_st = platform::wal::sync_dir(
            segment_directory.get(), platform::wal::SyncMode::full_barrier);
        !sync_st) {
      return from_wal(sync_st.error());
    }
    if (::unlinkat(segment_directory.get(), source.c_str(), 0) != 0) {
      return {CleanerErrc::io_error, errno};
    }
#endif
    const auto sync_st = platform::wal::sync_dir(
        segment_directory.get(), platform::wal::SyncMode::full_barrier);
    return sync_st ? CleanerError{} : from_wal(sync_st.error());
  }

  [[nodiscard]] Result<CleanReport> run(ReclamationGate& gate,
                                        const FaultHook& hook,
                                        bool resumed) {
    CleanReport report;
    report.request = intent->request;
    report.resumed = resumed;

    if (intent->phase == DurablePhase::selected) {
      std::error_code filesystem_error;
      if (!path_exists(source_path(), filesystem_error)) {
        return Result<CleanReport>::failure(
            filesystem_error ? CleanerErrc::io_error
                             : CleanerErrc::source_not_found,
            filesystem_error.value());
      }
      auto source = store::segment::SegmentReader::open(source_path());
      if (!source) return failure<CleanReport>(from_segment(source.error()));

      const bool target_in_index =
          contains_segment(*index, intent->request.target_segment);
      const bool target_exists = path_exists(target_path(), filesystem_error);
      if (filesystem_error) {
        return Result<CleanReport>::failure(CleanerErrc::io_error,
                                            filesystem_error.value());
      }
      if (target_exists) {
        auto target = store::segment::SegmentReader::open(target_path());
        if (!target) return failure<CleanReport>(from_segment(target.error()));
        if (target_in_index) {
          if (auto error = validate_target_payloads(source.value(),
                                                    target.value());
              error.code != CleanerErrc::none) {
            return failure<CleanReport>(error);
          }
          if (auto error = no_source_locators();
              error.code != CleanerErrc::none) {
            return failure<CleanReport>(error);
          }
        } else {
          auto live = live_records(source.value());
          if (!live) return failure<CleanReport>(live.error());
          if (auto error = target_matches_live(source.value(), target.value(),
                                               live.value());
              error.code != CleanerErrc::none) {
            return failure<CleanReport>(error);
          }
        }
        if (auto error = set_copy_metrics(target.value(),
                                          target.value().records(),
                                          source.value().records().size());
            error.code != CleanerErrc::none) {
          return failure<CleanReport>(error);
        }
      } else {
        if (target_in_index) {
          return Result<CleanReport>::failure(
              CleanerErrc::target_conflict, 0,
              intent->request.target_segment);
        }
        if (auto error = remove_target_temporaries();
            error.code != CleanerErrc::none) {
          return failure<CleanReport>(error);
        }
        auto live = live_records(source.value());
        if (!live) return failure<CleanReport>(live.error());
        if (auto error = check_live_limits(live.value());
            error.code != CleanerErrc::none) {
          return failure<CleanReport>(error);
        }
        if (!live.value().empty()) {
          auto writer = store::segment::SegmentWriter::create(
              segments_path, intent->request.target_segment);
          if (!writer) return failure<CleanReport>(from_segment(writer.error()));
          for (const auto& record : live.value()) {
            BudgetLeaseGuard lease_guard;
            if (deps.metrics_budget != nullptr) {
              const auto fg =
                  deps.metrics_budget->metrics().foreground_latency();
              const std::uint64_t req_bytes = std::clamp<std::uint64_t>(
                  record.payload_length, 1, 4ULL * 1024ULL * 1024ULL);
              auto grant =
                  deps.metrics_budget->scheduler_budget().try_acquire_budget(
                      {platform::ports::BackgroundTier::cleaner_gc, req_bytes,
                       1, fg.p99_nanoseconds});
              if (!grant) {
                return Result<CleanReport>::failure(
                    grant.error().code == platform::ports::PortErrc::overloaded
                        ? CleanerErrc::throttled
                        : CleanerErrc::io_error,
                    grant.error().sys_errno, grant.error().detail);
              }
              lease_guard.scheduler = &deps.metrics_budget->scheduler_budget();
              lease_guard.lease_id = grant.value().lease_id;
              lease_guard.active = true;
            }
            auto payload = source.value().read(record);
            if (!payload) {
              return failure<CleanReport>(from_segment(payload.error()));
            }
            auto copied = writer.value().append(record.id, payload.value());
            if (!copied) {
              return failure<CleanReport>(from_segment(copied.error()));
            }
            if (auto injected = inject(hook, CutPoint::record_copied)) {
              return failure<CleanReport>(*injected);
            }
          }
          auto sealed = writer.value().seal();
          if (!sealed) {
            return failure<CleanReport>(from_segment(sealed.error()));
          }
          if (auto injected = inject(hook, CutPoint::target_sealed)) {
            return failure<CleanReport>(*injected);
          }
          auto sealed_target = store::segment::SegmentReader::open(target_path());
          if (!sealed_target) {
            return failure<CleanReport>(from_segment(sealed_target.error()));
          }
          if (auto error = set_copy_metrics(sealed_target.value(),
                                            sealed_target.value().records(),
                                            source.value().records().size());
              error.code != CleanerErrc::none) {
            return failure<CleanReport>(error);
          }
        } else {
          if (auto error = set_copy_metrics(source.value(), {},
                                            source.value().records().size());
              error.code != CleanerErrc::none) {
            return failure<CleanReport>(error);
          }
        }
      }
      intent->phase = DurablePhase::copied;
      if (auto error = persist(); error.code != CleanerErrc::none) {
        return failure<CleanReport>(error);
      }
    }

    if (intent->phase == DurablePhase::copied) {
      std::optional<store::segment::SegmentReader> source;
      std::optional<store::segment::SegmentReader> target;
      auto opened_source = store::segment::SegmentReader::open(source_path());
      if (!opened_source) {
        return failure<CleanReport>(from_segment(opened_source.error()));
      }
      source.emplace(std::move(opened_source).value());
      if (intent->copied_records != 0) {
        auto opened_target = store::segment::SegmentReader::open(target_path());
        if (!opened_target) {
          return failure<CleanReport>(from_segment(opened_target.error()));
        }
        target.emplace(std::move(opened_target).value());
        if (auto error = verify_stored_target(*source, *target);
            error.code != CleanerErrc::none) {
          return failure<CleanReport>(error);
        }
        if (!contains_segment(*index, intent->request.target_segment)) {
          const auto status = index->commit_segment(
              intent->request.target_segment, target->records());
          if (!status) return failure<CleanReport>(from_index(status.error));
        }
      }
      if (auto error = no_source_locators();
          error.code != CleanerErrc::none) {
        return failure<CleanReport>(error);
      }
      if (auto injected = inject(hook, CutPoint::locators_committed)) {
        return failure<CleanReport>(*injected);
      }
      intent->committed_generation = index->generation();
      intent->phase = DurablePhase::relocated;
      if (auto error = persist(); error.code != CleanerErrc::none) {
        return failure<CleanReport>(error);
      }
    }

    if (intent->phase == DurablePhase::relocated) {
      if (auto error = reclamation_preconditions();
          error.code != CleanerErrc::none) {
        return failure<CleanReport>(error);
      }
      intent->committed_generation = index->generation();
      const ReclamationProof proof{
          intent->request, intent->committed_generation,
          intent->copied_records, intent->copied_bytes, intent->digest};
      if (!gate.grace_elapsed(proof)) {
        report.phase = CleanPhase::awaiting_grace;
        report.copied_records = intent->copied_records;
        report.skipped_records = intent->skipped_records;
        report.copied_bytes = intent->copied_bytes;
        report.locator_generation = intent->committed_generation;
        return Result<CleanReport>::success(report);
      }
      if (index->generation() != intent->committed_generation) {
        return Result<CleanReport>::failure(CleanerErrc::locator_conflict);
      }
      intent->phase = DurablePhase::authorized;
      if (auto error = persist(); error.code != CleanerErrc::none) {
        return failure<CleanReport>(error);
      }
      if (auto injected = inject(hook, CutPoint::reclamation_authorized)) {
        return failure<CleanReport>(*injected);
      }
    }

    if (intent->phase == DurablePhase::authorized) {
      if (auto error = reclamation_preconditions();
          error.code != CleanerErrc::none) {
        return failure<CleanReport>(error);
      }
      if (auto error = forget_and_evict_source(intent->request.source_segment);
          error.code != CleanerErrc::none) {
        return failure<CleanReport>(error);
      }
      if (auto injected = inject(hook, CutPoint::source_forgotten)) {
        return failure<CleanReport>(*injected);
      }
      intent->phase = DurablePhase::forgotten;
      if (auto error = persist(); error.code != CleanerErrc::none) {
        return failure<CleanReport>(error);
      }
    }

    if (intent->phase == DurablePhase::forgotten) {
      if (auto error = no_source_locators();
          error.code != CleanerErrc::none) {
        return failure<CleanReport>(error);
      }
      if (auto error =
              forget_and_evict_source(intent->request.source_segment);
          error.code != CleanerErrc::none) {
        return failure<CleanReport>(error);
      }
      if (auto error = retire_source(); error.code != CleanerErrc::none) {
        return failure<CleanReport>(error);
      }
      if (auto injected = inject(hook, CutPoint::source_retired)) {
        return failure<CleanReport>(*injected);
      }
      intent->phase = DurablePhase::retired;
      if (auto error = persist(); error.code != CleanerErrc::none) {
        return failure<CleanReport>(error);
      }
    }

    if (intent->phase == DurablePhase::retired) {
      if (contains_segment(*index, intent->request.source_segment)) {
        return Result<CleanReport>::failure(CleanerErrc::locator_conflict);
      }
      const auto retired = retired_name(intent->request);
      if (::unlinkat(segment_directory.get(), retired.c_str(), 0) != 0 &&
          errno != ENOENT) {
        return Result<CleanReport>::failure(CleanerErrc::io_error, errno);
      }
      if (const auto sync_st = platform::wal::sync_dir(
              segment_directory.get(), platform::wal::SyncMode::full_barrier);
          !sync_st) {
        return failure<CleanReport>(from_wal(sync_st.error()));
      }
      if (auto injected = inject(hook, CutPoint::source_unlinked)) {
        return failure<CleanReport>(*injected);
      }
      intent->phase = DurablePhase::unlinked;
      if (auto error = persist(); error.code != CleanerErrc::none) {
        return failure<CleanReport>(error);
      }
    }

    report.phase = CleanPhase::complete;
    report.copied_records = intent->copied_records;
    report.skipped_records = intent->skipped_records;
    report.copied_bytes = intent->copied_bytes;
    report.locator_generation = intent->committed_generation;
    report.reclaimed = true;
    if (auto error = clear_intent(); error.code != CleanerErrc::none) {
      return failure<CleanReport>(error);
    }
    if (auto injected = inject(hook, CutPoint::intent_cleared)) {
      return failure<CleanReport>(*injected);
    }
    return Result<CleanReport>::success(report);
  }
};

SegmentCleaner::SegmentCleaner() noexcept = default;
SegmentCleaner::~SegmentCleaner() = default;
SegmentCleaner::SegmentCleaner(SegmentCleaner&&) noexcept = default;
SegmentCleaner& SegmentCleaner::operator=(SegmentCleaner&&) noexcept = default;

SegmentCleaner::SegmentCleaner(std::unique_ptr<Impl> implementation) noexcept
    : impl_(std::move(implementation)) {}

Result<SegmentCleaner> SegmentCleaner::open(
    const std::filesystem::path& segment_directory,
    const std::filesystem::path& state_directory,
    store::index::DurableIndex& locator_index, CleanerLimits limits) {
  return open(segment_directory, state_directory, locator_index, limits, {});
}

Result<SegmentCleaner> SegmentCleaner::open(
    const std::filesystem::path& segment_directory,
    const std::filesystem::path& state_directory,
    store::index::DurableIndex& locator_index, CleanerLimits limits,
    CleanerDependencies dependencies) {
  if (segment_directory.empty() || state_directory.empty() ||
      limits.maximum_records == 0 || limits.maximum_live_bytes == 0 ||
      locator_index.state_directory().empty()) {
    return Result<SegmentCleaner>::failure(CleanerErrc::invalid_argument);
  }
  std::error_code filesystem_error;
  if (!std::filesystem::is_directory(segment_directory, filesystem_error)) {
    return Result<SegmentCleaner>::failure(
        filesystem_error ? CleanerErrc::io_error
                         : CleanerErrc::invalid_argument,
        filesystem_error.value());
  }

  auto seg_dir = platform::wal::open_directory_nofollow(
      segment_directory, false, platform::wal::SyncMode::full_barrier);
  if (!seg_dir) return failure<SegmentCleaner>(from_wal(seg_dir.error()));
  auto st_dir = platform::wal::open_directory_nofollow(
      state_directory, true, platform::wal::SyncMode::full_barrier);
  if (!st_dir) return failure<SegmentCleaner>(from_wal(st_dir.error()));
  static_cast<void>(platform::wal::sweep_temp_orphans(
      st_dir.value().get(), platform::wal::SyncMode::full_barrier));

  auto file_lock = platform::wal::FileLock::acquire(
      st_dir.value().get(), kLockName,
      platform::wal::LockMode::exclusive_nonblocking);
  if (!file_lock) return failure<SegmentCleaner>(from_wal(file_lock.error()));

  auto implementation = std::make_unique<Impl>();
  implementation->segments_path = segment_directory;
  implementation->state_path = state_directory;
  implementation->limits = limits;
  implementation->deps = std::move(dependencies);
  implementation->index = &locator_index;
  implementation->segment_directory = std::move(seg_dir).value();
  implementation->state_directory = std::move(st_dir).value();
  implementation->lock = std::move(file_lock).value();

  auto input = platform::wal::openat_readonly_nofollow(
      implementation->state_directory.get(), kIntentName);
  if (!input) {
    if (input.error().code != platform::wal::WalErrc::not_found) {
      return failure<SegmentCleaner>(from_wal(input.error()));
    }
  } else {
    struct stat metadata {};
    if (::fstat(input.value().get(), &metadata) != 0) {
      return Result<SegmentCleaner>::failure(CleanerErrc::io_error, errno);
    }
    if (!S_ISREG(metadata.st_mode) || metadata.st_size != kIntentSize) {
      return Result<SegmentCleaner>::failure(CleanerErrc::corrupt_intent);
    }
    std::array<Byte, kIntentSize> bytes{};
    const auto rd = platform::wal::pread_all(
        input.value().get(),
        std::as_writable_bytes(std::span<Byte>(bytes)), 0);
    if (!rd) return failure<SegmentCleaner>(from_wal(rd.error()));
    auto decoded = decode_intent(bytes, limits);
    if (!decoded) return failure<SegmentCleaner>(decoded.error());
    implementation->intent.emplace(std::move(decoded).value());
  }
  return Result<SegmentCleaner>::success(
      SegmentCleaner(std::move(implementation)));
}

Result<CleanReport> SegmentCleaner::clean(CleanRequest request,
                                          ReclamationGate& gate,
                                          FaultHook fault_hook) {
  if (!impl_ || request.source_segment == 0 ||
      request.target_segment <= request.source_segment) {
    return Result<CleanReport>::failure(CleanerErrc::invalid_argument);
  }
  if (impl_->intent) {
    if (impl_->intent->request != request) {
      return Result<CleanReport>::failure(CleanerErrc::busy);
    }
    return impl_->run(gate, fault_hook, true);
  }
  const auto segments = impl_->index->segments();
  if (!std::binary_search(segments.begin(), segments.end(),
                          request.source_segment)) {
    return Result<CleanReport>::failure(CleanerErrc::not_eligible, 0,
                                        request.source_segment);
  }
  if (!segments.empty() && request.target_segment <= segments.back()) {
    return Result<CleanReport>::failure(CleanerErrc::target_conflict, 0,
                                        request.target_segment);
  }
  std::error_code filesystem_error;
  if (std::filesystem::exists(
          impl_->segments_path / segment_name(request.target_segment),
          filesystem_error) ||
      std::filesystem::exists(
          impl_->segments_path / retired_name(request), filesystem_error)) {
    return Result<CleanReport>::failure(CleanerErrc::target_conflict, 0,
                                        request.target_segment);
  }
  if (filesystem_error) {
    return Result<CleanReport>::failure(CleanerErrc::io_error,
                                        filesystem_error.value());
  }
  impl_->intent = Intent{DurablePhase::selected, request,
                         impl_->index->generation()};
  if (auto error = impl_->persist(); error.code != CleanerErrc::none) {
    return failure<CleanReport>(error);
  }
  if (auto injected = impl_->inject(fault_hook, CutPoint::intent_durable)) {
    return failure<CleanReport>(*injected);
  }
  return impl_->run(gate, fault_hook, false);
}

Result<CleanReport> SegmentCleaner::resume(ReclamationGate& gate,
                                           FaultHook fault_hook) {
  if (!impl_) {
    return Result<CleanReport>::failure(CleanerErrc::invalid_argument);
  }
  if (!impl_->intent) {
    return Result<CleanReport>::failure(CleanerErrc::no_pending_operation);
  }
  return impl_->run(gate, fault_hook, true);
}

std::optional<CleanRequest> SegmentCleaner::pending() const noexcept {
  return impl_ && impl_->intent
             ? std::optional<CleanRequest>(impl_->intent->request)
             : std::nullopt;
}

const std::filesystem::path& SegmentCleaner::segment_directory() const noexcept {
  static const std::filesystem::path empty;
  return impl_ ? impl_->segments_path : empty;
}

const std::filesystem::path& SegmentCleaner::state_directory() const noexcept {
  static const std::filesystem::path empty;
  return impl_ ? impl_->state_path : empty;
}

}  // namespace harnessfs::gc::cleaner
