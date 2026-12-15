#include <harnessfs/store/index/index.hpp>

#include <harnessfs/platform/wal/wal.hpp>

#include <algorithm>
#include <array>
#include <atomic>
#include <cerrno>
#include <cstddef>
#include <cstdint>
#include <cstring>
#include <filesystem>
#include <functional>
#include <limits>
#include <memory>
#include <mutex>
#include <optional>
#include <shared_mutex>
#include <span>
#include <string>
#include <string_view>
#include <system_error>
#include <unordered_map>
#include <unordered_set>
#include <utility>
#include <vector>

namespace harnessfs::store::index {
namespace {

namespace wal = harnessfs::platform::wal;

using Byte = segment::Byte;
constexpr std::uint32_t kCheckpointPayloadVersion = 2;
constexpr std::size_t kWalEntrySize = 56;
constexpr std::size_t kWalCommitHeaderSize = 16;
constexpr std::uint32_t kCommitSegment = 1;
constexpr std::uint32_t kForgetSegment = 2;
constexpr std::uint32_t kCommitSegmentWithReceipts = 3;

struct IdHash {
  std::size_t operator()(const segment::RecordId& id) const noexcept {
    return std::hash<std::string_view>{}(std::string_view(
        reinterpret_cast<const char*>(id.data()), id.size()));
  }
};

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

IndexError from_wal(const wal::WalError& err, bool is_checkpoint = false) {
  using W = wal::WalErrc;
  switch (err.code) {
    case W::none: return {};
    case W::invalid_argument: return {IndexErrc::invalid_argument, err.sys_errno, 0};
    case W::corrupt_checkpoint: return {IndexErrc::corrupt_checkpoint, err.sys_errno, 0};
    case W::corrupt_wal:
    case W::corrupt_superblock:
    case W::unexpected_eof:
      return {is_checkpoint ? IndexErrc::corrupt_checkpoint : IndexErrc::corrupt_wal,
              err.sys_errno, 0};
    case W::record_too_large: return {IndexErrc::resource_limit, err.sys_errno, 0};
    default: return {IndexErrc::io_error, err.sys_errno, 0};
  }
}

struct OlderBinding {
  Location location{};
  std::optional<format::DurableReceiptV2> receipt{};
};

}  // namespace

struct DurableIndex::Impl {
  std::filesystem::path directory;
  IndexLimits limits;
  std::unique_ptr<wal::WalLog> wal_log;
  std::unique_ptr<wal::CheckpointStore> ckpt_store;
  mutable std::shared_mutex mutex;
  std::unordered_map<segment::RecordId, Location, IdHash> entries;
  std::unordered_map<segment::RecordId, format::DurableReceiptV2, IdHash>
      active_receipts;
  std::unordered_map<segment::RecordId, std::vector<OlderBinding>, IdHash>
      older_bindings;
  std::unordered_map<std::uint64_t, std::vector<segment::RecordLocator>>
      segment_records;
  std::unordered_map<std::uint64_t, std::vector<format::DurableReceiptV2>>
      segment_receipts;
  std::unordered_set<std::uint64_t> segments;
  std::uint64_t generation{};
  std::atomic<std::size_t> cached_size{0};
  std::atomic<std::uint64_t> cached_generation{0};
  OpenInfo info;

  [[nodiscard]] Status fail(IndexErrc code, int system_error = 0,
                            std::uint64_t offset = 0) const {
    return {{code, system_error, offset}};
  }

  void sync_atomics() noexcept {
    cached_size.store(entries.size(), std::memory_order_release);
    cached_generation.store(generation, std::memory_order_release);
  }

  void apply_commit(std::uint64_t segment_id,
                    std::span<const segment::RecordLocator> records,
                    std::span<const format::DurableReceiptV2> receipts = {}) {
    segments.insert(segment_id);
    segment_records[segment_id].assign(records.begin(), records.end());
    const bool has_receipts = !receipts.empty();
    if (has_receipts) {
      segment_receipts[segment_id].assign(receipts.begin(), receipts.end());
    }
    for (std::size_t i = 0; i != records.size(); ++i) {
      const auto& record = records[i];
      std::optional<format::DurableReceiptV2> rec_receipt;
      if (has_receipts) {
        rec_receipt = receipts[i];
      }
      auto found = entries.find(record.id);
      if (found == entries.end()) {
        entries.emplace(record.id, Location{segment_id, record});
        if (rec_receipt) {
          active_receipts[record.id] = *rec_receipt;
        }
      } else if (found->second.segment_id < segment_id) {
        std::optional<format::DurableReceiptV2> prev_receipt;
        if (auto r_it = active_receipts.find(record.id);
            r_it != active_receipts.end()) {
          prev_receipt = r_it->second;
        }
        older_bindings[record.id].push_back({found->second, prev_receipt});
        found->second = {segment_id, record};
        if (rec_receipt) {
          active_receipts[record.id] = *rec_receipt;
        } else {
          active_receipts.erase(record.id);
        }
      } else {
        older_bindings[record.id].push_back(
            {Location{segment_id, record}, rec_receipt});
      }
    }
    sync_atomics();
  }

  void apply_forget(std::uint64_t segment_id) {
    segments.erase(segment_id);
    segment_receipts.erase(segment_id);
    auto seg_it = segment_records.find(segment_id);
    if (seg_it != segment_records.end()) {
      for (const auto& record : seg_it->second) {
        auto ob_it = older_bindings.find(record.id);
        if (ob_it != older_bindings.end()) {
          auto& vec = ob_it->second;
          vec.erase(std::remove_if(vec.begin(), vec.end(),
                                   [segment_id](const OlderBinding& b) {
                                     return b.location.segment_id == segment_id;
                                   }),
                    vec.end());
        }
        auto e_it = entries.find(record.id);
        if (e_it != entries.end() && e_it->second.segment_id == segment_id) {
          if (ob_it != older_bindings.end() && !ob_it->second.empty()) {
            auto& vec = ob_it->second;
            auto best = std::max_element(
                vec.begin(), vec.end(),
                [](const OlderBinding& a, const OlderBinding& b) {
                  return a.location.segment_id < b.location.segment_id;
                });
            e_it->second = best->location;
            if (best->receipt) {
              active_receipts[record.id] = *best->receipt;
            } else {
              active_receipts.erase(record.id);
            }
            *best = std::move(vec.back());
            vec.pop_back();
          } else {
            entries.erase(e_it);
            active_receipts.erase(record.id);
          }
        }
        if (ob_it != older_bindings.end() && ob_it->second.empty()) {
          older_bindings.erase(ob_it);
        }
      }
      segment_records.erase(seg_it);
    }
    sync_atomics();
  }

  [[nodiscard]] Status append_transaction(
      std::uint32_t operation, std::uint64_t segment_id,
      std::span<const segment::RecordLocator> records,
      std::span<const format::DurableReceiptV2> receipts = {}) {
    if (!wal_log || !wal_log->is_healthy()) {
      return fail(IndexErrc::io_error, EIO);
    }
    if (generation == std::numeric_limits<std::uint64_t>::max()) {
      return fail(IndexErrc::resource_limit);
    }
    std::vector<std::byte> payload;
    if (operation == kForgetSegment) {
      payload.resize(8);
      wal::encode_le64(payload, 0, segment_id);
    } else {
      const bool has_receipts = (operation == kCommitSegmentWithReceipts);
      const std::size_t per_rec_receipt =
          has_receipts ? format::kReceiptV2FrameSize : 0;
      const std::size_t total_size =
          kWalCommitHeaderSize +
          records.size() * (kWalEntrySize + per_rec_receipt);
      if (total_size > limits.maximum_wal_transaction_bytes) {
        return fail(IndexErrc::resource_limit);
      }
      payload.resize(total_size);
      wal::encode_le64(payload, 0, segment_id);
      wal::encode_le32(payload, 8, static_cast<std::uint32_t>(records.size()));
      wal::encode_le32(payload, 12, has_receipts ? 1U : 0U);
      std::size_t cursor = kWalCommitHeaderSize;
      for (const auto& rec : records) {
        const auto encoded = encode_wal_entry(rec);
        const auto bytes = std::as_bytes(std::span<const Byte>(encoded));
        std::copy(bytes.begin(), bytes.end(),
                  payload.begin() + static_cast<std::ptrdiff_t>(cursor));
        cursor += kWalEntrySize;
      }
      if (has_receipts) {
        for (const auto& receipt : receipts) {
          auto enc = format::encode_receipt_v2(receipt);
          if (!enc || enc.value().size() != format::kReceiptV2FrameSize) {
            return fail(IndexErrc::invalid_argument);
          }
          const auto bytes =
              std::as_bytes(std::span<const Byte>(enc.value()));
          std::copy(bytes.begin(), bytes.end(),
                    payload.begin() + static_cast<std::ptrdiff_t>(cursor));
          cursor += format::kReceiptV2FrameSize;
        }
      }
    }
    auto res = wal_log->append(operation, payload);
    if (!res) {
      return Status{from_wal(res.error())};
    }
    generation = res.value().lsn;
    return {};
  }

  [[nodiscard]] Status validate_commit(
      std::uint64_t segment_id,
      std::span<const segment::RecordLocator> records,
      std::span<const format::DurableReceiptV2> receipts = {},
      bool require_receipts = false) const {
    if (segment_id == 0 || records.empty()) {
      return fail(IndexErrc::invalid_argument);
    }
    if (require_receipts && receipts.size() != records.size()) {
      return fail(IndexErrc::invalid_argument);
    }
    if (segments.contains(segment_id)) {
      return fail(IndexErrc::already_indexed);
    }
    const std::size_t per_rec_bytes =
        kWalEntrySize + (require_receipts ? format::kReceiptV2FrameSize : 0);
    if (records.size() > limits.maximum_entries ||
        records.size() > std::numeric_limits<std::uint32_t>::max() ||
        limits.maximum_wal_transaction_bytes < kWalCommitHeaderSize ||
        records.size() > (limits.maximum_wal_transaction_bytes -
                          (require_receipts ? kWalCommitHeaderSize : 0)) /
                             per_rec_bytes ||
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
    if (require_receipts) {
      for (const auto& receipt : receipts) {
        if (!format::encode_receipt_v2(receipt)) {
          return fail(IndexErrc::invalid_argument);
        }
      }
    }
    std::size_t new_entries = 0;
    for (const auto& id : ids) {
      if (!entries.contains(id)) {
        ++new_entries;
      }
    }
    if (new_entries > limits.maximum_entries - entries.size()) {
      return fail(IndexErrc::resource_limit);
    }
    return {};
  }
};

namespace {

template <class Implementation>
IndexError load_checkpoint_data(Implementation& impl) {
  auto img_res = impl.ckpt_store->load();
  if (!img_res) {
    return from_wal(img_res.error(), /*is_checkpoint=*/true);
  }
  if (!img_res.value().has_value()) {
    return {};
  }
  const auto& img = *img_res.value();
  const auto bytes = std::span<const Byte>(
      reinterpret_cast<const Byte*>(img.payload.data()), img.payload.size());
  if (bytes.size() < 12) {
    return {IndexErrc::corrupt_checkpoint, 0, 0};
  }
  const auto ver = get_u32(bytes, 0);
  if (ver != kCheckpointPayloadVersion) {
    return {ver > kCheckpointPayloadVersion ? IndexErrc::unsupported_version
                                            : IndexErrc::corrupt_checkpoint,
            0, 0};
  }
  const auto seg_count = get_u64(bytes, 4);
  if (seg_count > impl.limits.maximum_segments) {
    return {IndexErrc::resource_limit, 0, 4};
  }
  std::size_t offset = 12;
  std::uint64_t prev_seg = 0;
  for (std::uint64_t s = 0; s != seg_count; ++s) {
    if (bytes.size() - offset < 17) {
      return {IndexErrc::corrupt_checkpoint, 0, offset};
    }
    const auto seg_id = get_u64(bytes, offset);
    const auto rec_count = get_u64(bytes, offset + 8);
    const Byte has_receipts = bytes[offset + 16];
    offset += 17;
    if (seg_id == 0 || seg_id <= prev_seg || rec_count == 0 ||
        (has_receipts != 0 && has_receipts != 1)) {
      return {IndexErrc::corrupt_checkpoint, 0, offset};
    }
    prev_seg = seg_id;
    if (rec_count > impl.limits.maximum_entries ||
        rec_count > (bytes.size() - offset) /
                        (kWalEntrySize +
                         (has_receipts ? format::kReceiptV2FrameSize : 0))) {
      return {IndexErrc::corrupt_checkpoint, 0, offset};
    }
    std::vector<segment::RecordLocator> records(
        static_cast<std::size_t>(rec_count));
    std::unordered_set<segment::RecordId, IdHash> ids;
    ids.reserve(records.size());
    std::size_t new_entries = 0;
    for (std::size_t i = 0; i != records.size(); ++i) {
      records[i] = decode_wal_entry(bytes.subspan(offset, kWalEntrySize));
      offset += kWalEntrySize;
      if (!valid_record(records[i]) || !ids.insert(records[i].id).second) {
        return {IndexErrc::corrupt_checkpoint, 0, offset};
      }
      if (!impl.entries.contains(records[i].id)) {
        ++new_entries;
      }
    }
    if (new_entries > impl.limits.maximum_entries - impl.entries.size()) {
      return {IndexErrc::resource_limit, 0, offset};
    }
    std::vector<format::DurableReceiptV2> receipts;
    if (has_receipts == 1) {
      receipts.reserve(records.size());
      for (std::size_t i = 0; i != records.size(); ++i) {
        auto dec = format::decode_receipt_v2(
            bytes.subspan(offset, format::kReceiptV2FrameSize));
        offset += format::kReceiptV2FrameSize;
        if (!dec) {
          return {IndexErrc::corrupt_checkpoint, 0, offset};
        }
        receipts.push_back(std::move(dec).value());
      }
    }
    impl.apply_commit(seg_id, records, receipts);
  }
  if (offset != bytes.size()) {
    return {IndexErrc::corrupt_checkpoint, 0, offset};
  }
  impl.generation = img.lsn;
  impl.sync_atomics();
  impl.info.checkpoint_loaded = true;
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
      limits.maximum_wal_transaction_bytes < kWalEntrySize ||
      limits.maximum_checkpoint_bytes == 0) {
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
  const auto sync_mode = limits.full_sync_barrier ? wal::SyncMode::full_barrier
                                                  : wal::SyncMode::standard;

  wal::CheckpointOptions ckpt_opts;
  ckpt_opts.checkpoint_filename = "segment-index.checkpoint";
  ckpt_opts.acquire_lock = false;
  ckpt_opts.sweep_orphans_on_open = false;
  ckpt_opts.sync_mode = sync_mode;
  ckpt_opts.max_checkpoint_bytes = limits.maximum_checkpoint_bytes;
  auto ckpt_res = wal::CheckpointStore::open(directory, ckpt_opts);
  if (!ckpt_res) {
    const auto err = from_wal(ckpt_res.error(), true);
    return Result<DurableIndex>::failure(err.code, err.system_error,
                                         err.offset);
  }
  implementation->ckpt_store = std::move(ckpt_res.value());

  if (const auto ckpt_err = load_checkpoint_data(*implementation);
      ckpt_err.code != IndexErrc::none) {
    return Result<DurableIndex>::failure(ckpt_err.code, ckpt_err.system_error,
                                         ckpt_err.offset);
  }

  const std::uint64_t checkpoint_lsn = implementation->generation;
  std::uint64_t expected_next_lsn = checkpoint_lsn + 1;

  wal::WalOptions wal_opts;
  wal_opts.wal_filename = "segment-index.wal";
  wal_opts.lock_filename = "segment-index.wal.lock";
  wal_opts.lock_mode = wal::LockMode::exclusive_nonblocking;
  wal_opts.sync_mode = sync_mode;
  wal_opts.recovery_policy = wal::RecoveryPolicy::strict_structural_tail;
  wal_opts.sweep_orphans_on_open = true;
  wal_opts.max_record_bytes = static_cast<std::uint32_t>(std::min<std::size_t>(
      limits.maximum_wal_transaction_bytes,
      std::numeric_limits<std::uint32_t>::max()));

  auto wal_res = wal::WalLog::open(
      directory, wal_opts,
      [&](const wal::WalRecordView& view) -> wal::Status {
        if (view.lsn <= checkpoint_lsn) {
          return wal::Status::success();
        }
        if (view.lsn != expected_next_lsn) {
          return wal::Status::failure(wal::WalErrc::corrupt_wal, 0,
                                      "unexpected WAL LSN");
        }
        if (implementation->info.wal_transactions_replayed >=
            limits.maximum_wal_delta_records) {
          return wal::Status::failure(wal::WalErrc::record_too_large, 0,
                                      "WAL delta limit exceeded");
        }
        ++expected_next_lsn;
        const auto bytes = std::span<const Byte>(
            reinterpret_cast<const Byte*>(view.payload.data()),
            view.payload.size());
        if (view.record_type == kForgetSegment) {
          if (bytes.size() != 8) {
            return wal::Status::failure(wal::WalErrc::corrupt_wal, 0,
                                        "bad forget payload");
          }
          const auto seg_id = get_u64(bytes, 0);
          if (seg_id == 0) {
            return wal::Status::failure(wal::WalErrc::corrupt_wal, 0,
                                        "zero segment id");
          }
          implementation->apply_forget(seg_id);
        } else if (view.record_type == kCommitSegment ||
                   view.record_type == kCommitSegmentWithReceipts) {
          if (bytes.size() < kWalCommitHeaderSize) {
            return wal::Status::failure(wal::WalErrc::corrupt_wal, 0,
                                        "truncated commit header");
          }
          const auto seg_id = get_u64(bytes, 0);
          const auto rec_count = get_u32(bytes, 8);
          const auto flags = get_u32(bytes, 12);
          const bool has_receipts =
              (view.record_type == kCommitSegmentWithReceipts);
          if (seg_id == 0 || rec_count == 0 ||
              flags != (has_receipts ? 1U : 0U)) {
            return wal::Status::failure(wal::WalErrc::corrupt_wal, 0,
                                        "bad commit header");
          }
          const std::size_t per_rec =
              kWalEntrySize +
              (has_receipts ? format::kReceiptV2FrameSize : 0);
          if (rec_count > limits.maximum_entries ||
              static_cast<std::uint64_t>(rec_count) * per_rec !=
                  bytes.size() - kWalCommitHeaderSize) {
            return wal::Status::failure(wal::WalErrc::corrupt_wal, 0,
                                        "bad commit length");
          }
          std::vector<segment::RecordLocator> records(rec_count);
          std::unordered_set<segment::RecordId, IdHash> ids;
          std::unordered_set<std::uint32_t> sequences;
          ids.reserve(rec_count);
          sequences.reserve(rec_count);
          std::size_t offset = kWalCommitHeaderSize;
          std::size_t new_entries = 0;
          for (std::uint32_t i = 0; i != rec_count; ++i) {
            records[i] = decode_wal_entry(bytes.subspan(offset, kWalEntrySize));
            offset += kWalEntrySize;
            if (!valid_record(records[i]) ||
                !ids.insert(records[i].id).second ||
                !sequences.insert(records[i].sequence).second) {
              return wal::Status::failure(wal::WalErrc::corrupt_wal, 0,
                                          "invalid record locator in WAL");
            }
            if (!implementation->entries.contains(records[i].id)) {
              ++new_entries;
            }
          }
          if (implementation->segments.contains(seg_id) ||
              implementation->segments.size() >= limits.maximum_segments ||
              new_entries >
                  limits.maximum_entries - implementation->entries.size()) {
            return wal::Status::failure(wal::WalErrc::corrupt_wal, 0,
                                        "index bounds exceeded in WAL");
          }
          std::vector<format::DurableReceiptV2> receipts;
          if (has_receipts) {
            receipts.reserve(rec_count);
            for (std::uint32_t i = 0; i != rec_count; ++i) {
              auto dec = format::decode_receipt_v2(
                  bytes.subspan(offset, format::kReceiptV2FrameSize));
              offset += format::kReceiptV2FrameSize;
              if (!dec) {
                return wal::Status::failure(wal::WalErrc::corrupt_wal, 0,
                                            "corrupt receipt_v2 in WAL");
              }
              receipts.push_back(std::move(dec).value());
            }
          }
          implementation->apply_commit(seg_id, records, receipts);
        } else {
          return wal::Status::failure(wal::WalErrc::corrupt_wal, 0,
                                      "unknown WAL record type");
        }
        implementation->generation = view.lsn;
        implementation->sync_atomics();
        ++implementation->info.wal_transactions_replayed;
        return wal::Status::success();
      });

  if (!wal_res) {
    const auto err = from_wal(wal_res.error());
    return Result<DurableIndex>::failure(err.code, err.system_error,
                                         err.offset);
  }
  implementation->wal_log = std::move(wal_res.value());
  const auto rec_info = implementation->wal_log->recovery_info();
  implementation->info.torn_wal_tail_discarded = rec_info.torn_tail_truncated;
  implementation->info.orphans_swept = rec_info.orphans_swept;
  return Result<DurableIndex>::success(
      DurableIndex(std::move(implementation)));
}

Status DurableIndex::commit_segment(
    std::uint64_t segment_id,
    std::span<const segment::RecordLocator> records) {
  if (!impl_) return {{IndexErrc::invalid_argument, 0, 0}};
  std::unique_lock lock(impl_->mutex);
  if (auto status = impl_->validate_commit(segment_id, records); !status) {
    return status;
  }
  if (auto status =
          impl_->append_transaction(kCommitSegment, segment_id, records);
      !status) {
    return status;
  }
  impl_->apply_commit(segment_id, records);
  return {};
}

Status DurableIndex::commit_segment_with_receipts(
    std::uint64_t segment_id,
    std::span<const segment::RecordLocator> records,
    std::span<const format::DurableReceiptV2> receipts) {
  if (!impl_) return {{IndexErrc::invalid_argument, 0, 0}};
  std::unique_lock lock(impl_->mutex);
  if (auto status =
          impl_->validate_commit(segment_id, records, receipts, true);
      !status) {
    return status;
  }
  if (auto status = impl_->append_transaction(kCommitSegmentWithReceipts,
                                              segment_id, records, receipts);
      !status) {
    return status;
  }
  impl_->apply_commit(segment_id, records, receipts);
  return {};
}

Status DurableIndex::forget_segment(std::uint64_t segment_id) {
  if (!impl_ || segment_id == 0) return {{IndexErrc::invalid_argument, 0, 0}};
  std::unique_lock lock(impl_->mutex);
  if (!impl_->segments.contains(segment_id)) {
    return {{IndexErrc::not_found, 0, 0}};
  }
  if (auto status = impl_->append_transaction(kForgetSegment, segment_id, {});
      !status) {
    return status;
  }
  impl_->apply_forget(segment_id);
  return {};
}

Status DurableIndex::checkpoint() {
  if (!impl_) return {{IndexErrc::invalid_argument, 0, 0}};
  std::unique_lock lock(impl_->mutex);
  if (!impl_->wal_log || !impl_->wal_log->is_healthy() || !impl_->ckpt_store) {
    return {{IndexErrc::io_error, EIO, 0}};
  }
  std::vector<std::uint64_t> segment_ids(impl_->segments.begin(),
                                         impl_->segments.end());
  std::sort(segment_ids.begin(), segment_ids.end());

  std::vector<std::byte> payload(12);
  wal::encode_le32(payload, 0, kCheckpointPayloadVersion);
  wal::encode_le64(payload, 4, static_cast<std::uint64_t>(segment_ids.size()));

  for (std::uint64_t seg_id : segment_ids) {
    const auto& recs = impl_->segment_records.at(seg_id);
    const auto rcpt_it = impl_->segment_receipts.find(seg_id);
    const bool has_receipts =
        (rcpt_it != impl_->segment_receipts.end() &&
         rcpt_it->second.size() == recs.size());
    const std::size_t seg_bytes =
        17 + recs.size() * (kWalEntrySize +
                            (has_receipts ? format::kReceiptV2FrameSize : 0));
    if (seg_bytes > impl_->limits.maximum_checkpoint_bytes ||
        payload.size() > impl_->limits.maximum_checkpoint_bytes - seg_bytes) {
      return {{IndexErrc::resource_limit, 0, 0}};
    }
    const std::size_t seg_off = payload.size();
    payload.resize(seg_off + seg_bytes);
    wal::encode_le64(payload, seg_off, seg_id);
    wal::encode_le64(payload, seg_off + 8,
                     static_cast<std::uint64_t>(recs.size()));
    payload[seg_off + 16] = static_cast<std::byte>(has_receipts ? 1U : 0U);
    std::size_t cursor = seg_off + 17;
    for (const auto& rec : recs) {
      const auto encoded = encode_wal_entry(rec);
      const auto bytes = std::as_bytes(std::span<const Byte>(encoded));
      std::copy(bytes.begin(), bytes.end(),
                payload.begin() + static_cast<std::ptrdiff_t>(cursor));
      cursor += kWalEntrySize;
    }
    if (has_receipts) {
      for (const auto& receipt : rcpt_it->second) {
        auto enc = format::encode_receipt_v2(receipt);
        if (!enc || enc.value().size() != format::kReceiptV2FrameSize) {
          return {{IndexErrc::corrupt_checkpoint, 0, 0}};
        }
        const auto bytes = std::as_bytes(std::span<const Byte>(enc.value()));
        std::copy(bytes.begin(), bytes.end(),
                  payload.begin() + static_cast<std::ptrdiff_t>(cursor));
        cursor += format::kReceiptV2FrameSize;
      }
    }
  }

  const auto store_st = impl_->ckpt_store->store(impl_->generation, 1, payload);
  if (!store_st) {
    return Status{from_wal(store_st.error(), true)};
  }
  const auto reset_st = impl_->wal_log->reset_for_checkpoint(impl_->generation);
  if (!reset_st) {
    return Status{from_wal(reset_st.error())};
  }
  return {};
}

Result<Location> DurableIndex::lookup(const segment::RecordId& id) const {
  if (!impl_ || zero_id(id)) {
    return Result<Location>::failure(IndexErrc::invalid_argument);
  }
  std::shared_lock lock(impl_->mutex);
  const auto found = impl_->entries.find(id);
  if (found == impl_->entries.end()) {
    return Result<Location>::failure(IndexErrc::not_found);
  }
  return Result<Location>::success(found->second);
}

Result<format::DurableReceiptV2> DurableIndex::lookup_receipt(
    const segment::RecordId& id) const {
  if (!impl_ || zero_id(id)) {
    return Result<format::DurableReceiptV2>::failure(
        IndexErrc::invalid_argument);
  }
  std::shared_lock lock(impl_->mutex);
  const auto found = impl_->active_receipts.find(id);
  if (found == impl_->active_receipts.end()) {
    return Result<format::DurableReceiptV2>::failure(IndexErrc::not_found);
  }
  return Result<format::DurableReceiptV2>::success(found->second);
}

std::vector<Location> DurableIndex::entries() const {
  std::vector<Location> output;
  if (!impl_) return output;
  std::shared_lock lock(impl_->mutex);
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

std::vector<format::DurableReceiptV2> DurableIndex::receipts() const {
  std::vector<format::DurableReceiptV2> output;
  if (!impl_) return output;
  std::shared_lock lock(impl_->mutex);
  output.reserve(impl_->active_receipts.size());
  for (const auto& [identity, receipt] : impl_->active_receipts) {
    static_cast<void>(identity);
    output.push_back(receipt);
  }
  return output;
}

std::vector<std::uint64_t> DurableIndex::segments() const {
  std::vector<std::uint64_t> output;
  if (!impl_) return output;
  std::shared_lock lock(impl_->mutex);
  output.assign(impl_->segments.begin(), impl_->segments.end());
  std::sort(output.begin(), output.end());
  return output;
}

std::size_t DurableIndex::size() const noexcept {
  return impl_ ? impl_->cached_size.load(std::memory_order_acquire) : 0;
}
std::uint64_t DurableIndex::generation() const noexcept {
  return impl_ ? impl_->cached_generation.load(std::memory_order_acquire) : 0;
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
