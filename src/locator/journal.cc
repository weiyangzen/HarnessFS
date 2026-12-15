#include <harnessfs/locator/journal.hpp>

#include <harnessfs/platform/crypto/blake3.hpp>
#include <harnessfs/platform/wal/wal.hpp>

#include <algorithm>
#include <array>
#include <atomic>
#include <cerrno>
#include <condition_variable>
#include <cstddef>
#include <cstdint>
#include <cstring>
#include <filesystem>
#include <functional>
#include <limits>
#include <memory>
#include <mutex>
#include <shared_mutex>
#include <span>
#include <string>
#include <string_view>
#include <system_error>
#include <unordered_map>
#include <unordered_set>
#include <utility>
#include <vector>

namespace harnessfs::locator {
namespace {

namespace crypto = harnessfs::platform::crypto;
namespace wal = harnessfs::platform::wal;

constexpr std::uint32_t kCheckpointPayloadVersion = 2;
constexpr std::uint32_t kWalRecordUpdate = 1;
constexpr std::uint32_t kWalRecordErase = 2;
constexpr std::size_t kEncodingHeaderSize = 56;
constexpr std::size_t kPhysicalShardSize = 96;
constexpr std::size_t kKeySize = 48;
constexpr std::size_t kWalFixedPayloadSize = kKeySize + 16;
constexpr std::size_t kCheckpointFixedEntrySize = kKeySize + 8;

template <std::size_t Size>
bool all_zero(const std::array<Byte, Size>& value) noexcept {
  return std::all_of(value.begin(), value.end(),
                     [](Byte byte) { return byte == 0; });
}

struct KeyHash {
  static std::uint64_t stable(const ObjectKey& key) noexcept {
    constexpr std::string_view kRouteDomain{"HFS-PG-ROUTE-v2\0", 16};
    crypto::Blake3Hasher hasher;
    hasher.update(kRouteDomain);
    hasher.update(key.content_id);
    hasher.update_le64(key.object_generation);
    hasher.update_le64(key.extent_index);
    const auto digest = hasher.finalize();
    std::uint64_t value = 0;
    for (std::size_t i = 0; i < 8; ++i) {
      value |= static_cast<std::uint64_t>(digest[i]) << (i * 8U);
    }
    return value;
  }
  std::size_t operator()(const ObjectKey& key) const noexcept {
    const std::size_t h1 = std::hash<std::string_view>{}(std::string_view(
        reinterpret_cast<const char*>(key.content_id.data()),
        key.content_id.size()));
    const std::size_t h2 = std::hash<std::uint64_t>{}(key.object_generation);
    const std::size_t h3 = std::hash<std::uint64_t>{}(key.extent_index);
    const std::size_t h = h1 ^ (h2 + 0x9e3779b97f4a7c15ULL + (h1 << 6U) + (h1 >> 2U));
    return h ^ (h3 + 0x9e3779b97f4a7c15ULL + (h << 6U) + (h >> 2U));
  }
};

template <std::size_t Size>
struct ArrayHash {
  std::size_t operator()(const std::array<Byte, Size>& value) const noexcept {
    return std::hash<std::string_view>{}(std::string_view(
        reinterpret_cast<const char*>(value.data()), value.size()));
  }
};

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
  append_u64(output, key.extent_index);
}

bool append_encoding(std::vector<Byte>& output,
                     const SealedEncoding& encoding) {
  if (encoding.shards().size() != encoding.receipts().size()) {
    return false;
  }
  append_fixed(output, encoding.cluster_uuid());
  append_u64(output, encoding.layout_epoch());
  append_u64(output, encoding.extent_index());
  append_u64(output, encoding.generation());
  append_u32(output, encoding.data_shards());
  append_u32(output, encoding.parity_shards());
  append_u32(output, static_cast<std::uint32_t>(encoding.shards().size()));
  append_u32(output, 1);  // flags: bit 0 indicates HFSR v2 receipts follow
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
  for (const auto& receipt : encoding.receipts()) {
    auto enc = format::encode_receipt_v2(receipt);
    if (!enc || enc.value().size() != format::kReceiptV2FrameSize) {
      return false;
    }
    output.insert(output.end(), enc.value().begin(), enc.value().end());
  }
  return true;
}

DurableReceipt to_v1_compat_receipt(const DurableReceiptV2& r2) noexcept {
  DurableReceipt r{};
  r.cluster_uuid = r2.cluster_uuid;
  r.object_id = r2.object_id;
  r.data_generation = r2.data_generation;
  r.extent_index = r2.extent_index;
  r.layout_epoch = r2.layout_epoch;
  r.storage_node_uuid = r2.storage_node_uuid;
  r.device_uuid = r2.device_uuid;
  r.shard_index = r2.shard_index;
  r.k = r2.k;
  r.m = r2.m;
  r.payload_length = r2.payload_length;
  r.payload_blake3 = r2.payload_blake3;
  r.seal_sequence = r2.seal_sequence;
  return r;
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
  key.extent_index = get_u64(bytes, offset);
  offset += 8;
  if (all_zero(key.content_id) || key.object_generation == 0) {
    return Result<ObjectKey>::failure(LocatorErrc::corrupt_journal);
  }
  return Result<ObjectKey>::success(key);
}

Result<SealedEncoding> decode_encoding(
    std::span<const Byte> bytes, std::size_t& offset,
    const JournalLimits& limits, const ObjectKey& object,
    const platform::ports::CapabilityAuthPort* auth) {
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
  const auto flags = get_u32(bytes, offset + 52);
  constexpr std::size_t kPerShardBytes =
      kPhysicalShardSize + format::kReceiptV2FrameSize;
  if (flags != 1U || count > limits.maximum_shards_per_encoding ||
      count > (bytes.size() - offset - kEncodingHeaderSize) / kPerShardBytes) {
    return Result<SealedEncoding>::failure(LocatorErrc::corrupt_journal);
  }
  offset += kEncodingHeaderSize;
  std::vector<PhysicalShard> raw_shards;
  raw_shards.reserve(count);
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
    raw_shards.push_back(shard);
  }
  candidate.shards.reserve(count);
  for (std::uint32_t index = 0; index != count; ++index) {
    auto dec = format::decode_receipt_v2(
        bytes.subspan(offset, format::kReceiptV2FrameSize));
    offset += format::kReceiptV2FrameSize;
    if (!dec) {
      return Result<SealedEncoding>::failure(LocatorErrc::corrupt_journal);
    }
    const auto& r2 = dec.value();
    candidate.shards.push_back(
        {raw_shards[index], to_v1_compat_receipt(r2), r2});
  }
  auto sealed = SealedEncoding::seal(candidate, auth);
  if (!sealed) {
    return Result<SealedEncoding>::failure(LocatorErrc::corrupt_journal);
  }
  return sealed;
}

struct DecodedUpdate {
  ObjectKey key;
  LocatorEpoch expected_epoch{};
  LocatorEpoch new_epoch{};
  SealedEncoding encoding;
};

struct DecodedErase {
  ObjectKey key;
  ProofDigest proof_digest{};
  LocatorEpoch erased_epoch{};
};

Result<DecodedUpdate> decode_update(
    std::span<const Byte> payload, const JournalLimits& limits,
    const platform::ports::CapabilityAuthPort* auth) {
  std::size_t offset = 0;
  auto key = decode_key(payload, offset);
  if (!key || payload.size() - offset < 16) {
    return Result<DecodedUpdate>::failure(LocatorErrc::corrupt_journal);
  }
  const auto expected = get_u64(payload, offset);
  const auto next = get_u64(payload, offset + 8);
  offset += 16;
  auto encoding =
      decode_encoding(payload, offset, limits, key.value(), auth);
  if (!encoding || offset != payload.size()) {
    return Result<DecodedUpdate>::failure(LocatorErrc::corrupt_journal);
  }
  return Result<DecodedUpdate>::success(
      {key.value(), expected, next, std::move(encoding).value()});
}

Result<DecodedErase> decode_erase(std::span<const Byte> payload) {
  std::size_t offset = 0;
  auto key = decode_key(payload, offset);
  if (!key || payload.size() - offset != 40) {
    return Result<DecodedErase>::failure(LocatorErrc::corrupt_journal);
  }
  DecodedErase out{};
  out.key = key.value();
  std::copy_n(payload.begin() + static_cast<std::ptrdiff_t>(offset),
              out.proof_digest.size(), out.proof_digest.begin());
  offset += out.proof_digest.size();
  out.erased_epoch = get_u64(payload, offset);
  if (all_zero(out.proof_digest) || out.erased_epoch == 0) {
    return Result<DecodedErase>::failure(LocatorErrc::corrupt_journal);
  }
  return Result<DecodedErase>::success(out);
}

LocatorError from_wal(const wal::WalError& err, bool is_checkpoint = false) {
  using W = wal::WalErrc;
  switch (err.code) {
    case W::none: return {};
    case W::invalid_argument: return {LocatorErrc::invalid_config, err.sys_errno, 0};
    case W::lock_busy: return {LocatorErrc::busy, err.sys_errno, 0};
    case W::corrupt_checkpoint: return {LocatorErrc::corrupt_checkpoint, err.sys_errno, 0};
    case W::corrupt_wal:
    case W::corrupt_superblock:
    case W::unexpected_eof:
      return {is_checkpoint ? LocatorErrc::corrupt_checkpoint
                            : LocatorErrc::corrupt_journal,
              err.sys_errno, 0};
    case W::record_too_large: return {LocatorErrc::resource_limit, err.sys_errno, 0};
    default: return {LocatorErrc::io_error, err.sys_errno, 0};
  }
}

bool valid_limits(const JournalLimits& limits) noexcept {
  return limits.maximum_objects != 0 &&
         limits.maximum_shards_per_encoding != 0 &&
         limits.maximum_transaction_bytes >=
             kWalFixedPayloadSize + kEncodingHeaderSize + kPhysicalShardSize +
                 format::kReceiptV2FrameSize &&
         limits.maximum_checkpoint_bytes >= wal::kCheckpointHeaderBytes &&
         limits.maximum_wal_replay_records != 0 &&
         limits.maximum_wal_replay_bytes != 0 &&
         limits.maximum_erased_tombstones != 0;
}

}  // namespace

SealedEncoding::SealedEncoding(ObjectKey object, Uuid cluster_uuid,
                               std::uint64_t layout_epoch,
                               std::uint64_t extent_index,
                               std::uint64_t generation,
                               std::uint32_t data_shards,
                               std::uint32_t parity_shards,
                               std::vector<PhysicalShard> shards,
                               std::vector<DurableReceiptV2> receipts)
    : object_(object),
      cluster_uuid_(cluster_uuid),
      layout_epoch_(layout_epoch),
      extent_index_(extent_index),
      generation_(generation),
      data_shards_(data_shards),
      parity_shards_(parity_shards),
      shards_(std::move(shards)),
      receipts_(std::move(receipts)) {}

Result<SealedEncoding> SealedEncoding::seal(
    const EncodingCandidate& candidate) {
  return seal(candidate, nullptr);
}

Result<SealedEncoding> SealedEncoding::seal(
    const EncodingCandidate& candidate,
    const platform::ports::CapabilityAuthPort* auth) {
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
  std::vector<std::pair<PhysicalShard, DurableReceiptV2>> paired;
  paired.reserve(candidate.shards.size());
  for (const auto& seal : candidate.shards) {
    auto shard = seal.location;
    if (seal.receipt.seal_sequence == 0 &&
        (!seal.receipt_v2.has_value() || seal.receipt_v2->seal_sequence == 0)) {
      return Result<SealedEncoding>::failure(
          LocatorErrc::unsealed_encoding);
    }
    if (!seal.receipt_v2.has_value()) {
      return Result<SealedEncoding>::failure(LocatorErrc::invalid_receipt);
    }
    const auto& r2 = *seal.receipt_v2;
    if (r2.seal_sequence == 0) {
      return Result<SealedEncoding>::failure(LocatorErrc::unsealed_encoding);
    }
    const auto canonical_r2 = format::encode_receipt_v2(r2);
    if (!canonical_r2) {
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
    if (r2.cluster_uuid != candidate.cluster_uuid ||
        r2.object_id != candidate.object.content_id ||
        r2.data_generation != candidate.object.object_generation ||
        candidate.extent_index != candidate.object.extent_index ||
        r2.extent_index != candidate.extent_index ||
        r2.layout_epoch != candidate.layout_epoch ||
        r2.storage_node_uuid != shard.storage_node ||
        r2.device_uuid != shard.device ||
        r2.shard_index != shard.shard_index ||
        r2.k != candidate.data_shards ||
        r2.m != candidate.parity_shards ||
        r2.payload_length != shard.byte_length ||
        r2.payload_blake3 != shard.payload_digest ||
        (shard.seal_sequence != 0 &&
         shard.seal_sequence != r2.seal_sequence) ||
        (seal.receipt.seal_sequence != 0 &&
         seal.receipt.seal_sequence != r2.seal_sequence)) {
      return Result<SealedEncoding>::failure(LocatorErrc::receipt_mismatch);
    }
    if (auth != nullptr) {
      const auto auth_st = auth->verify_receipt_v2(r2);
      if (!auth_st) {
        return Result<SealedEncoding>::failure(LocatorErrc::invalid_receipt);
      }
    }
    shard.seal_sequence = r2.seal_sequence;
    paired.emplace_back(shard, r2);
  }
  std::sort(paired.begin(), paired.end(),
            [](const auto& left, const auto& right) {
              return left.first.shard_index < right.first.shard_index;
            });
  std::vector<PhysicalShard> shards;
  std::vector<DurableReceiptV2> receipts;
  shards.reserve(paired.size());
  receipts.reserve(paired.size());
  for (std::size_t index = 0; index != paired.size(); ++index) {
    if (paired[index].first.shard_index != index) {
      return Result<SealedEncoding>::failure(LocatorErrc::invalid_argument);
    }
    shards.push_back(paired[index].first);
    receipts.push_back(paired[index].second);
  }
  return Result<SealedEncoding>::success(
      SealedEncoding(candidate.object, candidate.cluster_uuid,
                     candidate.layout_epoch, candidate.extent_index,
                     candidate.encoding_generation, candidate.data_shards,
                     candidate.parity_shards, std::move(shards),
                     std::move(receipts)));
}

PinnedLocator::PinnedLocator(
    std::shared_ptr<const LocatorVersion> version) noexcept
    : version_(std::move(version)) {}
const ObjectKey& PinnedLocator::key() const noexcept { return version_->key; }
LocatorEpoch PinnedLocator::epoch() const noexcept { return version_->epoch; }
const SealedEncoding& PinnedLocator::encoding() const noexcept {
  return version_->encoding;
}

namespace {
class FastSharedMutex {
 public:
  void lock_shared() {
    const std::size_t idx = my_slot();
    for (;;) {
      if (!writer_active_.load(std::memory_order_seq_cst)) {
        slots_[idx].count.fetch_add(1, std::memory_order_seq_cst);
        if (!writer_active_.load(std::memory_order_seq_cst)) {
          return;
        }
        slots_[idx].count.fetch_sub(1, std::memory_order_seq_cst);
        {
          std::lock_guard lk(mu_);
          cv_.notify_all();
        }
      }
      std::unique_lock lk(mu_);
      cv_.wait(lk, [&]() {
        return !writer_active_.load(std::memory_order_seq_cst);
      });
    }
  }
  void unlock_shared() {
    const std::size_t idx = my_slot();
    if (slots_[idx].count.fetch_sub(1, std::memory_order_seq_cst) == 1 &&
        writer_active_.load(std::memory_order_seq_cst)) {
      std::lock_guard lk(mu_);
      cv_.notify_all();
    }
  }
  void lock() {
    std::unique_lock lk(mu_);
    cv_.wait(lk, [&]() {
      return !writer_active_.load(std::memory_order_seq_cst);
    });
    writer_active_.store(true, std::memory_order_seq_cst);
    cv_.wait(lk, [&]() {
      for (const auto& s : slots_) {
        if (s.count.load(std::memory_order_seq_cst) != 0) return false;
      }
      return true;
    });
    lk.release();
  }
  void unlock() {
    std::unique_lock lk(mu_, std::adopt_lock);
    writer_active_.store(false, std::memory_order_seq_cst);
    cv_.notify_all();
  }

 private:
  struct alignas(64) Slot {
    std::atomic<std::int64_t> count{0};
  };
  static std::size_t my_slot() noexcept {
    static std::atomic<std::size_t> next{0};
    thread_local const std::size_t idx =
        next.fetch_add(1, std::memory_order_relaxed) % 16;
    return idx;
  }
  std::array<Slot, 16> slots_{};
  std::atomic<bool> writer_active_{false};
  std::mutex mu_;
  std::condition_variable cv_;
};
}  // namespace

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
  const platform::ports::CapabilityAuthPort* auth{nullptr};
  std::unique_ptr<wal::WalLog> wal_log;
  std::unique_ptr<wal::CheckpointStore> ckpt_store;
  mutable std::mutex write_mu_;
  mutable FastSharedMutex state_mu_;
  std::unordered_map<ObjectKey, std::shared_ptr<const LocatorVersion>, KeyHash>
      current;
  std::unordered_map<std::uint64_t, std::unordered_set<ObjectKey, KeyHash>>
      segment_to_keys;
  std::unordered_map<ObjectKey, std::pair<LocatorEpoch, ProofDigest>, KeyHash>
      erased;
  std::vector<Retired> retired;
  std::uint64_t sequence{};
  std::atomic<std::size_t> cached_size{0};
  std::atomic<std::uint64_t> cached_sequence{0};
  OpenInfo info;

  Impl(std::filesystem::path path, std::uint32_t id, std::uint32_t count,
       JournalLimits journal_limits,
       const platform::ports::CapabilityAuthPort* cap_auth)
      : directory(std::move(path)),
        pg_id(id),
        pg_count(count),
        limits(journal_limits),
        auth(cap_auth) {}

  void sync_atomics() noexcept {
    cached_size.store(current.size(), std::memory_order_release);
    cached_sequence.store(sequence, std::memory_order_release);
  }

  void add_segment_bindings(const ObjectKey& key,
                            const SealedEncoding& encoding) {
    for (const auto& shard : encoding.shards()) {
      segment_to_keys[shard.segment_id].insert(key);
    }
  }

  void remove_segment_bindings(const ObjectKey& key,
                               const SealedEncoding& encoding) {
    for (const auto& shard : encoding.shards()) {
      auto seg_it = segment_to_keys.find(shard.segment_id);
      if (seg_it != segment_to_keys.end()) {
        seg_it->second.erase(key);
        if (seg_it->second.empty()) {
          segment_to_keys.erase(seg_it);
        }
      }
    }
  }

  [[nodiscard]] LocatorErrc validate_transition_locked(
      const ObjectKey& key, LocatorEpoch expected, LocatorEpoch next,
      const SealedEncoding& replacement) const noexcept {
    if (all_zero(key.content_id) || key.object_generation == 0) {
      return LocatorErrc::invalid_argument;
    }
    if (PgLocatorJournal::pg_for(key, pg_count) != pg_id) {
      return LocatorErrc::wrong_pg;
    }
    if (replacement.object() != key) return LocatorErrc::receipt_mismatch;
    if (erased.contains(key)) {
      return LocatorErrc::erased;
    }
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

  void apply_transition_locked(const ObjectKey& key, LocatorEpoch next,
                               const SealedEncoding& replacement,
                               bool retain_old) {
    auto version = std::make_shared<const LocatorVersion>(
        LocatorVersion{key, next, replacement});
    auto found = current.find(key);
    if (found == current.end()) {
      current.emplace(key, std::move(version));
      add_segment_bindings(key, replacement);
      sync_atomics();
      return;
    }
    remove_segment_bindings(key, found->second->encoding);
    if (retain_old) {
      retired.push_back(
          {found->second, key, found->second->epoch, found->second->encoding});
    }
    found->second = std::move(version);
    add_segment_bindings(key, replacement);
    sync_atomics();
  }

  void apply_erase_locked(const ObjectKey& key, LocatorEpoch erased_epoch,
                          const ProofDigest& proof_digest, bool retain_old) {
    auto found = current.find(key);
    if (found != current.end()) {
      remove_segment_bindings(key, found->second->encoding);
      if (retain_old) {
        retired.push_back({found->second, key, found->second->epoch,
                           found->second->encoding});
      }
      current.erase(found);
    }
    erased.emplace(key, std::pair{erased_epoch, proof_digest});
    sync_atomics();
  }

  [[nodiscard]] Status append_wal_frame(std::uint32_t record_type,
                                        std::span<const Byte> payload) {
    if (!wal_log || !wal_log->is_healthy()) {
      return {{LocatorErrc::io_error, EIO, 0}};
    }
    if (sequence == std::numeric_limits<std::uint64_t>::max()) {
      return {{LocatorErrc::epoch_exhausted, 0, 0}};
    }
    if (payload.size() > limits.maximum_transaction_bytes) {
      return {{LocatorErrc::resource_limit, 0, 0}};
    }
    auto res = wal_log->append(record_type, std::as_bytes(payload));
    if (!res) {
      return {from_wal(res.error())};
    }
    sequence = res.value().lsn;
    cached_sequence.store(sequence, std::memory_order_release);
    return {};
  }
};

namespace {

template <class Implementation>
LocatorError load_checkpoint_data(Implementation& impl) {
  auto img_res = impl.ckpt_store->load();
  if (!img_res) {
    return from_wal(img_res.error(), /*is_checkpoint=*/true);
  }
  if (!img_res.value().has_value()) {
    return {};
  }
  const auto& img = *img_res.value();
  const auto payload = std::span<const Byte>(
      reinterpret_cast<const Byte*>(img.payload.data()), img.payload.size());
  if (payload.size() < 28) {
    return {LocatorErrc::corrupt_checkpoint, 0, 0};
  }
  const auto ver = get_u32(payload, 0);
  if (ver != kCheckpointPayloadVersion) {
    return {ver > kCheckpointPayloadVersion ? LocatorErrc::unsupported_version
                                            : LocatorErrc::corrupt_checkpoint,
            0, 0};
  }
  const auto pg_id = get_u32(payload, 4);
  const auto pg_count = get_u32(payload, 8);
  const auto active_count = get_u64(payload, 12);
  const auto erased_count = get_u64(payload, 20);
  if (pg_id != impl.pg_id || pg_count != impl.pg_count ||
      active_count > impl.limits.maximum_objects ||
      erased_count > impl.limits.maximum_erased_tombstones) {
    return {LocatorErrc::corrupt_checkpoint, 0, 4};
  }
  std::size_t offset = 28;
  for (std::uint64_t i = 0; i != active_count; ++i) {
    auto key = decode_key(payload, offset);
    if (!key || payload.size() - offset < 8) {
      return {LocatorErrc::corrupt_checkpoint, 0, offset};
    }
    const auto epoch = get_u64(payload, offset);
    offset += 8;
    auto encoding = decode_encoding(payload, offset, impl.limits, key.value(),
                                    impl.auth);
    if (!encoding || epoch == 0 ||
        PgLocatorJournal::pg_for(key.value(), impl.pg_count) != impl.pg_id ||
        impl.current.contains(key.value())) {
      return {LocatorErrc::corrupt_checkpoint, 0, offset};
    }
    auto version = std::make_shared<const LocatorVersion>(
        LocatorVersion{key.value(), epoch, std::move(encoding).value()});
    impl.add_segment_bindings(key.value(), version->encoding);
    impl.current.emplace(key.value(), std::move(version));
  }
  for (std::uint64_t i = 0; i != erased_count; ++i) {
    auto key = decode_key(payload, offset);
    if (!key || payload.size() - offset < 40) {
      return {LocatorErrc::corrupt_checkpoint, 0, offset};
    }
    const auto epoch = get_u64(payload, offset);
    offset += 8;
    ProofDigest digest{};
    std::copy_n(payload.begin() + static_cast<std::ptrdiff_t>(offset),
                digest.size(), digest.begin());
    offset += digest.size();
    if (epoch == 0 || all_zero(digest) ||
        PgLocatorJournal::pg_for(key.value(), impl.pg_count) != impl.pg_id ||
        impl.current.contains(key.value()) ||
        impl.erased.contains(key.value())) {
      return {LocatorErrc::corrupt_checkpoint, 0, offset};
    }
    impl.erased.emplace(key.value(), std::pair{epoch, digest});
  }
  if (offset != payload.size()) {
    return {LocatorErrc::corrupt_checkpoint, 0, offset};
  }
  impl.sequence = img.lsn;
  impl.sync_atomics();
  impl.info.checkpoint_loaded = true;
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
    std::uint32_t pg_count, JournalLimits limits,
    const platform::ports::CapabilityAuthPort* auth) {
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
  const auto abs_dir = std::filesystem::absolute(state_directory);
  auto implementation =
      std::make_unique<Impl>(abs_dir, pg_id, pg_count, limits, auth);

  const auto sync_mode = limits.full_sync_barrier ? wal::SyncMode::full_barrier
                                                  : wal::SyncMode::standard;
  wal::CheckpointOptions ckpt_opts;
  ckpt_opts.checkpoint_filename = "locator.checkpoint";
  ckpt_opts.acquire_lock = false;
  ckpt_opts.sweep_orphans_on_open = false;
  ckpt_opts.sync_mode = sync_mode;
  ckpt_opts.max_checkpoint_bytes = limits.maximum_checkpoint_bytes;
  auto ckpt_res = wal::CheckpointStore::open(abs_dir, ckpt_opts);
  if (!ckpt_res) {
    const auto err = from_wal(ckpt_res.error(), true);
    return Result<PgLocatorJournal>::failure(err.code, err.system_error,
                                           err.offset);
  }
  implementation->ckpt_store = std::move(ckpt_res.value());

  const auto checkpoint_error = load_checkpoint_data(*implementation);
  if (checkpoint_error.code != LocatorErrc::none) {
    return Result<PgLocatorJournal>::failure(
        checkpoint_error.code, checkpoint_error.system_error,
        checkpoint_error.offset);
  }

  const std::uint64_t checkpoint_lsn = implementation->sequence;
  std::uint64_t expected_next_lsn = checkpoint_lsn + 1;
  std::size_t replayed_bytes = 0;

  wal::WalOptions wal_opts;
  wal_opts.wal_filename = "locator.wal";
  wal_opts.lock_filename = "locator.wal.lock";
  wal_opts.lock_mode = wal::LockMode::exclusive_nonblocking;
  wal_opts.sync_mode = sync_mode;
  wal_opts.recovery_policy = wal::RecoveryPolicy::strict_structural_tail;
  wal_opts.sweep_orphans_on_open = true;
  wal_opts.max_record_bytes = static_cast<std::uint32_t>(std::min<std::size_t>(
      limits.maximum_transaction_bytes,
      std::numeric_limits<std::uint32_t>::max()));

  auto wal_res = wal::WalLog::open(
      abs_dir, wal_opts,
      [&](const wal::WalRecordView& view) -> wal::Status {
        if (view.lsn <= checkpoint_lsn) {
          return wal::Status::success();
        }
        if (view.lsn != expected_next_lsn) {
          return wal::Status::failure(wal::WalErrc::corrupt_wal, 0,
                                      "unexpected locator WAL LSN");
        }
        if (implementation->info.journal_records_replayed >=
                limits.maximum_wal_replay_records ||
            view.payload.size() >
                limits.maximum_wal_replay_bytes - replayed_bytes) {
          return wal::Status::failure(wal::WalErrc::record_too_large, 0,
                                      "WAL replay limit exceeded");
        }
        ++expected_next_lsn;
        replayed_bytes += view.payload.size();

        const auto bytes = std::span<const Byte>(
            reinterpret_cast<const Byte*>(view.payload.data()),
            view.payload.size());
        if (view.record_type == kWalRecordUpdate) {
          auto update =
              decode_update(bytes, implementation->limits, implementation->auth);
          if (!update) {
            return wal::Status::failure(wal::WalErrc::corrupt_wal, 0,
                                        "corrupt locator update record");
          }
          const auto transition = implementation->validate_transition_locked(
              update.value().key, update.value().expected_epoch,
              update.value().new_epoch, update.value().encoding);
          if (transition != LocatorErrc::none) {
            return wal::Status::failure(wal::WalErrc::corrupt_wal, 0,
                                        "invalid transition in WAL replay");
          }
          implementation->apply_transition_locked(
              update.value().key, update.value().new_epoch,
              update.value().encoding, false);
        } else if (view.record_type == kWalRecordErase) {
          auto dec = decode_erase(bytes);
          if (!dec) {
            return wal::Status::failure(wal::WalErrc::corrupt_wal, 0,
                                        "corrupt locator erase record");
          }
          if (PgLocatorJournal::pg_for(dec.value().key,
                                       implementation->pg_count) !=
              implementation->pg_id) {
            return wal::Status::failure(wal::WalErrc::corrupt_wal, 0,
                                        "wrong PG in WAL erase");
          }
          auto cur_it = implementation->current.find(dec.value().key);
          if (cur_it == implementation->current.end() ||
              cur_it->second->epoch + 1 != dec.value().erased_epoch) {
            return wal::Status::failure(wal::WalErrc::corrupt_wal, 0,
                                        "stale erase epoch in WAL replay");
          }
          if (implementation->erased.size() >=
              implementation->limits.maximum_erased_tombstones) {
            return wal::Status::failure(wal::WalErrc::record_too_large, 0,
                                        "erased tombstones limit");
          }
          implementation->apply_erase_locked(dec.value().key,
                                             dec.value().erased_epoch,
                                             dec.value().proof_digest, false);
        } else {
          return wal::Status::failure(wal::WalErrc::corrupt_wal, 0,
                                      "unknown locator WAL record type");
        }
        implementation->sequence = view.lsn;
        implementation->sync_atomics();
        ++implementation->info.journal_records_replayed;
        return wal::Status::success();
      });

  if (!wal_res) {
    const auto wal_error = from_wal(wal_res.error());
    return Result<PgLocatorJournal>::failure(
        wal_error.code, wal_error.system_error, wal_error.offset);
  }
  implementation->wal_log = std::move(wal_res.value());
  const auto rec_info = implementation->wal_log->recovery_info();
  implementation->info.torn_journal_tail_discarded =
      rec_info.torn_tail_truncated;
  implementation->info.orphans_swept = rec_info.orphans_swept;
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
  if (impl_->auth != nullptr) {
    for (const auto& r2 : replacement.receipts()) {
      if (!impl_->auth->verify_receipt_v2(r2)) {
        return Result<LocatorEpoch>::failure(LocatorErrc::invalid_receipt);
      }
    }
  }
  std::lock_guard wlock(impl_->write_mu_);
  const auto next = expected_epoch == std::numeric_limits<LocatorEpoch>::max()
                        ? expected_epoch
                        : expected_epoch + 1;
  {
    std::shared_lock<FastSharedMutex> slock(impl_->state_mu_);
    const auto validation = impl_->validate_transition_locked(
        key, expected_epoch, next, replacement);
    if (validation != LocatorErrc::none) {
      return Result<LocatorEpoch>::failure(validation);
    }
  }
  std::vector<Byte> payload;
  payload.reserve(kWalFixedPayloadSize + kEncodingHeaderSize +
                  replacement.shards().size() *
                      (kPhysicalShardSize + format::kReceiptV2FrameSize));
  append_key(payload, key);
  append_u64(payload, expected_epoch);
  append_u64(payload, next);
  if (!append_encoding(payload, replacement)) {
    return Result<LocatorEpoch>::failure(LocatorErrc::invalid_receipt);
  }
  const auto appended = impl_->append_wal_frame(kWalRecordUpdate, payload);
  if (!appended) {
    return Result<LocatorEpoch>::failure(
        appended.error.code, appended.error.system_error,
        appended.error.offset);
  }
  std::unique_lock<FastSharedMutex> slock(impl_->state_mu_);
  impl_->apply_transition_locked(key, next, replacement, true);
  return Result<LocatorEpoch>::success(next);
}

Result<LocatorEpoch> PgLocatorJournal::relocate(
    const ObjectKey& key, LocatorEpoch expected_epoch,
    const EncodingCandidate& replacement) {
  auto sealed = SealedEncoding::seal(replacement,
                                     impl_ ? impl_->auth : nullptr);
  if (!sealed) {
    return Result<LocatorEpoch>::failure(
        sealed.error().code, sealed.error().system_error,
        sealed.error().offset);
  }
  return compare_exchange(key, expected_epoch, sealed.value());
}

Result<LocatorEpoch> PgLocatorJournal::erase(
    const ObjectKey& key, const ProofDigest& proof_digest,
    const EraseAuthorization& authorization) {
  if (!impl_) {
    return Result<LocatorEpoch>::failure(LocatorErrc::invalid_config);
  }
  if (all_zero(key.content_id) || key.object_generation == 0 ||
      all_zero(proof_digest)) {
    return Result<LocatorEpoch>::failure(LocatorErrc::invalid_argument);
  }
  if (pg_for(key, impl_->pg_count) != impl_->pg_id) {
    return Result<LocatorEpoch>::failure(LocatorErrc::wrong_pg);
  }
  const auto& proof = authorization.gc_proof;
  if (proof.cluster_epoch == 0 || proof.frozen_seq == 0 ||
      proof.target_content_id != key.content_id ||
      proof.target_generation != key.object_generation) {
    return Result<LocatorEpoch>::failure(LocatorErrc::proof_rejected);
  }
  for (const auto& fence : proof.ref_fences) {
    if (fence.checked_at_sequence < proof.frozen_seq ||
        fence.references != 0) {
      return Result<LocatorEpoch>::failure(LocatorErrc::proof_rejected);
    }
  }
  if (format::compute_gc_proof_v2_digest(proof) != proof.blake3_proof ||
      proof.blake3_proof != proof_digest) {
    return Result<LocatorEpoch>::failure(LocatorErrc::proof_rejected);
  }
  const auto& qc = proof.quorum_cert;
  if (qc.purpose_tag != format::QuorumPurposeTag::gc_erase_v20) {
    return Result<LocatorEpoch>::failure(LocatorErrc::proof_rejected);
  }
  const auto expected_target = format::compute_gc_proof_v2_target_digest(
      qc.cluster_uuid, qc.old_config_digest, qc.committed_index,
      proof.blake3_proof);
  if (qc.target_digest != expected_target) {
    return Result<LocatorEpoch>::failure(LocatorErrc::proof_rejected);
  }
  const auto* cap_auth =
      authorization.auth != nullptr ? authorization.auth : impl_->auth;
  if (cap_auth != nullptr) {
    platform::ports::QuorumCertVerifyInput verify_in{
        qc, authorization.old_config, authorization.new_config, expected_target,
        authorization.committed_features};
    if (!cap_auth->verify_quorum_cert_v21(verify_in)) {
      return Result<LocatorEpoch>::failure(LocatorErrc::proof_rejected);
    }
  } else {
    const auto qc_err = format::verify_quorum_cert_v21(
        qc, expected_target, authorization.old_config, authorization.new_config,
        authorization.committed_features);
    if (qc_err.code != format::FormatErrc::none) {
      return Result<LocatorEpoch>::failure(LocatorErrc::proof_rejected);
    }
  }
  if (authorization.prover != nullptr) {
    if (!authorization.scope.has_value() ||
        !authorization.prover->verify_read_barrier(
            *authorization.scope, authorization.now_boottime_ns)) {
      return Result<LocatorEpoch>::failure(LocatorErrc::proof_rejected);
    }
    if (authorization.quorum_proof.has_value() &&
        !authorization.prover->verify_quorum_proof(
            *authorization.quorum_proof, authorization.now_boottime_ns)) {
      return Result<LocatorEpoch>::failure(LocatorErrc::proof_rejected);
    }
  }

  std::lock_guard wlock(impl_->write_mu_);
  LocatorEpoch next_epoch = 0;
  {
    std::shared_lock<FastSharedMutex> slock(impl_->state_mu_);
    if (auto er_it = impl_->erased.find(key); er_it != impl_->erased.end()) {
      if (er_it->second.second == proof_digest) {
        return Result<LocatorEpoch>::success(er_it->second.first);
      }
      return Result<LocatorEpoch>::failure(LocatorErrc::proof_rejected);
    }
    auto cur_it = impl_->current.find(key);
    if (cur_it == impl_->current.end()) {
      return Result<LocatorEpoch>::failure(LocatorErrc::not_found);
    }
    if (cur_it->second->encoding.cluster_uuid() != qc.cluster_uuid) {
      return Result<LocatorEpoch>::failure(LocatorErrc::proof_rejected);
    }
    if (cur_it->second->epoch == std::numeric_limits<LocatorEpoch>::max()) {
      return Result<LocatorEpoch>::failure(LocatorErrc::epoch_exhausted);
    }
    if (impl_->erased.size() >= impl_->limits.maximum_erased_tombstones) {
      return Result<LocatorEpoch>::failure(LocatorErrc::resource_limit);
    }
    next_epoch = cur_it->second->epoch + 1;
  }

  std::vector<Byte> payload;
  payload.reserve(kKeySize + proof_digest.size() + 8);
  append_key(payload, key);
  append_fixed(payload, proof_digest);
  append_u64(payload, next_epoch);
  const auto appended = impl_->append_wal_frame(kWalRecordErase, payload);
  if (!appended) {
    return Result<LocatorEpoch>::failure(
        appended.error.code, appended.error.system_error,
        appended.error.offset);
  }
  std::unique_lock<FastSharedMutex> slock(impl_->state_mu_);
  impl_->apply_erase_locked(key, next_epoch, proof_digest, true);
  return Result<LocatorEpoch>::success(next_epoch);
}

Status PgLocatorJournal::erase(const ObjectKey&, const ProofDigest&) {
  return {{LocatorErrc::proof_rejected, 0, 0}};
}

Result<PinnedLocator> PgLocatorJournal::pin(const ObjectKey& key) const {
  if (!impl_) {
    return Result<PinnedLocator>::failure(LocatorErrc::invalid_config);
  }
  if (pg_for(key, impl_->pg_count) != impl_->pg_id) {
    return Result<PinnedLocator>::failure(LocatorErrc::wrong_pg);
  }
  std::shared_lock<FastSharedMutex> lock(impl_->state_mu_);
  const auto found = impl_->current.find(key);
  if (found == impl_->current.end()) {
    return Result<PinnedLocator>::failure(LocatorErrc::not_found);
  }
  return Result<PinnedLocator>::success(PinnedLocator(found->second));
}

std::vector<RetiredLocator> PgLocatorJournal::collect_retired() {
  std::vector<RetiredLocator> result;
  if (!impl_) return result;
  std::unique_lock<FastSharedMutex> lock(impl_->state_mu_);
  std::size_t idx = 0;
  while (idx < impl_->retired.size()) {
    if (impl_->retired[idx].pin.expired()) {
      result.push_back({impl_->retired[idx].key, impl_->retired[idx].epoch,
                        std::move(impl_->retired[idx].encoding)});
      if (idx + 1 != impl_->retired.size()) {
        impl_->retired[idx] = std::move(impl_->retired.back());
      }
      impl_->retired.pop_back();
    } else {
      ++idx;
    }
  }
  return result;
}

std::vector<ObjectKey> PgLocatorJournal::keys_for_segment(
    std::uint64_t segment_id) const {
  std::vector<ObjectKey> out;
  if (!impl_ || segment_id == 0) return out;
  std::shared_lock<FastSharedMutex> lock(impl_->state_mu_);
  const auto it = impl_->segment_to_keys.find(segment_id);
  if (it == impl_->segment_to_keys.end()) return out;
  out.assign(it->second.begin(), it->second.end());
  std::sort(out.begin(), out.end());
  return out;
}

bool PgLocatorJournal::has_segment_bindings(
    std::uint64_t segment_id) const noexcept {
  if (!impl_ || segment_id == 0) return false;
  std::shared_lock<FastSharedMutex> lock(impl_->state_mu_);
  return impl_->segment_to_keys.contains(segment_id);
}

Status PgLocatorJournal::checkpoint() {
  if (!impl_) return {{LocatorErrc::invalid_config, 0, 0}};
  std::lock_guard wlock(impl_->write_mu_);
  if (!impl_->wal_log || !impl_->wal_log->is_healthy() || !impl_->ckpt_store) {
    return {{LocatorErrc::io_error, EIO, 0}};
  }

  std::vector<std::shared_ptr<const LocatorVersion>> ordered;
  std::vector<std::pair<ObjectKey, std::pair<LocatorEpoch, ProofDigest>>>
      erased_ordered;
  std::uint64_t snapshot_seq = 0;
  {
    std::shared_lock<FastSharedMutex> slock(impl_->state_mu_);
    ordered.reserve(impl_->current.size());
    for (const auto& [key, version] : impl_->current) {
      static_cast<void>(key);
      ordered.push_back(version);
    }
    erased_ordered.assign(impl_->erased.begin(), impl_->erased.end());
    snapshot_seq = impl_->sequence;
  }
  std::sort(ordered.begin(), ordered.end(),
            [](const auto& left, const auto& right) {
              return left->key < right->key;
            });
  std::sort(erased_ordered.begin(), erased_ordered.end(),
            [](const auto& left, const auto& right) {
              return left.first < right.first;
            });

  std::vector<Byte> payload;
  payload.reserve(28 + ordered.size() * (kCheckpointFixedEntrySize +
                                         kEncodingHeaderSize) +
                  erased_ordered.size() * (kKeySize + 40));
  append_u32(payload, kCheckpointPayloadVersion);
  append_u32(payload, impl_->pg_id);
  append_u32(payload, impl_->pg_count);
  append_u64(payload, static_cast<std::uint64_t>(ordered.size()));
  append_u64(payload, static_cast<std::uint64_t>(erased_ordered.size()));
  const std::size_t max_ckpt_payload =
      impl_->limits.maximum_checkpoint_bytes - wal::kCheckpointHeaderBytes;
  for (const auto& version : ordered) {
    const auto required =
        kCheckpointFixedEntrySize + kEncodingHeaderSize +
        version->encoding.shards().size() *
            (kPhysicalShardSize + format::kReceiptV2FrameSize);
    if (required > max_ckpt_payload ||
        payload.size() > max_ckpt_payload - required) {
      return {{LocatorErrc::resource_limit, 0, 0}};
    }
    append_key(payload, version->key);
    append_u64(payload, version->epoch);
    if (!append_encoding(payload, version->encoding)) {
      return {{LocatorErrc::corrupt_checkpoint, 0, 0}};
    }
  }
  for (const auto& [ekey, einfo] : erased_ordered) {
    if (kKeySize + 40 > max_ckpt_payload ||
        payload.size() > max_ckpt_payload - (kKeySize + 40)) {
      return {{LocatorErrc::resource_limit, 0, 0}};
    }
    append_key(payload, ekey);
    append_u64(payload, einfo.first);
    append_fixed(payload, einfo.second);
  }

  const auto store_st = impl_->ckpt_store->store(
      snapshot_seq, impl_->pg_id,
      std::as_bytes(std::span<const Byte>(payload)));
  if (!store_st) {
    return {from_wal(store_st.error(), true)};
  }
  const auto reset_st = impl_->wal_log->reset_for_checkpoint(snapshot_seq);
  if (!reset_st) {
    return {from_wal(reset_st.error())};
  }
  return {};
}

std::size_t PgLocatorJournal::size() const noexcept {
  return impl_ ? impl_->cached_size.load(std::memory_order_acquire) : 0;
}
std::uint64_t PgLocatorJournal::journal_sequence() const noexcept {
  return impl_ ? impl_->cached_sequence.load(std::memory_order_acquire) : 0;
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
