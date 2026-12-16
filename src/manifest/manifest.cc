#include <harnessfs/manifest/manifest.hpp>

#include <algorithm>
#include <array>
#include <cstring>
#include <limits>
#include <map>
#include <mutex>
#include <set>
#include <shared_mutex>
#include <unordered_map>
#include <utility>

namespace harnessfs::manifest {
namespace {

template <std::size_t Size>
bool all_zero(const std::array<Byte, Size>& value) noexcept {
  return std::all_of(value.begin(), value.end(),
                     [](Byte byte) { return byte == 0; });
}

class Writer {
 public:
  void u8(std::uint8_t value) { bytes_.push_back(value); }
  void u16(std::uint16_t value) {
    u8(static_cast<std::uint8_t>(value >> 8U));
    u8(static_cast<std::uint8_t>(value));
  }
  void u32(std::uint32_t value) {
    for (unsigned shift = 32; shift != 0; shift -= 8) {
      u8(static_cast<std::uint8_t>(value >> (shift - 8)));
    }
  }
  void u64(std::uint64_t value) {
    for (unsigned shift = 64; shift != 0; shift -= 8) {
      u8(static_cast<std::uint8_t>(value >> (shift - 8)));
    }
  }
  template <std::size_t Size>
  void fixed(const std::array<Byte, Size>& value) {
    bytes_.insert(bytes_.end(), value.begin(), value.end());
  }
  [[nodiscard]] const Bytes& bytes() const noexcept { return bytes_; }
  [[nodiscard]] Bytes finish() && { return std::move(bytes_); }

 private:
  Bytes bytes_;
};

class Reader {
 public:
  explicit Reader(std::span<const Byte> bytes) : bytes_(bytes) {}

  bool u8(std::uint8_t& value) {
    if (remaining() < 1) return false;
    value = bytes_[offset_++];
    return true;
  }
  bool u16(std::uint16_t& value) {
    if (remaining() < 2) return false;
    value = static_cast<std::uint16_t>(bytes_[offset_]) << 8U |
            static_cast<std::uint16_t>(bytes_[offset_ + 1]);
    offset_ += 2;
    return true;
  }
  bool u32(std::uint32_t& value) {
    if (remaining() < 4) return false;
    value = 0;
    for (unsigned index = 0; index != 4; ++index) {
      value = static_cast<std::uint32_t>((value << 8U) | bytes_[offset_++]);
    }
    return true;
  }
  bool u64(std::uint64_t& value) {
    if (remaining() < 8) return false;
    value = 0;
    for (unsigned index = 0; index != 8; ++index) {
      value = (value << 8U) | bytes_[offset_++];
    }
    return true;
  }
  template <std::size_t Size>
  bool fixed(std::array<Byte, Size>& value) {
    if (remaining() < Size) return false;
    std::copy_n(bytes_.begin() + static_cast<std::ptrdiff_t>(offset_), Size,
                value.begin());
    offset_ += Size;
    return true;
  }
  [[nodiscard]] std::size_t remaining() const noexcept {
    return bytes_.size() - offset_;
  }

 private:
  std::span<const Byte> bytes_;
  std::size_t offset_{};
};

constexpr std::array<Byte, 4> kBlockMagic{'H', 'F', 'M', 'B'};
constexpr std::size_t kFixedBlockBytes = 44;
constexpr std::size_t kLeafBytes = 88;
constexpr std::size_t kChildBytes = 64;

ManifestErrc validate_block(const ManifestBlock& block) noexcept {
  if ((block.kind != BlockKind::leaf && block.kind != BlockKind::branch) ||
      block.generation == 0 || block.logical_begin > block.logical_end) {
    return ManifestErrc::malformed_block;
  }
  if (block.extents.size() > std::numeric_limits<std::uint32_t>::max() ||
      block.children.size() > std::numeric_limits<std::uint32_t>::max()) {
    return ManifestErrc::resource_limit;
  }

  if (block.kind == BlockKind::leaf) {
    if (!block.children.empty()) return ManifestErrc::noncanonical;
    std::uint64_t previous_end = block.logical_begin;
    bool first = true;
    for (const auto& extent : block.extents) {
      if (all_zero(extent.content_id) || extent.object_generation == 0 ||
          extent.logical_length == 0 || all_zero(extent.content_root) ||
          extent.logical_offset >
              std::numeric_limits<std::uint64_t>::max() -
                  extent.logical_length) {
        return ManifestErrc::malformed_block;
      }
      const auto end = extent.logical_offset + extent.logical_length;
      if (extent.logical_offset < block.logical_begin ||
          end > block.logical_end ||
          (!first && extent.logical_offset < previous_end)) {
        return ManifestErrc::noncanonical;
      }
      first = false;
      previous_end = end;
    }
    return ManifestErrc::none;
  }

  if (!block.extents.empty() || block.children.empty()) {
    return ManifestErrc::noncanonical;
  }
  std::uint64_t previous_end = block.logical_begin;
  bool first = true;
  std::set<BlockRef> unique;
  for (const auto& child : block.children) {
    if (all_zero(child.object_id) || child.generation == 0 ||
        child.logical_begin >= child.logical_end ||
        child.logical_begin < block.logical_begin ||
        child.logical_end > block.logical_end ||
        (!first && child.logical_begin < previous_end) ||
        !unique.insert(child).second) {
      return ManifestErrc::noncanonical;
    }
    first = false;
    previous_end = child.logical_end;
  }
  return ManifestErrc::none;
}

Bytes encode_unchecked(const ManifestBlock& block) {
  Writer writer;
  writer.fixed(kBlockMagic);
  writer.u16(kManifestBlockFormatVersion);
  writer.u8(static_cast<std::uint8_t>(block.kind));
  writer.u8(0);
  writer.u64(block.generation);
  writer.u64(block.block_index);
  writer.u64(block.logical_begin);
  writer.u64(block.logical_end);
  if (block.kind == BlockKind::leaf) {
    writer.u32(static_cast<std::uint32_t>(block.extents.size()));
    for (const auto& extent : block.extents) {
      writer.fixed(extent.content_id);
      writer.u64(extent.object_generation);
      writer.u64(extent.logical_offset);
      writer.u64(extent.logical_length);
      writer.fixed(extent.content_root);
    }
  } else {
    writer.u32(static_cast<std::uint32_t>(block.children.size()));
    for (const auto& child : block.children) {
      writer.fixed(child.object_id);
      writer.u64(child.generation);
      writer.u64(child.block_index);
      writer.u64(child.logical_begin);
      writer.u64(child.logical_end);
    }
  }
  return std::move(writer).finish();
}

BlockRef reference_for(const ManifestBlock& block,
                       std::span<const Byte> bytes) noexcept {
  return {blake3_256(bytes), block.generation, block.block_index,
          block.logical_begin, block.logical_end};
}

}  // namespace

Result<EncodedBlock> encode_manifest_block(const ManifestBlock& block,
                                           std::uint32_t maximum_bytes) {
  const auto validation = validate_block(block);
  if (validation != ManifestErrc::none) {
    return Result<EncodedBlock>::failure(validation);
  }
  const std::size_t item_bytes =
      block.kind == BlockKind::leaf ? kLeafBytes : kChildBytes;
  const std::size_t count = block.kind == BlockKind::leaf
                                ? block.extents.size()
                                : block.children.size();
  if (maximum_bytes < kFixedBlockBytes ||
      count > (maximum_bytes - kFixedBlockBytes) / item_bytes) {
    return Result<EncodedBlock>::failure(ManifestErrc::resource_limit, {},
                                         maximum_bytes,
                                         kFixedBlockBytes + count * item_bytes);
  }
  auto bytes = encode_unchecked(block);
  const auto reference = reference_for(block, bytes);
  return Result<EncodedBlock>::success(
      {reference, block, std::move(bytes)});
}

Result<EncodedBlock> decode_manifest_block(std::span<const Byte> bytes,
                                           std::uint32_t maximum_bytes) {
  if (bytes.size() > maximum_bytes) {
    return Result<EncodedBlock>::failure(ManifestErrc::resource_limit, {},
                                         maximum_bytes, bytes.size());
  }
  if (bytes.size() < kFixedBlockBytes) {
    return Result<EncodedBlock>::failure(ManifestErrc::malformed_block, {},
                                         kFixedBlockBytes, bytes.size());
  }
  Reader reader(bytes);
  std::array<Byte, 4> magic{};
  std::uint16_t version{};
  std::uint8_t kind{};
  std::uint8_t reserved{};
  std::uint32_t count{};
  ManifestBlock block;
  if (!reader.fixed(magic) || !reader.u16(version) || !reader.u8(kind) ||
      !reader.u8(reserved) || !reader.u64(block.generation) ||
      !reader.u64(block.block_index) || !reader.u64(block.logical_begin) ||
      !reader.u64(block.logical_end) || !reader.u32(count)) {
    return Result<EncodedBlock>::failure(ManifestErrc::malformed_block);
  }
  if (magic != kBlockMagic || version != kManifestBlockFormatVersion) {
    return Result<EncodedBlock>::failure(ManifestErrc::malformed_block);
  }
  if (reserved != 0) {
    return Result<EncodedBlock>::failure(ManifestErrc::noncanonical);
  }
  block.kind = static_cast<BlockKind>(kind);
  const std::size_t item_bytes = block.kind == BlockKind::leaf
                                     ? kLeafBytes
                                     : block.kind == BlockKind::branch
                                           ? kChildBytes
                                           : 0;
  if (item_bytes == 0 || count > (maximum_bytes - kFixedBlockBytes) / item_bytes ||
      bytes.size() != kFixedBlockBytes +
                          static_cast<std::size_t>(count) * item_bytes) {
    return Result<EncodedBlock>::failure(ManifestErrc::malformed_block);
  }
  if (block.kind == BlockKind::leaf) {
    block.extents.resize(count);
    for (auto& extent : block.extents) {
      if (!reader.fixed(extent.content_id) ||
          !reader.u64(extent.object_generation) ||
          !reader.u64(extent.logical_offset) ||
          !reader.u64(extent.logical_length) ||
          !reader.fixed(extent.content_root)) {
        return Result<EncodedBlock>::failure(ManifestErrc::malformed_block);
      }
    }
  } else {
    block.children.resize(count);
    for (auto& child : block.children) {
      if (!reader.fixed(child.object_id) || !reader.u64(child.generation) ||
          !reader.u64(child.block_index) ||
          !reader.u64(child.logical_begin) ||
          !reader.u64(child.logical_end)) {
        return Result<EncodedBlock>::failure(ManifestErrc::malformed_block);
      }
    }
  }
  if (reader.remaining() != 0) {
    return Result<EncodedBlock>::failure(ManifestErrc::noncanonical);
  }
  const auto validation = validate_block(block);
  if (validation != ManifestErrc::none) {
    return Result<EncodedBlock>::failure(validation);
  }
  Bytes owned(bytes.begin(), bytes.end());
  if (encode_unchecked(block) != owned) {
    return Result<EncodedBlock>::failure(ManifestErrc::noncanonical);
  }
  return Result<EncodedBlock>::success(
      {reference_for(block, owned), std::move(block), std::move(owned)});
}

Result<ManifestBlock> verify_manifest_block(std::span<const Byte> bytes,
                                            const BlockRef& expected,
                                            std::uint32_t maximum_bytes) {
  auto decoded = decode_manifest_block(bytes, maximum_bytes);
  if (!decoded) {
    return Result<ManifestBlock>::failure(
        decoded.error().code, expected, decoded.error().expected,
        decoded.error().actual);
  }
  if (decoded.value().reference != expected) {
    return Result<ManifestBlock>::failure(ManifestErrc::checksum_mismatch,
                                          expected);
  }
  return Result<ManifestBlock>::success(std::move(decoded.value().block));
}

bool BlockProtection::fully_protected() const noexcept {
  return !receipts.empty() &&
         std::all_of(receipts.begin(), receipts.end(),
                     [](const auto& receipt) { return receipt.has_value(); });
}

std::vector<std::uint8_t> BlockProtection::missing_replicas() const {
  std::vector<std::uint8_t> result;
  for (std::size_t index = 0; index != receipts.size(); ++index) {
    if (!receipts[index]) result.push_back(static_cast<std::uint8_t>(index));
  }
  return result;
}

struct ManifestStore::Impl {
  struct StoredBlock {
    Bytes bytes;
    BlockProtection protection;
    std::optional<ManifestBlock> verified_block;
  };

  struct ReceiptKey {
    Digest256 object_id{};
    std::uint64_t generation{};
    std::uint64_t block_index{};

    friend bool operator==(const ReceiptKey&, const ReceiptKey&) = default;
  };

  struct ReceiptKeyHash {
    std::size_t operator()(const ReceiptKey& k) const noexcept {
      std::uint64_t h = 0;
      std::memcpy(&h, k.object_id.data(), sizeof(h));
      h ^= k.generation * 0x9e3779b97f4a7c15ULL;
      h ^= k.block_index * 0xbf58476d1ce4e5b9ULL;
      return static_cast<std::size_t>(h);
    }
  };

  struct Graph {
    ManifestError error;
    std::vector<LogicalExtent> extents;
    std::set<BlockRef> visited;
    std::set<BlockRef> active;
  };

  Impl(ManifestConfig initial_config, Protection initial_policy)
      : config(std::move(initial_config)), policy(initial_policy) {}

  ManifestConfig config;
  Protection policy;
  mutable std::shared_mutex mutex;
  std::map<BlockRef, StoredBlock> blocks;
  std::unordered_map<ReceiptKey, StoredBlock*, ReceiptKeyHash> receipt_index;
  std::map<BlockRef, std::size_t> reachable_counts;
  std::map<std::uint64_t, InodeManifest> inodes;
  std::uint64_t namespace_sequence{};

  [[nodiscard]] std::size_t width() const noexcept {
    return static_cast<std::size_t>(policy);
  }

  [[nodiscard]] bool eligible(const ReplicaTarget& target) const noexcept {
    return std::find(config.eligible_targets.begin(),
                     config.eligible_targets.end(), target) !=
           config.eligible_targets.end();
  }

  [[nodiscard]] ManifestErrc validate_placement(
      std::span<const ReplicaTarget> placement) const noexcept {
    if (placement.size() != width()) return ManifestErrc::invalid_argument;
    std::set<Uuid> nodes;
    std::set<Uuid> devices;
    for (const auto& target : placement) {
      if (!eligible(target) || !nodes.insert(target.storage_node_uuid).second ||
          !devices.insert(target.device_uuid).second) {
        return ManifestErrc::invalid_argument;
      }
    }
    return ManifestErrc::none;
  }

  StoredBlock* receipt_block(const DurableReceipt& receipt) noexcept {
    const auto found = receipt_index.find(
        {receipt.object_id, receipt.data_generation, receipt.extent_index});
    return found == receipt_index.end() ? nullptr : found->second;
  }

  [[nodiscard]] Result<bool> apply_receipt(const DurableReceipt& receipt) {
    std::unique_lock lock(mutex);
    auto* stored = receipt_block(receipt);
    if (stored == nullptr) {
      return Result<bool>::failure(ManifestErrc::unexpected_receipt);
    }
    const auto& state = stored->protection;
    const BlockRef reference = state.reference;
    const std::size_t shard = receipt.shard_index;
    const std::uint8_t expected_m = policy == Protection::rep2 ? 1 : 2;
    if (receipt.cluster_uuid != config.cluster_uuid ||
        receipt.object_id != reference.object_id ||
        receipt.data_generation != reference.generation ||
        receipt.extent_index != reference.block_index ||
        receipt.layout_epoch != config.layout_epoch || receipt.k != 1 ||
        receipt.m != expected_m || shard >= state.targets.size() ||
        receipt.payload_length != state.payload_length ||
        receipt.payload_blake3 != reference.object_id ||
        (shard < state.targets.size() &&
         (receipt.storage_node_uuid != state.targets[shard].storage_node_uuid ||
          receipt.device_uuid != state.targets[shard].device_uuid))) {
      return Result<bool>::failure(ManifestErrc::receipt_mismatch, reference,
                                   width(), shard);
    }
    auto& slot = stored->protection.receipts[shard];
    if (!slot) {
      slot = receipt;
      return Result<bool>::success(true);
    }
    if (*slot == receipt) return Result<bool>::success(false);
    return Result<bool>::failure(ManifestErrc::receipt_conflict, reference,
                                 slot->seal_sequence, receipt.seal_sequence);
  }

  void walk(const BlockRef& reference, std::size_t depth,
            bool require_protection, Graph& graph) const {
    if (graph.error.code != ManifestErrc::none) return;
    if (depth > config.maximum_tree_depth ||
        graph.visited.size() >= config.maximum_manifest_blocks) {
      graph.error = {ManifestErrc::resource_limit, reference,
                     config.maximum_manifest_blocks, graph.visited.size(), {}};
      return;
    }
    if (graph.active.contains(reference)) {
      graph.error = {ManifestErrc::malformed_graph, reference, 0, 0, {}};
      return;
    }
    const auto found = blocks.find(reference);
    if (found == blocks.end()) {
      graph.error = {ManifestErrc::unreachable_root, reference, 0, 0, {}};
      return;
    }
    if (require_protection && !found->second.protection.fully_protected()) {
      graph.error = {ManifestErrc::incomplete_protection, reference, width(),
                     width() - found->second.protection.missing_replicas().size(),
                     found->second.protection.missing_replicas()};
      return;
    }
    const ManifestBlock* block_ptr = nullptr;
    std::optional<ManifestBlock> decoded_fallback;
    if (found->second.verified_block.has_value()) {
      block_ptr = &*found->second.verified_block;
    } else {
      auto verified = verify_manifest_block(found->second.bytes, reference,
                                            config.maximum_block_bytes);
      if (!verified) {
        graph.error = verified.error();
        return;
      }
      decoded_fallback = std::move(verified).value();
      block_ptr = &*decoded_fallback;
    }
    graph.visited.insert(reference);
    graph.active.insert(reference);
    if (block_ptr->kind == BlockKind::leaf) {
      graph.extents.insert(graph.extents.end(), block_ptr->extents.begin(),
                           block_ptr->extents.end());
    } else {
      for (const auto& child : block_ptr->children) {
        if (child.object_id == reference.object_id) {
          graph.error = {ManifestErrc::malformed_graph, child, 0, 0, {}};
          break;
        }
        walk(child, depth + 1, require_protection, graph);
        if (graph.error.code != ManifestErrc::none) break;
      }
    }
    graph.active.erase(reference);
  }

  [[nodiscard]] Graph graph(const BlockRef& root,
                            bool require_protection) const {
    Graph result;
    if (root.logical_begin != 0 || all_zero(root.object_id) ||
        root.generation == 0) {
      result.error = {ManifestErrc::unreachable_root, root, 0, 0, {}};
      return result;
    }
    walk(root, 1, require_protection, result);
    if (result.error.code != ManifestErrc::none) return result;
    std::uint64_t previous_end = 0;
    bool first = true;
    for (const auto& extent : result.extents) {
      if ((!first && extent.logical_offset < previous_end) ||
          extent.logical_offset + extent.logical_length > root.logical_end) {
        result.error = {ManifestErrc::malformed_graph, root, 0, 0, {}};
        break;
      }
      first = false;
      previous_end = extent.logical_offset + extent.logical_length;
    }
    return result;
  }
};

ManifestStore::ManifestStore() noexcept = default;
ManifestStore::~ManifestStore() = default;
ManifestStore::ManifestStore(ManifestStore&&) noexcept = default;
ManifestStore& ManifestStore::operator=(ManifestStore&&) noexcept = default;

ManifestStore::ManifestStore(std::unique_ptr<Impl> implementation) noexcept
    : impl_(std::move(implementation)) {}

Result<ManifestStore> ManifestStore::create(ManifestConfig config) {
  if (all_zero(config.cluster_uuid) || config.layout_epoch == 0 ||
      config.maximum_block_bytes < kFixedBlockBytes ||
      config.maximum_block_bytes > format::kMaximumLogicalRecord ||
      config.maximum_manifest_blocks == 0 || config.maximum_tree_depth == 0 ||
      config.eligible_targets.empty()) {
    return Result<ManifestStore>::failure(ManifestErrc::invalid_config);
  }
  std::set<Uuid> nodes;
  std::set<Uuid> devices;
  std::set<ReplicaTarget> targets;
  for (const auto& target : config.eligible_targets) {
    if (all_zero(target.storage_node_uuid) || all_zero(target.device_uuid) ||
        !devices.insert(target.device_uuid).second ||
        !targets.insert(target).second) {
      return Result<ManifestStore>::failure(ManifestErrc::invalid_config);
    }
    nodes.insert(target.storage_node_uuid);
  }
  if (nodes.size() < 2 || nodes.size() > 4) {
    return Result<ManifestStore>::failure(ManifestErrc::invalid_config, {}, 2,
                                          nodes.size());
  }
  const auto policy = nodes.size() == 2 ? Protection::rep2 : Protection::rep3;
  return Result<ManifestStore>::success(ManifestStore(
      std::make_unique<Impl>(std::move(config), policy)));
}

Protection ManifestStore::protection() const noexcept {
  return impl_ ? impl_->policy : Protection::rep2;
}

std::size_t ManifestStore::required_replicas() const noexcept {
  return impl_ ? impl_->width() : 0;
}

Result<BlockRef> ManifestStore::stage_block(
    const ManifestBlock& block, std::span<const ReplicaTarget> placement) {
  if (!impl_) return Result<BlockRef>::failure(ManifestErrc::invalid_config);
  const auto encoded =
      encode_manifest_block(block, impl_->config.maximum_block_bytes);
  if (!encoded) {
    return Result<BlockRef>::failure(encoded.error().code, {},
                                     encoded.error().expected,
                                     encoded.error().actual);
  }
  return stage_encoded_block(encoded.value().bytes, placement);
}

Result<BlockRef> ManifestStore::stage_encoded_block(
    std::span<const Byte> bytes, std::span<const ReplicaTarget> placement) {
  if (!impl_) return Result<BlockRef>::failure(ManifestErrc::invalid_config);
  const auto decoded =
      decode_manifest_block(bytes, impl_->config.maximum_block_bytes);
  if (!decoded) {
    return Result<BlockRef>::failure(decoded.error().code, {},
                                     decoded.error().expected,
                                     decoded.error().actual);
  }
  if (const auto error = impl_->validate_placement(placement);
      error != ManifestErrc::none) {
    return Result<BlockRef>::failure(error, decoded.value().reference,
                                     impl_->width(), placement.size());
  }
  std::unique_lock lock(impl_->mutex);
  const auto found = impl_->blocks.find(decoded.value().reference);
  if (found != impl_->blocks.end()) {
    if (found->second.bytes != decoded.value().bytes ||
        found->second.protection.targets !=
            std::vector<ReplicaTarget>(placement.begin(), placement.end())) {
      return Result<BlockRef>::failure(ManifestErrc::immutable_conflict,
                                       decoded.value().reference);
    }
    return Result<BlockRef>::success(decoded.value().reference);
  }
  if (impl_->blocks.size() >= impl_->config.maximum_manifest_blocks) {
    return Result<BlockRef>::failure(ManifestErrc::resource_limit,
                                     decoded.value().reference,
                                     impl_->config.maximum_manifest_blocks,
                                     impl_->blocks.size());
  }
  BlockProtection protection{decoded.value().reference,
                             static_cast<std::uint32_t>(bytes.size()),
                             impl_->policy,
                             {placement.begin(), placement.end()},
                             std::vector<std::optional<DurableReceipt>>(
                                 impl_->width())};
  const auto reference = decoded.value().reference;
  auto [it, inserted] = impl_->blocks.emplace(
      reference,
      Impl::StoredBlock{decoded.value().bytes, std::move(protection),
                        decoded.value().block});
  if (inserted) {
    impl_->receipt_index.emplace(
        Impl::ReceiptKey{reference.object_id, reference.generation,
                         reference.block_index},
        &it->second);
  }
  return Result<BlockRef>::success(reference);
}

Result<bool> ManifestStore::record_receipt(const DurableReceipt& receipt) {
  if (!impl_) return Result<bool>::failure(ManifestErrc::invalid_config);
  if (receipt.version != format::kReceiptVersion ||
      all_zero(receipt.cluster_uuid) || all_zero(receipt.object_id) ||
      receipt.data_generation == 0 || receipt.layout_epoch == 0 ||
      all_zero(receipt.storage_node_uuid) || all_zero(receipt.device_uuid) ||
      !format::detail::known_layout(receipt.k, receipt.m, receipt.shard_index) ||
      receipt.payload_length == 0 ||
      receipt.payload_length > format::kMaximumLogicalRecord ||
      all_zero(receipt.payload_blake3) || receipt.seal_sequence == 0) {
    return Result<bool>::failure(ManifestErrc::invalid_receipt);
  }
  return impl_->apply_receipt(receipt);
}

Result<bool> ManifestStore::record_receipt(
    std::span<const Byte> encoded_receipt) {
  if (!impl_) return Result<bool>::failure(ManifestErrc::invalid_config);
  const auto decoded = format::decode_receipt(encoded_receipt);
  if (!decoded) {
    return Result<bool>::failure(
        ManifestErrc::invalid_receipt, {}, 0,
        static_cast<std::uint64_t>(decoded.error().code));
  }
  return impl_->apply_receipt(decoded.value());
}

std::optional<BlockProtection> ManifestStore::block_state(
    const BlockRef& block) const {
  if (!impl_) return std::nullopt;
  std::shared_lock lock(impl_->mutex);
  const auto found = impl_->blocks.find(block);
  if (found == impl_->blocks.end()) return std::nullopt;
  return found->second.protection;
}

bool ManifestStore::fully_protected(const BlockRef& block) const {
  const auto state = block_state(block);
  return state && state->fully_protected();
}

Result<InodeManifest> ManifestStore::commit_inode(
    std::uint64_t inode, std::uint64_t expected_generation,
    const BlockRef& root) {
  if (!impl_ || inode == 0) {
    return Result<InodeManifest>::failure(ManifestErrc::invalid_argument, root);
  }
  std::unique_lock lock(impl_->mutex);
  const auto current = impl_->inodes.find(inode);
  if (current != impl_->inodes.end() && current->second.root == root) {
    return Result<InodeManifest>::success(current->second);
  }
  const std::uint64_t actual_generation =
      current == impl_->inodes.end() ? 0 : current->second.data_generation;
  if (actual_generation != expected_generation ||
      root.generation <= expected_generation) {
    return Result<InodeManifest>::failure(ManifestErrc::generation_conflict,
                                          root, expected_generation,
                                          actual_generation);
  }
  auto graph = impl_->graph(root, true);
  if (graph.error.code != ManifestErrc::none) {
    return Result<InodeManifest>::failure(
        graph.error.code, graph.error.block, graph.error.expected,
        graph.error.actual, std::move(graph.error.missing_replicas));
  }
  if (impl_->namespace_sequence == std::numeric_limits<std::uint64_t>::max()) {
    return Result<InodeManifest>::failure(ManifestErrc::counter_exhausted,
                                          root);
  }
  InodeManifest committed{inode, root.generation, root,
                          ++impl_->namespace_sequence};
  if (current != impl_->inodes.end()) {
    const auto old_graph = impl_->graph(current->second.root, false);
    for (const auto& ref : old_graph.visited) {
      auto rc = impl_->reachable_counts.find(ref);
      if (rc != impl_->reachable_counts.end()) {
        if (rc->second <= 1) {
          impl_->reachable_counts.erase(rc);
        } else {
          --rc->second;
        }
      }
    }
  }
  for (const auto& ref : graph.visited) {
    ++impl_->reachable_counts[ref];
  }
  impl_->inodes[inode] = committed;
  return Result<InodeManifest>::success(committed);
}

std::optional<InodeManifest> ManifestStore::inode_manifest(
    std::uint64_t inode) const {
  if (!impl_) return std::nullopt;
  std::shared_lock lock(impl_->mutex);
  const auto found = impl_->inodes.find(inode);
  if (found == impl_->inodes.end()) return std::nullopt;
  return found->second;
}

Result<ManifestView> ManifestStore::read_inode(std::uint64_t inode) const {
  if (!impl_ || inode == 0) {
    return Result<ManifestView>::failure(ManifestErrc::invalid_argument);
  }
  std::shared_lock lock(impl_->mutex);
  const auto found = impl_->inodes.find(inode);
  if (found == impl_->inodes.end()) {
    return Result<ManifestView>::failure(
        ManifestErrc::no_committed_manifest);
  }
  auto graph = impl_->graph(found->second.root, true);
  if (graph.error.code != ManifestErrc::none) {
    return Result<ManifestView>::failure(
        graph.error.code, graph.error.block, graph.error.expected,
        graph.error.actual, std::move(graph.error.missing_replicas));
  }
  return Result<ManifestView>::success(
      {found->second, found->second.root.logical_end,
       std::move(graph.extents)});
}

bool ManifestStore::reachable(const BlockRef& block) const {
  if (!impl_) return false;
  std::shared_lock lock(impl_->mutex);
  return impl_->reachable_counts.contains(block);
}

std::uint64_t ManifestStore::namespace_sequence() const noexcept {
  if (!impl_) return 0;
  std::shared_lock lock(impl_->mutex);
  return impl_->namespace_sequence;
}

}  // namespace harnessfs::manifest
