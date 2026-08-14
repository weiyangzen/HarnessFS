#include <harnessfs/manifest/manifest.hpp>

#include <algorithm>
#include <array>
#include <bit>
#include <limits>
#include <map>
#include <mutex>
#include <set>
#include <shared_mutex>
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
    if (all_zero(child.object_id) || child.generation != block.generation ||
        child.logical_begin >= child.logical_end ||
        child.logical_begin < block.logical_begin ||
        child.logical_end > block.logical_end ||
        (!first && child.logical_begin < previous_end) ||
        (child.block_index == block.block_index) || !unique.insert(child).second) {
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

// ---- Minimal portable BLAKE3 ------------------------------------------------

using Words8 = std::array<std::uint32_t, 8>;
using Words16 = std::array<std::uint32_t, 16>;

constexpr Words8 kBlake3Iv{0x6A09E667U, 0xBB67AE85U, 0x3C6EF372U,
                           0xA54FF53AU, 0x510E527FU, 0x9B05688CU,
                           0x1F83D9ABU, 0x5BE0CD19U};
constexpr std::uint32_t kChunkStart = 1U;
constexpr std::uint32_t kChunkEnd = 2U;
constexpr std::uint32_t kParent = 4U;
constexpr std::uint32_t kRoot = 8U;
constexpr std::size_t kBlakeBlockBytes = 64;
constexpr std::size_t kBlakeChunkBytes = 1024;

constexpr std::array<std::array<std::uint8_t, 16>, 7> kMessageSchedule{{
    {{0, 1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12, 13, 14, 15}},
    {{2, 6, 3, 10, 7, 0, 4, 13, 1, 11, 12, 5, 9, 14, 15, 8}},
    {{3, 4, 10, 12, 13, 2, 7, 14, 6, 5, 9, 0, 11, 15, 8, 1}},
    {{10, 7, 12, 9, 14, 3, 13, 15, 4, 0, 11, 2, 5, 8, 1, 6}},
    {{12, 13, 9, 11, 15, 10, 14, 8, 7, 2, 5, 3, 0, 1, 6, 4}},
    {{9, 14, 11, 5, 8, 12, 15, 1, 13, 3, 0, 10, 2, 6, 4, 7}},
    {{11, 15, 5, 0, 1, 9, 8, 6, 14, 10, 2, 12, 3, 4, 7, 13}},
}};

void mix(Words16& state, std::size_t a, std::size_t b, std::size_t c,
         std::size_t d, std::uint32_t x, std::uint32_t y) noexcept {
  state[a] = state[a] + state[b] + x;
  state[d] = std::rotr(state[d] ^ state[a], 16);
  state[c] += state[d];
  state[b] = std::rotr(state[b] ^ state[c], 12);
  state[a] = state[a] + state[b] + y;
  state[d] = std::rotr(state[d] ^ state[a], 8);
  state[c] += state[d];
  state[b] = std::rotr(state[b] ^ state[c], 7);
}

Words16 compress(const Words8& chaining_value, const Words16& block,
                 std::uint64_t counter, std::uint32_t block_length,
                 std::uint32_t flags) noexcept {
  Words16 state{};
  std::copy(chaining_value.begin(), chaining_value.end(), state.begin());
  std::copy_n(kBlake3Iv.begin(), 4, state.begin() + 8);
  state[12] = static_cast<std::uint32_t>(counter);
  state[13] = static_cast<std::uint32_t>(counter >> 32U);
  state[14] = block_length;
  state[15] = flags;

  for (const auto& schedule : kMessageSchedule) {
    mix(state, 0, 4, 8, 12, block[schedule[0]], block[schedule[1]]);
    mix(state, 1, 5, 9, 13, block[schedule[2]], block[schedule[3]]);
    mix(state, 2, 6, 10, 14, block[schedule[4]], block[schedule[5]]);
    mix(state, 3, 7, 11, 15, block[schedule[6]], block[schedule[7]]);
    mix(state, 0, 5, 10, 15, block[schedule[8]], block[schedule[9]]);
    mix(state, 1, 6, 11, 12, block[schedule[10]], block[schedule[11]]);
    mix(state, 2, 7, 8, 13, block[schedule[12]], block[schedule[13]]);
    mix(state, 3, 4, 9, 14, block[schedule[14]], block[schedule[15]]);
  }
  for (std::size_t index = 0; index != 8; ++index) {
    state[index] ^= state[index + 8];
    state[index + 8] ^= chaining_value[index];
  }
  return state;
}

Words16 load_words(std::span<const Byte> block) noexcept {
  Words16 words{};
  for (std::size_t index = 0; index != block.size(); ++index) {
    words[index / 4] |= static_cast<std::uint32_t>(block[index])
                        << (8U * (index % 4));
  }
  return words;
}

struct BlakeOutput {
  Words8 input_cv;
  Words16 block_words;
  std::uint64_t counter{};
  std::uint32_t block_length{};
  std::uint32_t flags{};
};

Words8 chaining_value(const BlakeOutput& output) noexcept {
  const auto compressed =
      compress(output.input_cv, output.block_words, output.counter,
               output.block_length, output.flags);
  Words8 result{};
  std::copy_n(compressed.begin(), result.size(), result.begin());
  return result;
}

BlakeOutput chunk_output(std::span<const Byte> chunk,
                         std::uint64_t chunk_index) noexcept {
  Words8 cv = kBlake3Iv;
  const std::size_t blocks = std::max<std::size_t>(
      1, (chunk.size() + kBlakeBlockBytes - 1) / kBlakeBlockBytes);
  for (std::size_t index = 0; index + 1 < blocks; ++index) {
    const auto words =
        load_words(chunk.subspan(index * kBlakeBlockBytes, kBlakeBlockBytes));
    const auto state = compress(cv, words, chunk_index, kBlakeBlockBytes,
                                index == 0 ? kChunkStart : 0);
    std::copy_n(state.begin(), cv.size(), cv.begin());
  }
  const std::size_t offset = (blocks - 1) * kBlakeBlockBytes;
  const auto final_block = chunk.subspan(offset);
  return {cv, load_words(final_block), chunk_index,
          static_cast<std::uint32_t>(final_block.size()),
          kChunkEnd | (blocks == 1 ? kChunkStart : 0)};
}

BlakeOutput parent_output(const Words8& left, const Words8& right) noexcept {
  Words16 block{};
  std::copy(left.begin(), left.end(), block.begin());
  std::copy(right.begin(), right.end(), block.begin() + 8);
  return {kBlake3Iv, block, 0, kBlakeBlockBytes, kParent};
}

std::size_t left_subtree_chunks(std::size_t chunks) noexcept {
  std::size_t result = 1;
  while (result <= (chunks - 1) / 2) result *= 2;
  return result;
}

Words8 subtree_cv(std::span<const Byte> input, std::size_t first_chunk,
                  std::size_t chunks) noexcept {
  if (chunks == 1) {
    const auto offset = first_chunk * kBlakeChunkBytes;
    const auto length = std::min(kBlakeChunkBytes, input.size() - offset);
    return chaining_value(
        chunk_output(input.subspan(offset, length), first_chunk));
  }
  const auto left_chunks = left_subtree_chunks(chunks);
  return chaining_value(parent_output(
      subtree_cv(input, first_chunk, left_chunks),
      subtree_cv(input, first_chunk + left_chunks, chunks - left_chunks)));
}

BlakeOutput root_output(std::span<const Byte> input, std::size_t first_chunk,
                        std::size_t chunks) noexcept {
  if (chunks == 1) {
    const auto offset = first_chunk * kBlakeChunkBytes;
    const auto length = input.empty()
                            ? 0
                            : std::min(kBlakeChunkBytes, input.size() - offset);
    return chunk_output(input.subspan(offset, length), first_chunk);
  }
  const auto left_chunks = left_subtree_chunks(chunks);
  return parent_output(subtree_cv(input, first_chunk, left_chunks),
                       subtree_cv(input, first_chunk + left_chunks,
                                  chunks - left_chunks));
}

}  // namespace

Digest256 blake3_256(std::span<const Byte> bytes) noexcept {
  const std::size_t chunks =
      std::max<std::size_t>(1, (bytes.size() + kBlakeChunkBytes - 1) /
                                   kBlakeChunkBytes);
  const auto output = root_output(bytes, 0, chunks);
  const auto words = compress(output.input_cv, output.block_words, 0,
                              output.block_length, output.flags | kRoot);
  Digest256 digest{};
  for (std::size_t index = 0; index != digest.size(); ++index) {
    digest[index] = static_cast<Byte>(
        words[index / 4] >> (8U * static_cast<unsigned>(index % 4)));
  }
  return digest;
}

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
  };

  struct Graph {
    ManifestError error;
    std::vector<LogicalExtent> extents;
    std::set<BlockRef> visited;
  };

  Impl(ManifestConfig initial_config, Protection initial_policy)
      : config(std::move(initial_config)), policy(initial_policy) {}

  ManifestConfig config;
  Protection policy;
  mutable std::shared_mutex mutex;
  std::map<BlockRef, StoredBlock> blocks;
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
    for (auto& [reference, stored] : blocks) {
      if (reference.object_id == receipt.object_id &&
          reference.generation == receipt.data_generation &&
          reference.block_index == receipt.extent_index) {
        return &stored;
      }
    }
    return nullptr;
  }

  void walk(const BlockRef& reference, std::uint64_t root_generation,
            std::size_t depth, bool require_protection, Graph& graph) const {
    if (graph.error.code != ManifestErrc::none) return;
    if (depth > config.maximum_tree_depth ||
        graph.visited.size() >= config.maximum_manifest_blocks) {
      graph.error = {ManifestErrc::resource_limit, reference,
                     config.maximum_manifest_blocks, graph.visited.size(), {}};
      return;
    }
    const auto found = blocks.find(reference);
    if (found == blocks.end()) {
      graph.error = {ManifestErrc::unreachable_root, reference, 0, 0, {}};
      return;
    }
    if (!graph.visited.insert(reference).second ||
        reference.generation != root_generation) {
      graph.error = {ManifestErrc::malformed_graph, reference, root_generation,
                     reference.generation, {}};
      return;
    }
    const auto verified = verify_manifest_block(
        found->second.bytes, reference, config.maximum_block_bytes);
    if (!verified) {
      graph.error = verified.error();
      return;
    }
    if (require_protection && !found->second.protection.fully_protected()) {
      graph.error = {ManifestErrc::incomplete_protection, reference, width(),
                     width() - found->second.protection.missing_replicas().size(),
                     found->second.protection.missing_replicas()};
      return;
    }
    const auto& block = verified.value();
    if (block.kind == BlockKind::leaf) {
      graph.extents.insert(graph.extents.end(), block.extents.begin(),
                           block.extents.end());
      return;
    }
    for (const auto& child : block.children) {
      walk(child, root_generation, depth + 1, require_protection, graph);
    }
  }

  [[nodiscard]] Graph graph(const BlockRef& root,
                            bool require_protection) const {
    Graph result;
    if (root.logical_begin != 0 || all_zero(root.object_id) ||
        root.generation == 0) {
      result.error = {ManifestErrc::unreachable_root, root, 0, 0, {}};
      return result;
    }
    walk(root, root.generation, 1, require_protection, result);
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
  impl_->blocks.emplace(reference,
                        Impl::StoredBlock{decoded.value().bytes,
                                          std::move(protection)});
  return Result<BlockRef>::success(reference);
}

Result<bool> ManifestStore::record_receipt(const DurableReceipt& receipt) {
  if (!impl_) return Result<bool>::failure(ManifestErrc::invalid_config);
  const auto canonical = format::encode_receipt(receipt);
  if (!canonical) {
    return Result<bool>::failure(
        ManifestErrc::invalid_receipt, {}, 0,
        static_cast<std::uint64_t>(canonical.error().code));
  }
  return record_receipt(canonical.value());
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
  const auto& receipt = decoded.value();
  std::unique_lock lock(impl_->mutex);
  auto* stored = impl_->receipt_block(receipt);
  if (stored == nullptr) {
    return Result<bool>::failure(ManifestErrc::unexpected_receipt);
  }
  const auto& state = stored->protection;
  const BlockRef reference = state.reference;
  const std::size_t shard = receipt.shard_index;
  const std::uint8_t expected_m =
      impl_->policy == Protection::rep2 ? 1 : 2;
  if (receipt.cluster_uuid != impl_->config.cluster_uuid ||
      receipt.object_id != reference.object_id ||
      receipt.data_generation != reference.generation ||
      receipt.extent_index != reference.block_index ||
      receipt.layout_epoch != impl_->config.layout_epoch || receipt.k != 1 ||
      receipt.m != expected_m || shard >= state.targets.size() ||
      receipt.payload_length != state.payload_length ||
      receipt.payload_blake3 != reference.object_id ||
      (shard < state.targets.size() &&
       (receipt.storage_node_uuid != state.targets[shard].storage_node_uuid ||
        receipt.device_uuid != state.targets[shard].device_uuid))) {
    return Result<bool>::failure(ManifestErrc::receipt_mismatch, reference,
                                 impl_->width(), shard);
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
  for (const auto& [inode, committed] : impl_->inodes) {
    static_cast<void>(inode);
    auto graph = impl_->graph(committed.root, false);
    if (graph.error.code == ManifestErrc::none && graph.visited.contains(block)) {
      return true;
    }
  }
  return false;
}

std::uint64_t ManifestStore::namespace_sequence() const noexcept {
  if (!impl_) return 0;
  std::shared_lock lock(impl_->mutex);
  return impl_->namespace_sequence;
}

}  // namespace harnessfs::manifest
