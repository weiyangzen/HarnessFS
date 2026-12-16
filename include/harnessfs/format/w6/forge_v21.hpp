#pragma once

#include <harnessfs/format/w6/feature_and_opcodes.hpp>
#include <harnessfs/platform/crypto/blake3.hpp>
#include <harnessfs/platform/crypto/ed25519.hpp>

#include <algorithm>
#include <array>
#include <cstddef>
#include <cstdint>
#include <limits>
#include <optional>
#include <span>
#include <string_view>
#include <type_traits>
#include <vector>

namespace harnessfs::format::w6 {

inline constexpr std::array<Byte, 4> kHfdtMagic{'H', 'F', 'D', 'T'};
inline constexpr std::array<Byte, 4> kHfcmMagic{'H', 'F', 'C', 'M'};
inline constexpr std::array<Byte, 4> kHfevMagic{'H', 'F', 'E', 'V'};
inline constexpr SchemaVersion kForgeV21Version{2, 1};

inline constexpr std::uint64_t kMaxHfdtSubtreeEntries = (1ULL << 42U) - 1ULL;
inline constexpr std::uint16_t kMaxHfdtMsb9Bits = 2304;
inline constexpr std::size_t kMaxHfdtEntryPayloadBytes = 306;
inline constexpr std::size_t kMaxHfcmPayloadBytes = 65536;
inline constexpr std::size_t kMaxHfcmParents = 64;
inline constexpr std::size_t kMaxHfcmScopePathBytes = 4096;
inline constexpr std::size_t kCertifiedRootTxnV2Size = 312;
inline constexpr std::size_t kMaxApplyBundleBytes = 524288;  // 512 KiB
inline constexpr std::size_t kMaxApplyRefUpdates = 256;
inline constexpr std::size_t kMaxApplyKvDeltas = 4096;
inline constexpr std::size_t kHfevUnsignedSeq0Size = 229;
inline constexpr std::size_t kHfevUnsignedSeqNSize = 261;
inline constexpr std::size_t kMaxHfevSignatureBytes = 4096;

inline constexpr std::string_view kHfsBlobV2Domain = domain_tag("HFS-BLOB-v2");
inline constexpr std::string_view kHfdtEmptyV21Domain = domain_tag("HFDT-EMPTY-v2.1");
inline constexpr std::string_view kHfdtBranchV21Domain = domain_tag("HFDT-BRANCH-v2.1");
inline constexpr std::string_view kHfdtEntryV21Domain = domain_tag("HFDT-ENTRY-v2.1");
inline constexpr std::string_view kHfcmIdV2Domain = domain_tag("HFCM-ID-v2");
inline constexpr std::string_view kHfsRefUpdatesV21Domain = domain_tag("HFS-REFUPDATES-v2.1");
inline constexpr std::string_view kHfsTxnReqV22Domain = domain_tag("HFS-TXN-REQ-v2.2");
inline constexpr std::string_view kHfevSigV22Domain = domain_tag("HFEV-SIG-v2.2");
inline constexpr std::string_view kHfevIdV21Domain = domain_tag("HFEV-ID-v2.1");
inline constexpr std::string_view kHfevPayloadV21Domain = domain_tag("HFEV-PAYLOAD-v2.1");
inline constexpr std::string_view kHfevSshSigNamespace{"hfs-event-v2.1"};

[[nodiscard]] inline Digest256 compute_blob_cid_v2(std::span<const Byte> logical_byte_stream) noexcept {
  harnessfs::platform::crypto::Blake3Hasher h;
  h.update(kHfsBlobV2Domain); h.update_le64(logical_byte_stream.size()); h.update(logical_byte_stream);
  return h.finalize();
}

enum class GitOidAlg : std::uint8_t { sha1 = 1, sha256 = 2 };
struct GitOidV21 {
  GitOidAlg alg{GitOidAlg::sha1};
  Bytes raw{};
  friend bool operator==(const GitOidV21&, const GitOidV21&) = default;
};
[[nodiscard]] inline bool is_valid_git_oid(const GitOidV21& oid) noexcept {
  const std::size_t expected = (oid.alg == GitOidAlg::sha1) ? 20U : ((oid.alg == GitOidAlg::sha256) ? 32U : 0U);
  return expected != 0U && oid.raw.size() == expected && std::any_of(oid.raw.begin(), oid.raw.end(), [](Byte b) { return b != 0; });
}

// 1. HFDT v2.1 — Canonical Persistent Compressed MSB-9-Bit Binary Radix Trie
inline constexpr std::size_t kHfdtHeaderSize = 12;
inline constexpr std::size_t kHfdtBranchSize = 78;

struct HfdtHeaderWire {
  WireU8 kind, key_encoding;
  WireLe16 reserved_zero;
  WireLe64 subtree_entries;
};
static_assert(std::is_standard_layout_v<HfdtHeaderWire> && sizeof(HfdtHeaderWire) == kHfdtHeaderSize);
static_assert(offsetof(HfdtHeaderWire, kind) == 0 && offsetof(HfdtHeaderWire, key_encoding) == 1);
static_assert(offsetof(HfdtHeaderWire, reserved_zero) == 2 && offsetof(HfdtHeaderWire, subtree_entries) == 4);

struct HfdtBranchWire {
  HfdtHeaderWire header;
  WireLe16 split_bit;
  WireDigest32 left_id, right_id;
};
static_assert(std::is_standard_layout_v<HfdtBranchWire> && sizeof(HfdtBranchWire) == kHfdtBranchSize);
static_assert(offsetof(HfdtBranchWire, header) == 0 && offsetof(HfdtBranchWire, split_bit) == 12);
static_assert(offsetof(HfdtBranchWire, left_id) == 14 && offsetof(HfdtBranchWire, right_id) == 46);

enum class HfdtNodeKind : std::uint8_t { empty = 0, branch = 1, entry = 2 };
enum class HfdtEntryKind : std::uint8_t { file = 1, symlink = 2, dir = 3, gitlink = 4 };

[[nodiscard]] inline bool is_safe_hfdt_filename(std::span<const Byte> name) noexcept {
  if (name.empty() || name.size() > 255U) return false;
  for (const Byte b : name)
    if (b == 0U || b == static_cast<Byte>('/')) return false;
  const std::string_view sv(reinterpret_cast<const char*>(name.data()), name.size());
  return sv != "." && sv != ".." && sv != ".hfs" && sv != ".git";
}

struct HfdtMsb9Key {
  std::array<std::uint16_t, 256> symbols{};
  std::uint16_t symbol_count{}, bit_length{};
  [[nodiscard]] constexpr std::uint8_t bit_at(std::uint16_t bit_index) const noexcept {
    return bit_index >= bit_length ? 0U : static_cast<std::uint8_t>((symbols[bit_index / 9U] >> (8U - (bit_index % 9U))) & 1U);
  }
};

[[nodiscard]] inline Result<HfdtMsb9Key> encode_hfdt_msb9_key(std::span<const Byte> name) noexcept {
  if (!is_safe_hfdt_filename(name)) return fail_res<HfdtMsb9Key>(FormatErrc::invalid_field);
  HfdtMsb9Key key;
  for (std::size_t i = 0; i != name.size(); ++i) key.symbols[i] = static_cast<std::uint16_t>(name[i]) + 1U;
  key.symbols[name.size()] = 0x000U;
  key.symbol_count = static_cast<std::uint16_t>(name.size() + 1U);
  key.bit_length = static_cast<std::uint16_t>(key.symbol_count * 9U);
  return Result<HfdtMsb9Key>::success(key);
}

[[nodiscard]] inline std::optional<std::uint16_t> hfdt_first_differing_bit(const HfdtMsb9Key& left, const HfdtMsb9Key& right) noexcept {
  const std::uint16_t limit = std::max(left.bit_length, right.bit_length);
  for (std::uint16_t b = 0; b != limit; ++b)
    if (left.bit_at(b) != right.bit_at(b)) return b;
  return std::nullopt;
}

struct HfdtNodeV21 {
  SchemaVersion version{kForgeV21Version};
  HfdtNodeKind kind{HfdtNodeKind::empty};
  std::uint8_t key_encoding{1};
  std::uint16_t header_reserved_zero{0};
  std::uint64_t subtree_entries{0};
  std::uint16_t split_bit{0};
  Digest256 left_id{}, right_id{};
  Bytes name{};
  HfdtEntryKind entry_kind{HfdtEntryKind::file};
  std::uint8_t executable{0};
  std::uint16_t entry_reserved_zero{0};
  Digest256 target_digest{};
  GitOidV21 target_gitlink{};
  friend bool operator==(const HfdtNodeV21&, const HfdtNodeV21&) = default;
};

[[nodiscard]] inline FormatError validate_hfdt_node_v21(const HfdtNodeV21& n, std::size_t base_off = 0) noexcept {
  if (const auto err = detail::require_exact_version(n.version, kForgeV21Version); err.code != FormatErrc::none) return err;
  if (n.key_encoding != 1U) return {FormatErrc::invalid_field, base_off + 1, n.key_encoding};
  if (n.header_reserved_zero != 0U) return {FormatErrc::noncanonical, base_off + 2, n.header_reserved_zero};
  if (n.subtree_entries > kMaxHfdtSubtreeEntries) return {FormatErrc::size_limit, base_off + 4, n.subtree_entries};
  const auto kind_raw = static_cast<std::uint8_t>(n.kind);
  if (kind_raw > 2U) return {FormatErrc::invalid_field, base_off, kind_raw};
  if (n.kind == HfdtNodeKind::empty)
    return n.subtree_entries == 0U ? FormatError{} : FormatError{FormatErrc::invalid_field, base_off + 4, n.subtree_entries};
  if (n.kind == HfdtNodeKind::branch) {
    return (n.subtree_entries < 2U || n.split_bit >= kMaxHfdtMsb9Bits || detail::all_zero(n.left_id) || detail::all_zero(n.right_id) || n.left_id == n.right_id)
               ? FormatError{FormatErrc::invalid_field, base_off + 12, n.split_bit}
               : FormatError{};
  }
  if (!is_safe_hfdt_filename(n.name)) return {FormatErrc::invalid_field, base_off + 12};
  const auto ek = static_cast<std::uint8_t>(n.entry_kind);
  if (ek < 1U || ek > 4U) return {FormatErrc::invalid_field, base_off + 14 + n.name.size(), ek};
  if (n.executable > 1U || (n.entry_kind != HfdtEntryKind::file && n.executable != 0U))
    return {FormatErrc::noncanonical, base_off + 15 + n.name.size(), n.executable};
  if (n.entry_reserved_zero != 0U) return {FormatErrc::noncanonical, base_off + 16 + n.name.size(), n.entry_reserved_zero};
  if (n.entry_kind == HfdtEntryKind::dir) {
    if (n.subtree_entries < 1U || detail::all_zero(n.target_digest)) return {FormatErrc::invalid_field, base_off + 18 + n.name.size()};
  } else if (n.entry_kind == HfdtEntryKind::gitlink) {
    if (n.subtree_entries != 1U || !is_valid_git_oid(n.target_gitlink)) return {FormatErrc::invalid_field, base_off + 18 + n.name.size()};
  } else if (n.subtree_entries != 1U || detail::all_zero(n.target_digest)) {
    return {FormatErrc::invalid_field, base_off + 18 + n.name.size()};
  }
  return {};
}

[[nodiscard]] inline Result<Bytes> encode_hfdt_node_payload_v21(const HfdtNodeV21& n) {
  if (const auto err = validate_hfdt_node_v21(n, 0); err.code != FormatErrc::none) return fail_res<Bytes>(err);
  Writer w(kMaxHfdtEntryPayloadBytes);
  w.u8(static_cast<Byte>(n.kind)); w.u8(n.key_encoding); w.u16(n.header_reserved_zero); w.u64(n.subtree_entries);
  if (n.kind == HfdtNodeKind::branch) {
    w.u16(n.split_bit); w.fixed(n.left_id); w.fixed(n.right_id);
  } else if (n.kind == HfdtNodeKind::entry) {
    w.var16(n.name); w.u8(static_cast<Byte>(n.entry_kind)); w.u8(n.executable); w.u16(n.entry_reserved_zero);
    if (n.entry_kind == HfdtEntryKind::gitlink) { w.u8(static_cast<Byte>(n.target_gitlink.alg)); w.raw(n.target_gitlink.raw); }
    else { w.fixed(n.target_digest); }
  }
  return Result<Bytes>::success(std::move(w).take());
}

[[nodiscard]] inline Result<Digest256> compute_hfdt_tree_id_v21(const HfdtNodeV21& n) {
  auto payload = encode_hfdt_node_payload_v21(n);
  if (!payload) return fail_res<Digest256>(payload.error());
  harnessfs::platform::crypto::Blake3Hasher h;
  h.update(n.kind == HfdtNodeKind::empty ? kHfdtEmptyV21Domain : (n.kind == HfdtNodeKind::branch ? kHfdtBranchV21Domain : kHfdtEntryV21Domain));
  h.update(payload.value());
  return Result<Digest256>::success(h.finalize());
}

[[nodiscard]] inline Result<HfdtNodeV21> decode_hfdt_node_payload_v21(std::span<const Byte> payload, std::size_t base_off = 0) {
  if (payload.size() > kMaxHfdtEntryPayloadBytes) return fail_res<HfdtNodeV21>(FormatErrc::size_limit, base_off, payload.size());
  if (payload.size() < kHfdtHeaderSize) return fail_res<HfdtNodeV21>(FormatErrc::truncated, base_off + payload.size());
  detail::Reader r(payload);
  HfdtNodeV21 n;
  Byte kind_raw{};
  if (!r.u8(kind_raw) || !r.u8(n.key_encoding) || !r.u16(n.header_reserved_zero) || !r.u64(n.subtree_entries))
    return fail_res<HfdtNodeV21>(FormatErrc::truncated, base_off + r.position());
  if (kind_raw > 2U) return fail_res<HfdtNodeV21>(FormatErrc::invalid_field, base_off, kind_raw);
  n.kind = static_cast<HfdtNodeKind>(kind_raw);
  if (n.kind == HfdtNodeKind::branch) {
    if (!r.u16(n.split_bit) || !r.fixed(n.left_id) || !r.fixed(n.right_id))
      return fail_res<HfdtNodeV21>(FormatErrc::truncated, base_off + r.position());
  } else if (n.kind == HfdtNodeKind::entry) {
    Byte ek{};
    if (!r.var16(n.name, 255U) || !r.u8(ek) || !r.u8(n.executable) || !r.u16(n.entry_reserved_zero))
      return fail_res<HfdtNodeV21>(FormatErrc::truncated, base_off + r.position());
    if (ek < 1U || ek > 4U) return fail_res<HfdtNodeV21>(FormatErrc::invalid_field, base_off + 14 + n.name.size(), ek);
    n.entry_kind = static_cast<HfdtEntryKind>(ek);
    if (n.entry_kind == HfdtEntryKind::gitlink) {
      Byte alg{};
      if (!r.u8(alg)) return fail_res<HfdtNodeV21>(FormatErrc::truncated, base_off + r.position());
      if (alg != 1U && alg != 2U) return fail_res<HfdtNodeV21>(FormatErrc::invalid_field, base_off + r.position() - 1, alg);
      n.target_gitlink.alg = static_cast<GitOidAlg>(alg);
      if (!r.raw(alg == 1U ? 20U : 32U, n.target_gitlink.raw)) return fail_res<HfdtNodeV21>(FormatErrc::truncated, base_off + r.position());
    } else if (!r.fixed(n.target_digest)) {
      return fail_res<HfdtNodeV21>(FormatErrc::truncated, base_off + r.position());
    }
  }
  if (r.remaining() != 0U) return fail_res<HfdtNodeV21>(FormatErrc::trailing_bytes, base_off + r.position(), r.remaining());
  if (const auto err = validate_hfdt_node_v21(n, base_off); err.code != FormatErrc::none) return fail_res<HfdtNodeV21>(err);
  return Result<HfdtNodeV21>::success(std::move(n));
}

[[nodiscard]] inline Result<Bytes> encode_hfdt_v21(const HfdtNodeV21& n) {
  auto payload = encode_hfdt_node_payload_v21(n);
  return payload ? Result<Bytes>::success(detail::encode_frame(kHfdtMagic, n.version, payload.value())) : payload;
}
[[nodiscard]] inline Result<HfdtNodeV21> decode_hfdt_v21(std::span<const Byte> input) {
  auto frame = detail::decode_frame(input, kHfdtMagic, {2, 1, 1}, kMaxHfdtEntryPayloadBytes);
  return frame ? decode_hfdt_node_payload_v21(frame.value().payload, detail::kFramePrefixSize) : fail_res<HfdtNodeV21>(frame.error());
}

// 2. HFCM v2.1 (<= 64 KiB) — Whole-Repository & Subtree Commits
enum class HfcmScopeKind : std::uint8_t { repository = 1, subtree = 2 };

[[nodiscard]] inline bool is_valid_hfcm_scope_path(std::span<const Byte> path) noexcept {
  if (path.empty() || path.size() > kMaxHfcmScopePathBytes || path.front() == '/' || path.back() == '/') return false;
  std::size_t seg_start = 0;
  for (std::size_t i = 0; i <= path.size(); ++i) {
    if (i < path.size() && path[i] == 0U) return false;
    if (i == path.size() || path[i] == '/') {
      const std::size_t len = i - seg_start;
      if (len == 0U || len > 255U || !is_safe_hfdt_filename(path.subspan(seg_start, len))) return false;
      seg_start = i + 1U;
    }
  }
  return true;
}

struct CommitRecordV21 {
  SchemaVersion version{kForgeV21Version};
  std::uint64_t required_features{kForgeDagMask};
  Uuid repository_id{};
  Digest256 tree_root{};
  std::vector<Digest256> parents{};
  HfcmScopeKind scope_kind{HfcmScopeKind::repository};
  Bytes scope_path{};
  std::optional<Digest256> base_subtree{};
  Digest256 author_record{}, committer_record{};
  std::int64_t authored_s{};
  std::int16_t authored_off_m{};
  std::int64_t committed_s{};
  std::int16_t committed_off_m{};
  Digest256 message_object{};
  std::optional<Digest256> metadata_sidecar{}, imported_git_envelope{};
  std::uint32_t immutable_flags{};
  friend bool operator==(const CommitRecordV21&, const CommitRecordV21&) = default;
};

[[nodiscard]] inline FormatError validate_hfcm_v21(
    const CommitRecordV21& c, std::uint64_t supported_mask = kFullV22Mask,
    std::uint64_t committed_mask = kFullV22Mask, std::size_t base_off = detail::kFramePrefixSize) noexcept {
  if (const auto err = detail::require_exact_version(c.version, kForgeV21Version); err.code != FormatErrc::none) return err;
  if ((c.required_features & kForgeDagMask) != kForgeDagMask) return {FormatErrc::unsupported_feature, base_off, c.required_features};
  if (const auto err = validate_feature_lattice(c.required_features, supported_mask, committed_mask, base_off); err.code != FormatErrc::none) return err;
  if (detail::all_zero(c.repository_id) || detail::all_zero(c.tree_root) || c.parents.size() > kMaxHfcmParents ||
      detail::all_zero(c.author_record) || detail::all_zero(c.committer_record) || detail::all_zero(c.message_object) ||
      c.authored_off_m < -1440 || c.authored_off_m > 1440 || c.committed_off_m < -1440 || c.committed_off_m > 1440)
    return {FormatErrc::invalid_field, base_off};
  for (std::size_t i = 0; i != c.parents.size(); ++i) {
    if (detail::all_zero(c.parents[i])) return {FormatErrc::invalid_field, base_off + 58 + i * 32, i};
    for (std::size_t j = 0; j != i; ++j)
      if (c.parents[j] == c.parents[i]) return {FormatErrc::noncanonical, base_off + 58 + i * 32, i};
  }
  const auto sk = static_cast<std::uint8_t>(c.scope_kind);
  if (sk != 1U && sk != 2U) return {FormatErrc::invalid_field, base_off + 58 + c.parents.size() * 32, sk};
  if (c.scope_kind == HfcmScopeKind::repository) {
    if (!c.scope_path.empty() || c.base_subtree.has_value()) return {FormatErrc::noncanonical, base_off + 58 + c.parents.size() * 32};
  } else if (!is_valid_hfcm_scope_path(c.scope_path)) {
    return {FormatErrc::invalid_field, base_off + 59 + c.parents.size() * 32};
  }
  return {};
}

[[nodiscard]] inline Result<Bytes> encode_hfcm_payload_v21(
    const CommitRecordV21& c, std::uint64_t supported_mask = kFullV22Mask, std::uint64_t committed_mask = kFullV22Mask) {
  if (const auto err = validate_hfcm_v21(c, supported_mask, committed_mask, 0); err.code != FormatErrc::none) return fail_res<Bytes>(err);
  Writer w(512 + c.parents.size() * 32 + c.scope_path.size());
  w.u64(c.required_features); w.fixed(c.repository_id); w.fixed(c.tree_root); w.u16(static_cast<std::uint16_t>(c.parents.size()));
  for (const auto& p : c.parents) w.fixed(p);
  w.u8(static_cast<Byte>(c.scope_kind)); w.var16(c.scope_path); w.opt_d32(c.base_subtree);
  w.fixed(c.author_record); w.fixed(c.committer_record); w.i64(c.authored_s); w.i16(c.authored_off_m);
  w.i64(c.committed_s); w.i16(c.committed_off_m); w.fixed(c.message_object);
  w.opt_d32(c.metadata_sidecar); w.opt_d32(c.imported_git_envelope); w.u32(c.immutable_flags);
  if (w.size() > kMaxHfcmPayloadBytes) return fail_res<Bytes>(FormatErrc::size_limit, 0, w.size());
  return Result<Bytes>::success(std::move(w).take());
}

[[nodiscard]] inline Result<Digest256> compute_hfcm_commit_id_v21(const CommitRecordV21& c) {
  auto payload = encode_hfcm_payload_v21(c);
  if (!payload) return fail_res<Digest256>(payload.error());
  harnessfs::platform::crypto::Blake3Hasher h;
  h.update(kHfcmIdV2Domain); h.update(payload.value());
  return Result<Digest256>::success(h.finalize());
}

[[nodiscard]] inline Result<Bytes> encode_hfcm_v21(
    const CommitRecordV21& c, std::uint64_t supported_mask = kFullV22Mask, std::uint64_t committed_mask = kFullV22Mask) {
  auto payload = encode_hfcm_payload_v21(c, supported_mask, committed_mask);
  return payload ? Result<Bytes>::success(detail::encode_frame(kHfcmMagic, c.version, payload.value())) : payload;
}

[[nodiscard]] inline Result<CommitRecordV21> decode_hfcm_v21(
    std::span<const Byte> input, std::uint64_t supported_mask = kFullV22Mask, std::uint64_t committed_mask = kFullV22Mask) {
  auto frame = detail::decode_frame(input, kHfcmMagic, {2, 1, 1}, kMaxHfcmPayloadBytes);
  if (!frame) return fail_res<CommitRecordV21>(frame.error());
  CommitRecordV21 c; c.version = frame.value().version;
  detail::Reader r(frame.value().payload);
  std::uint16_t parent_count{};
  if (!r.u64(c.required_features) || !r.fixed(c.repository_id) || !r.fixed(c.tree_root) || !r.u16(parent_count))
    return detail::read_failure<CommitRecordV21>(r);
  if (parent_count > kMaxHfcmParents) return fail_res<CommitRecordV21>(FormatErrc::size_limit, detail::kFramePrefixSize + 56, parent_count);
  c.parents.reserve(parent_count);
  for (std::uint16_t i = 0; i != parent_count; ++i) {
    Digest256 p{};
    if (!r.fixed(p)) return detail::read_failure<CommitRecordV21>(r);
    c.parents.push_back(p);
  }
  Byte sk{}; bool noncanon = false;
  if (!r.u8(sk) || !r.var16(c.scope_path, kMaxHfcmScopePathBytes) || !r.opt_d32(c.base_subtree, noncanon) ||
      !r.fixed(c.author_record) || !r.fixed(c.committer_record) || !r.i64(c.authored_s) || !r.i16(c.authored_off_m) ||
      !r.i64(c.committed_s) || !r.i16(c.committed_off_m) || !r.fixed(c.message_object) ||
      !r.opt_d32(c.metadata_sidecar, noncanon) || !r.opt_d32(c.imported_git_envelope, noncanon) || !r.u32(c.immutable_flags))
    return fail_res<CommitRecordV21>(noncanon ? FormatErrc::noncanonical : FormatErrc::truncated, detail::kFramePrefixSize + r.position());
  if (r.remaining() != 0U) return fail_res<CommitRecordV21>(FormatErrc::trailing_bytes, detail::kFramePrefixSize + r.position(), r.remaining());
  c.scope_kind = static_cast<HfcmScopeKind>(sk);
  if (const auto err = validate_hfcm_v21(c, supported_mask, committed_mask); err.code != FormatErrc::none) return detail::validation_failure<CommitRecordV21>(err);
  return Result<CommitRecordV21>::success(std::move(c));
}

// 3. CertifiedRootTxnV2 (312 B) + Canonical Raft-Embedded ApplyBundle (<= 512 KiB)
struct CertifiedRootTxnV2Wire {
  WireUuid16 repository_id;
  WireDigest32 authority_scope;
  WireLe64 authority_epoch;
  WireUuid16 client_uuid;
  WireLe64 request_sequence;
  WireDigest32 expected_policy_root, expected_security_root, updates_root, staged_closure_root;
  WireDigest32 durability_proof_root, root_pin_delta, quota_delta;
  WireLe32 update_count, flags;
};
static_assert(std::is_standard_layout_v<CertifiedRootTxnV2Wire> && sizeof(CertifiedRootTxnV2Wire) == kCertifiedRootTxnV2Size);
static_assert(offsetof(CertifiedRootTxnV2Wire, repository_id) == 0 && offsetof(CertifiedRootTxnV2Wire, authority_scope) == 16 && offsetof(CertifiedRootTxnV2Wire, authority_epoch) == 48);
static_assert(offsetof(CertifiedRootTxnV2Wire, client_uuid) == 56 && offsetof(CertifiedRootTxnV2Wire, request_sequence) == 72 && offsetof(CertifiedRootTxnV2Wire, expected_policy_root) == 80);
static_assert(offsetof(CertifiedRootTxnV2Wire, expected_security_root) == 112 && offsetof(CertifiedRootTxnV2Wire, updates_root) == 144 && offsetof(CertifiedRootTxnV2Wire, staged_closure_root) == 176);
static_assert(offsetof(CertifiedRootTxnV2Wire, durability_proof_root) == 208 && offsetof(CertifiedRootTxnV2Wire, root_pin_delta) == 240 && offsetof(CertifiedRootTxnV2Wire, quota_delta) == 272);
static_assert(offsetof(CertifiedRootTxnV2Wire, update_count) == 304 && offsetof(CertifiedRootTxnV2Wire, flags) == 308);

enum class RefUpdateOp : std::uint8_t { cas = 1, create = 2, delete_ref = 3 };

[[nodiscard]] inline bool is_valid_git_ref_name(std::span<const Byte> ref_bytes) noexcept {
  if (ref_bytes.size() < 6U || ref_bytes.size() > 1024U) return false;
  const std::string_view sv(reinterpret_cast<const char*>(ref_bytes.data()), ref_bytes.size());
  if (!sv.starts_with("refs/") || sv.back() == '/' || sv.ends_with(".lock") || sv.find("..") != std::string_view::npos ||
      sv.find("//") != std::string_view::npos || sv.find("@{") != std::string_view::npos)
    return false;
  for (const Byte b : ref_bytes)
    if (b <= 0x20U || b == 0x7FU || b == '~' || b == '^' || b == ':' || b == '?' || b == '*' || b == '[' || b == '\\') return false;
  return true;
}

struct RefUpdateV2 {
  Bytes ref_name{};
  RefUpdateOp op{RefUpdateOp::cas};
  std::optional<Digest256> expected_old_commit{};
  std::uint64_t expected_ref_gen{};
  std::optional<Digest256> new_commit{};
  Digest256 expected_policy_root{};
  friend bool operator==(const RefUpdateV2&, const RefUpdateV2&) = default;
};

[[nodiscard]] inline FormatError validate_ref_updates_v2(std::span<const RefUpdateV2> updates) noexcept {
  if (updates.empty() || updates.size() > kMaxApplyRefUpdates)
    return {updates.empty() ? FormatErrc::invalid_field : FormatErrc::size_limit, 0, updates.size()};
  for (std::size_t i = 0; i != updates.size(); ++i) {
    const auto& u = updates[i];
    const auto op_raw = static_cast<std::uint8_t>(u.op);
    if (!is_valid_git_ref_name(u.ref_name) || detail::all_zero(u.expected_policy_root) || op_raw < 1U || op_raw > 3U)
      return {FormatErrc::invalid_field, i, op_raw};
    if ((u.op == RefUpdateOp::cas && (!u.expected_old_commit || !u.new_commit)) ||
        (u.op == RefUpdateOp::create && (u.expected_old_commit || u.expected_ref_gen != 0U || !u.new_commit)) ||
        (u.op == RefUpdateOp::delete_ref && (!u.expected_old_commit || u.new_commit)))
      return {FormatErrc::invalid_field, i};
    if (i != 0) {
      const auto& prev = updates[i - 1].ref_name;
      if (!std::lexicographical_compare(prev.begin(), prev.end(), u.ref_name.begin(), u.ref_name.end()))
        return {FormatErrc::noncanonical, i};
      if (u.ref_name.size() > prev.size() && std::equal(prev.begin(), prev.end(), u.ref_name.begin()) && u.ref_name[prev.size()] == '/')
        return {FormatErrc::invalid_field, i};
    }
  }
  return {};
}

inline void write_ref_update_v2(Writer& w, const RefUpdateV2& u) {
  w.var16(u.ref_name); w.u8(static_cast<Byte>(u.op)); w.opt_d32(u.expected_old_commit);
  w.u64(u.expected_ref_gen); w.opt_d32(u.new_commit); w.fixed(u.expected_policy_root);
}

[[nodiscard]] inline Result<Digest256> compute_ref_updates_root_v21(std::span<const RefUpdateV2> updates) {
  if (const auto err = validate_ref_updates_v2(updates); err.code != FormatErrc::none) return fail_res<Digest256>(err);
  Writer w(updates.size() * 128U);
  for (const auto& u : updates) write_ref_update_v2(w, u);
  harnessfs::platform::crypto::Blake3Hasher h;
  h.update(kHfsRefUpdatesV21Domain); h.update(w.bytes());
  return Result<Digest256>::success(h.finalize());
}

enum class ApplyKvOp : std::uint8_t { put = 1, del = 2 };
struct ApplyKvDeltaV22 {
  std::uint8_t cf_id{0};
  Bytes key{};
  ApplyKvOp op{ApplyKvOp::put};
  Bytes value{};
  friend bool operator==(const ApplyKvDeltaV22&, const ApplyKvDeltaV22&) = default;
};

struct ApplyBundleV22 {
  std::uint8_t bundle_version{2}, bundle_flags{0};
  Digest256 principal_id{};
  std::uint64_t session_incarnation{};
  std::vector<RefUpdateV2> updates{};
  std::vector<ApplyKvDeltaV22> kv_deltas{};
  Bytes pin_delta_bytes{}, quota_delta_bytes{};
  friend bool operator==(const ApplyBundleV22&, const ApplyBundleV22&) = default;
};

struct CertifiedRootTxnV2 {
  Uuid repository_id{};
  Digest256 authority_scope{};
  std::uint64_t authority_epoch{};
  Uuid client_uuid{};
  std::uint64_t request_sequence{};
  Digest256 expected_policy_root{}, expected_security_root{}, updates_root{}, staged_closure_root{};
  Digest256 durability_proof_root{}, root_pin_delta{}, quota_delta{};
  std::uint32_t update_count{}, flags{};
  friend bool operator==(const CertifiedRootTxnV2&, const CertifiedRootTxnV2&) = default;
};

struct TxnIdempotencyKeyV22 {
  Digest256 authority_scope{};
  std::uint64_t session_incarnation{};
  Digest256 principal_id{};
  Uuid client_uuid{};
  std::uint64_t request_sequence{};
  friend bool operator==(const TxnIdempotencyKeyV22&, const TxnIdempotencyKeyV22&) = default;
};
[[nodiscard]] inline TxnIdempotencyKeyV22 make_txn_idempotency_key_v22(const CertifiedRootTxnV2& hdr, const ApplyBundleV22& b) noexcept {
  return {hdr.authority_scope, b.session_incarnation, b.principal_id, hdr.client_uuid, hdr.request_sequence};
}

[[nodiscard]] inline FormatError validate_certified_root_txn_header_v2(const CertifiedRootTxnV2& h) noexcept {
  if (detail::all_zero(h.repository_id) || detail::all_zero(h.authority_scope) || h.authority_epoch == 0 ||
      detail::all_zero(h.client_uuid) || h.request_sequence == 0 || detail::all_zero(h.expected_policy_root) ||
      detail::all_zero(h.expected_security_root) || detail::all_zero(h.updates_root) ||
      detail::all_zero(h.staged_closure_root) || detail::all_zero(h.durability_proof_root) ||
      h.update_count == 0 || h.update_count > kMaxApplyRefUpdates)
    return {FormatErrc::invalid_field, 0};
  return {};
}

[[nodiscard]] inline Result<Bytes> encode_certified_root_txn_header_v2(const CertifiedRootTxnV2& h) {
  if (const auto err = validate_certified_root_txn_header_v2(h); err.code != FormatErrc::none) return fail_res<Bytes>(err);
  Writer w(kCertifiedRootTxnV2Size);
  w.fixed(h.repository_id); w.fixed(h.authority_scope); w.u64(h.authority_epoch); w.fixed(h.client_uuid); w.u64(h.request_sequence);
  w.fixed(h.expected_policy_root); w.fixed(h.expected_security_root); w.fixed(h.updates_root); w.fixed(h.staged_closure_root);
  w.fixed(h.durability_proof_root); w.fixed(h.root_pin_delta); w.fixed(h.quota_delta); w.u32(h.update_count); w.u32(h.flags);
  return Result<Bytes>::success(std::move(w).take());
}

[[nodiscard]] inline Result<CertifiedRootTxnV2> decode_certified_root_txn_header_v2(std::span<const Byte> input) {
  if (input.size() < kCertifiedRootTxnV2Size) return fail_res<CertifiedRootTxnV2>(FormatErrc::truncated, input.size());
  if (input.size() > kCertifiedRootTxnV2Size)
    return fail_res<CertifiedRootTxnV2>(FormatErrc::trailing_bytes, kCertifiedRootTxnV2Size, input.size() - kCertifiedRootTxnV2Size);
  detail::Reader r(input);
  CertifiedRootTxnV2 h;
  if (!r.fixed(h.repository_id) || !r.fixed(h.authority_scope) || !r.u64(h.authority_epoch) || !r.fixed(h.client_uuid) ||
      !r.u64(h.request_sequence) || !r.fixed(h.expected_policy_root) || !r.fixed(h.expected_security_root) ||
      !r.fixed(h.updates_root) || !r.fixed(h.staged_closure_root) || !r.fixed(h.durability_proof_root) ||
      !r.fixed(h.root_pin_delta) || !r.fixed(h.quota_delta) || !r.u32(h.update_count) || !r.u32(h.flags))
    return fail_res<CertifiedRootTxnV2>(FormatErrc::truncated, r.position());
  if (const auto err = validate_certified_root_txn_header_v2(h); err.code != FormatErrc::none) return fail_res<CertifiedRootTxnV2>(err);
  return Result<CertifiedRootTxnV2>::success(h);
}

[[nodiscard]] inline FormatError validate_apply_bundle_v22(const ApplyBundleV22& b) noexcept {
  if (b.bundle_version != 2U) return {FormatErrc::unsupported_version, 0, b.bundle_version};
  if (detail::all_zero(b.principal_id) || b.session_incarnation == 0) return {FormatErrc::invalid_field, 2};
  if (const auto err = validate_ref_updates_v2(b.updates); err.code != FormatErrc::none) return err;
  if (b.kv_deltas.size() > kMaxApplyKvDeltas) return {FormatErrc::size_limit, 44, b.kv_deltas.size()};
  for (std::size_t i = 0; i != b.kv_deltas.size(); ++i) {
    const auto& kv = b.kv_deltas[i];
    const auto op_raw = static_cast<std::uint8_t>(kv.op);
    if (kv.cf_id >= 9U || kv.key.empty() || kv.key.size() > std::numeric_limits<std::uint16_t>::max() || (op_raw != 1U && op_raw != 2U))
      return {FormatErrc::invalid_field, i};
    if (kv.op == ApplyKvOp::del && !kv.value.empty()) return {FormatErrc::noncanonical, i};
    if (i != 0) {
      const auto& prev = b.kv_deltas[i - 1];
      if (!((prev.cf_id < kv.cf_id) || (prev.cf_id == kv.cf_id && std::lexicographical_compare(prev.key.begin(), prev.key.end(), kv.key.begin(), kv.key.end()))))
        return {FormatErrc::noncanonical, i};
    }
  }
  return {};
}

[[nodiscard]] inline Result<Bytes> encode_apply_bundle_v22(const ApplyBundleV22& b) {
  if (const auto err = validate_apply_bundle_v22(b); err.code != FormatErrc::none) return fail_res<Bytes>(err);
  Writer w(256 + b.updates.size() * 128 + b.kv_deltas.size() * 32);
  w.u8(b.bundle_version); w.u8(b.bundle_flags); w.fixed(b.principal_id); w.u64(b.session_incarnation);
  w.u16(static_cast<std::uint16_t>(b.updates.size()));
  for (const auto& u : b.updates) write_ref_update_v2(w, u);
  w.u16(static_cast<std::uint16_t>(b.kv_deltas.size()));
  for (const auto& kv : b.kv_deltas) { w.u8(kv.cf_id); w.var16(kv.key); w.u8(static_cast<Byte>(kv.op)); w.var32(kv.value); }
  w.var32(b.pin_delta_bytes); w.var32(b.quota_delta_bytes);
  if (w.size() > kMaxApplyBundleBytes) return fail_res<Bytes>(FormatErrc::size_limit, 0, w.size());
  return Result<Bytes>::success(std::move(w).take());
}

[[nodiscard]] inline Result<ApplyBundleV22> decode_apply_bundle_v22(std::span<const Byte> input) {
  if (input.size() > kMaxApplyBundleBytes) return fail_res<ApplyBundleV22>(FormatErrc::size_limit, 0, input.size());
  if (input.size() < 46U) return fail_res<ApplyBundleV22>(FormatErrc::truncated, input.size());
  detail::Reader r(input);
  ApplyBundleV22 b;
  std::uint16_t upd_count{}, kv_count{};
  if (!r.u8(b.bundle_version) || !r.u8(b.bundle_flags) || !r.fixed(b.principal_id) || !r.u64(b.session_incarnation) || !r.u16(upd_count))
    return fail_res<ApplyBundleV22>(FormatErrc::truncated, r.position());
  if (b.bundle_version != 2U) return fail_res<ApplyBundleV22>(FormatErrc::unsupported_version, 0, b.bundle_version);
  if (upd_count == 0U || upd_count > kMaxApplyRefUpdates)
    return fail_res<ApplyBundleV22>(upd_count == 0U ? FormatErrc::invalid_field : FormatErrc::size_limit, 42, upd_count);
  b.updates.reserve(upd_count);
  for (std::uint16_t i = 0; i != upd_count; ++i) {
    RefUpdateV2 u; Byte op{}; bool noncanon = false;
    if (!r.var16(u.ref_name, 1024U) || !r.u8(op) || !r.opt_d32(u.expected_old_commit, noncanon) ||
        !r.u64(u.expected_ref_gen) || !r.opt_d32(u.new_commit, noncanon) || !r.fixed(u.expected_policy_root))
      return fail_res<ApplyBundleV22>(noncanon ? FormatErrc::noncanonical : FormatErrc::truncated, r.position());
    u.op = static_cast<RefUpdateOp>(op);
    b.updates.push_back(std::move(u));
  }
  if (!r.u16(kv_count)) return fail_res<ApplyBundleV22>(FormatErrc::truncated, r.position());
  if (kv_count > kMaxApplyKvDeltas) return fail_res<ApplyBundleV22>(FormatErrc::size_limit, r.position() - 2, kv_count);
  b.kv_deltas.reserve(kv_count);
  for (std::uint16_t i = 0; i != kv_count; ++i) {
    ApplyKvDeltaV22 kv; Byte op{};
    if (!r.u8(kv.cf_id) || !r.var16(kv.key) || !r.u8(op) || !r.var32(kv.value, kMaxApplyBundleBytes))
      return fail_res<ApplyBundleV22>(FormatErrc::truncated, r.position());
    kv.op = static_cast<ApplyKvOp>(op);
    b.kv_deltas.push_back(std::move(kv));
  }
  if (!r.var32(b.pin_delta_bytes, kMaxApplyBundleBytes) || !r.var32(b.quota_delta_bytes, kMaxApplyBundleBytes))
    return fail_res<ApplyBundleV22>(FormatErrc::truncated, r.position());
  if (r.remaining() != 0U) return fail_res<ApplyBundleV22>(FormatErrc::trailing_bytes, r.position(), r.remaining());
  if (const auto err = validate_apply_bundle_v22(b); err.code != FormatErrc::none) return fail_res<ApplyBundleV22>(err);
  return Result<ApplyBundleV22>::success(std::move(b));
}

struct CertifiedRootTxnEntryV22 {
  CertifiedRootTxnV2 header{};
  ApplyBundleV22 bundle{};
  friend bool operator==(const CertifiedRootTxnEntryV22&, const CertifiedRootTxnEntryV22&) = default;
};

[[nodiscard]] inline Result<Digest256> compute_certified_root_txn_request_digest_v22(const CertifiedRootTxnV2& header, const ApplyBundleV22& bundle) {
  auto hbytes = encode_certified_root_txn_header_v2(header);
  if (!hbytes) return fail_res<Digest256>(hbytes.error());
  auto bbytes = encode_apply_bundle_v22(bundle);
  if (!bbytes) return fail_res<Digest256>(bbytes.error());
  const auto uroot = compute_ref_updates_root_v21(bundle.updates);
  if (!uroot || header.update_count != bundle.updates.size() || header.updates_root != uroot.value())
    return fail_res<Digest256>(FormatErrc::invalid_field, 144);
  harnessfs::platform::crypto::Blake3Hasher h;
  h.update(kHfsTxnReqV22Domain); h.update(hbytes.value()); h.update(bbytes.value());
  return Result<Digest256>::success(h.finalize());
}

[[nodiscard]] inline Result<Bytes> encode_certified_root_txn_entry_v22(const CertifiedRootTxnEntryV22& entry) {
  const auto req_digest = compute_certified_root_txn_request_digest_v22(entry.header, entry.bundle);
  if (!req_digest) return fail_res<Bytes>(req_digest.error());
  auto hbytes = encode_certified_root_txn_header_v2(entry.header);
  auto bbytes = encode_apply_bundle_v22(entry.bundle);
  Writer w(hbytes.value().size() + bbytes.value().size());
  w.raw(hbytes.value()); w.raw(bbytes.value());
  return Result<Bytes>::success(std::move(w).take());
}

[[nodiscard]] inline Result<CertifiedRootTxnEntryV22> decode_certified_root_txn_entry_v22(std::span<const Byte> input) {
  if (input.size() < kCertifiedRootTxnV2Size) return fail_res<CertifiedRootTxnEntryV22>(FormatErrc::truncated, input.size());
  if (input.size() > kCertifiedRootTxnV2Size + kMaxApplyBundleBytes) return fail_res<CertifiedRootTxnEntryV22>(FormatErrc::size_limit, 0, input.size());
  auto hdr = decode_certified_root_txn_header_v2(input.first(kCertifiedRootTxnV2Size));
  if (!hdr) return fail_res<CertifiedRootTxnEntryV22>(hdr.error());
  auto bdl = decode_apply_bundle_v22(input.subspan(kCertifiedRootTxnV2Size));
  if (!bdl) return fail_res<CertifiedRootTxnEntryV22>(bdl.error().code, kCertifiedRootTxnV2Size + bdl.error().offset, bdl.error().context);
  const auto uroot = compute_ref_updates_root_v21(bdl.value().updates);
  if (!uroot || hdr.value().update_count != bdl.value().updates.size() || hdr.value().updates_root != uroot.value())
    return fail_res<CertifiedRootTxnEntryV22>(FormatErrc::invalid_field, 144);
  return Result<CertifiedRootTxnEntryV22>::success({std::move(hdr.value()), std::move(bdl.value())});
}

// 4. HFEV v2.1 (229 B / 261 B unsigned w/ origin_cluster_uuid at [4..20) + 8 Codecs)
struct HfevV21UnsignedSeq0Wire {
  WireLe16 event_kind, schema_version;
  WireUuid16 origin_cluster_uuid, repository_id;
  WireDigest32 authority_scope;
  WireLe64 authority_epoch;
  WireDigest32 stream_id;
  WireLe64 stream_sequence;
  WireU8 previous_event_present;
  WireDigest32 actor_key_id;
  WireLe64 actor_key_epoch;
  WireDigest32 payload_digest, policy_root;
  WireLe64 issued_ns;
};
static_assert(std::is_standard_layout_v<HfevV21UnsignedSeq0Wire> && sizeof(HfevV21UnsignedSeq0Wire) == kHfevUnsignedSeq0Size);
static_assert(offsetof(HfevV21UnsignedSeq0Wire, event_kind) == 0 && offsetof(HfevV21UnsignedSeq0Wire, schema_version) == 2 && offsetof(HfevV21UnsignedSeq0Wire, origin_cluster_uuid) == 4);
static_assert(offsetof(HfevV21UnsignedSeq0Wire, repository_id) == 20 && offsetof(HfevV21UnsignedSeq0Wire, authority_scope) == 36 && offsetof(HfevV21UnsignedSeq0Wire, authority_epoch) == 68);
static_assert(offsetof(HfevV21UnsignedSeq0Wire, stream_id) == 76 && offsetof(HfevV21UnsignedSeq0Wire, stream_sequence) == 108 && offsetof(HfevV21UnsignedSeq0Wire, previous_event_present) == 116);
static_assert(offsetof(HfevV21UnsignedSeq0Wire, actor_key_id) == 117 && offsetof(HfevV21UnsignedSeq0Wire, actor_key_epoch) == 149 && offsetof(HfevV21UnsignedSeq0Wire, payload_digest) == 157);
static_assert(offsetof(HfevV21UnsignedSeq0Wire, policy_root) == 189 && offsetof(HfevV21UnsignedSeq0Wire, issued_ns) == 221);

struct HfevV21UnsignedSeqNWire {
  WireLe16 event_kind, schema_version;
  WireUuid16 origin_cluster_uuid, repository_id;
  WireDigest32 authority_scope;
  WireLe64 authority_epoch;
  WireDigest32 stream_id;
  WireLe64 stream_sequence;
  WireU8 previous_event_present;
  WireDigest32 previous_event_digest, actor_key_id;
  WireLe64 actor_key_epoch;
  WireDigest32 payload_digest, policy_root;
  WireLe64 issued_ns;
};
static_assert(std::is_standard_layout_v<HfevV21UnsignedSeqNWire> && sizeof(HfevV21UnsignedSeqNWire) == kHfevUnsignedSeqNSize);
static_assert(offsetof(HfevV21UnsignedSeqNWire, event_kind) == 0 && offsetof(HfevV21UnsignedSeqNWire, schema_version) == 2 && offsetof(HfevV21UnsignedSeqNWire, origin_cluster_uuid) == 4);
static_assert(offsetof(HfevV21UnsignedSeqNWire, repository_id) == 20 && offsetof(HfevV21UnsignedSeqNWire, authority_scope) == 36 && offsetof(HfevV21UnsignedSeqNWire, authority_epoch) == 68);
static_assert(offsetof(HfevV21UnsignedSeqNWire, stream_id) == 76 && offsetof(HfevV21UnsignedSeqNWire, stream_sequence) == 108 && offsetof(HfevV21UnsignedSeqNWire, previous_event_present) == 116);
static_assert(offsetof(HfevV21UnsignedSeqNWire, previous_event_digest) == 117 && offsetof(HfevV21UnsignedSeqNWire, actor_key_id) == 149 && offsetof(HfevV21UnsignedSeqNWire, actor_key_epoch) == 181);
static_assert(offsetof(HfevV21UnsignedSeqNWire, payload_digest) == 189 && offsetof(HfevV21UnsignedSeqNWire, policy_root) == 221 && offsetof(HfevV21UnsignedSeqNWire, issued_ns) == 253);

enum class HfevEventKind : std::uint16_t {
  mr_created = 1, mr_updated = 2, review_comment = 3, review_resolved = 4,
  approval_granted = 5, approval_revoked = 6, check_completed = 7, train_state = 8,
};
enum class HfevSigAlg : std::uint8_t { ed25519 = 1, ssh_ed25519_sshsig = 2 };

struct CollabEventUnsignedV21 {
  HfevEventKind event_kind{HfevEventKind::mr_created};
  std::uint16_t schema_version{2};
  Uuid origin_cluster_uuid{}, repository_id{};
  Digest256 authority_scope{};
  std::uint64_t authority_epoch{};
  Digest256 stream_id{};
  std::uint64_t stream_sequence{};
  std::optional<Digest256> previous_event{};
  Digest256 actor_key_id{};
  std::uint64_t actor_key_epoch{};
  Digest256 payload_digest{}, policy_root{};
  std::uint64_t issued_ns{};
  friend bool operator==(const CollabEventUnsignedV21&, const CollabEventUnsignedV21&) = default;
};

struct CollabEventV21 {
  SchemaVersion version{kForgeV21Version};
  CollabEventUnsignedV21 body{};
  HfevSigAlg sig_alg{HfevSigAlg::ed25519};
  Bytes signature{};
  friend bool operator==(const CollabEventV21&, const CollabEventV21&) = default;
};

[[nodiscard]] inline FormatError validate_hfev_unsigned_v21(const CollabEventUnsignedV21& b, std::size_t base_off = 0) noexcept {
  const auto ek = static_cast<std::uint16_t>(b.event_kind);
  if (ek < 1U || ek > 8U) return {FormatErrc::invalid_field, base_off, ek};
  if (b.schema_version != 2U) return {FormatErrc::unsupported_version, base_off + 2, b.schema_version};
  if (detail::all_zero(b.origin_cluster_uuid) || detail::all_zero(b.repository_id) || detail::all_zero(b.authority_scope) ||
      b.authority_epoch == 0 || detail::all_zero(b.stream_id) || detail::all_zero(b.actor_key_id) ||
      b.actor_key_epoch == 0 || detail::all_zero(b.payload_digest) || detail::all_zero(b.policy_root) || b.issued_ns == 0)
    return {FormatErrc::invalid_field, base_off + 4};
  if (b.stream_sequence == 0U && b.previous_event.has_value()) return {FormatErrc::noncanonical, base_off + 116};
  if (b.stream_sequence > 0U && (!b.previous_event.has_value() || detail::all_zero(*b.previous_event)))
    return {FormatErrc::invalid_field, base_off + 116};
  return {};
}

[[nodiscard]] inline Result<Bytes> encode_hfev_unsigned_body_v21(const CollabEventUnsignedV21& b) {
  if (const auto err = validate_hfev_unsigned_v21(b, 0); err.code != FormatErrc::none) return fail_res<Bytes>(err);
  Writer w(b.stream_sequence == 0U ? kHfevUnsignedSeq0Size : kHfevUnsignedSeqNSize);
  w.u16(static_cast<std::uint16_t>(b.event_kind)); w.u16(b.schema_version); w.fixed(b.origin_cluster_uuid); w.fixed(b.repository_id);
  w.fixed(b.authority_scope); w.u64(b.authority_epoch); w.fixed(b.stream_id); w.u64(b.stream_sequence); w.opt_d32(b.previous_event);
  w.fixed(b.actor_key_id); w.u64(b.actor_key_epoch); w.fixed(b.payload_digest); w.fixed(b.policy_root); w.u64(b.issued_ns);
  return Result<Bytes>::success(std::move(w).take());
}

[[nodiscard]] inline Result<CollabEventUnsignedV21> decode_hfev_unsigned_body_v21(std::span<const Byte> input) {
  if (input.size() < kHfevUnsignedSeq0Size) return fail_res<CollabEventUnsignedV21>(FormatErrc::truncated, input.size());
  detail::Reader r(input);
  CollabEventUnsignedV21 b;
  std::uint16_t ek{}; bool noncanon = false;
  if (!r.u16(ek) || !r.u16(b.schema_version) || !r.fixed(b.origin_cluster_uuid) || !r.fixed(b.repository_id) ||
      !r.fixed(b.authority_scope) || !r.u64(b.authority_epoch) || !r.fixed(b.stream_id) || !r.u64(b.stream_sequence) ||
      !r.opt_d32(b.previous_event, noncanon) || !r.fixed(b.actor_key_id) || !r.u64(b.actor_key_epoch) ||
      !r.fixed(b.payload_digest) || !r.fixed(b.policy_root) || !r.u64(b.issued_ns))
    return fail_res<CollabEventUnsignedV21>(noncanon ? FormatErrc::noncanonical : FormatErrc::truncated, r.position());
  if (r.remaining() != 0U) return fail_res<CollabEventUnsignedV21>(FormatErrc::trailing_bytes, r.position(), r.remaining());
  b.event_kind = static_cast<HfevEventKind>(ek);
  if (const auto err = validate_hfev_unsigned_v21(b, 0); err.code != FormatErrc::none) return fail_res<CollabEventUnsignedV21>(err);
  return Result<CollabEventUnsignedV21>::success(b);
}

[[nodiscard]] inline Result<Digest256> compute_hfev_signing_digest_v22(const CollabEventUnsignedV21& body, HfevSigAlg sig_alg) {
  const auto alg_raw = static_cast<std::uint8_t>(sig_alg);
  if (alg_raw != 1U && alg_raw != 2U) return fail_res<Digest256>(FormatErrc::invalid_field, 0, alg_raw);
  auto ubytes = encode_hfev_unsigned_body_v21(body);
  if (!ubytes) return fail_res<Digest256>(ubytes.error());
  harnessfs::platform::crypto::Blake3Hasher h;
  h.update(kHfevSigV22Domain); h.update_le16(static_cast<std::uint16_t>(body.event_kind));
  h.update_le16(body.schema_version); h.update(std::span<const Byte>(&alg_raw, 1)); h.update(ubytes.value());
  return Result<Digest256>::success(h.finalize());
}

[[nodiscard]] inline Result<CollabEventV21> sign_hfev_ed25519_v21(CollabEventUnsignedV21 body, std::span<const Byte, 32> ed25519_seed) {
  const auto digest = compute_hfev_signing_digest_v22(body, HfevSigAlg::ed25519);
  if (!digest) return fail_res<CollabEventV21>(digest.error());
  const auto sig = harnessfs::platform::crypto::ed25519_sign(ed25519_seed, std::span<const Byte>(digest.value()));
  if (!sig) return fail_res<CollabEventV21>(FormatErrc::invalid_field);
  CollabEventV21 ev;
  ev.body = std::move(body); ev.sig_alg = HfevSigAlg::ed25519;
  ev.signature.assign(sig.value().begin(), sig.value().end());
  return Result<CollabEventV21>::success(std::move(ev));
}

[[nodiscard]] inline bool verify_hfev_ed25519_v21(const CollabEventV21& ev, std::span<const Byte, 32> public_key) {
  if (ev.sig_alg != HfevSigAlg::ed25519 || ev.signature.size() != 64U) return false;
  const auto digest = compute_hfev_signing_digest_v22(ev.body, ev.sig_alg);
  if (!digest) return false;
  Signature512 sig_arr{};
  std::copy_n(ev.signature.begin(), 64U, sig_arr.begin());
  return !detail::all_zero(sig_arr) && harnessfs::platform::crypto::ed25519_verify(public_key, std::span<const Byte>(digest.value()), sig_arr);
}

[[nodiscard]] inline Result<Bytes> encode_hfev_signed_envelope_v21(const CollabEventV21& ev) {
  if (const auto err = detail::require_exact_version(ev.version, kForgeV21Version); err.code != FormatErrc::none) return fail_res<Bytes>(err);
  auto ubytes = encode_hfev_unsigned_body_v21(ev.body);
  if (!ubytes) return ubytes;
  const auto alg_raw = static_cast<std::uint8_t>(ev.sig_alg);
  if (alg_raw != 1U && alg_raw != 2U) return fail_res<Bytes>(FormatErrc::invalid_field, ubytes.value().size(), alg_raw);
  if (ev.sig_alg == HfevSigAlg::ed25519) {
    if (ev.signature.size() != 64U || std::all_of(ev.signature.begin(), ev.signature.end(), [](Byte b) { return b == 0U; }))
      return fail_res<Bytes>(FormatErrc::invalid_field, ubytes.value().size() + 3U);
  } else if (ev.signature.empty() || ev.signature.size() > kMaxHfevSignatureBytes) {
    return fail_res<Bytes>(ev.signature.empty() ? FormatErrc::invalid_field : FormatErrc::size_limit, ubytes.value().size() + 1U, ev.signature.size());
  }
  Writer w(ubytes.value().size() + 3U + ev.signature.size());
  w.raw(ubytes.value()); w.u8(alg_raw); w.var16(ev.signature);
  return Result<Bytes>::success(std::move(w).take());
}

[[nodiscard]] inline Result<Digest256> compute_hfev_event_id_v21(const CollabEventV21& ev) {
  auto env = encode_hfev_signed_envelope_v21(ev);
  if (!env) return fail_res<Digest256>(env.error());
  harnessfs::platform::crypto::Blake3Hasher h;
  h.update(kHfevIdV21Domain); h.update(env.value());
  return Result<Digest256>::success(h.finalize());
}

[[nodiscard]] inline Result<Bytes> encode_hfev_v21(
    const CollabEventV21& ev, std::uint64_t supported_mask = kFullV22Mask, std::uint64_t committed_mask = kFullV22Mask) {
  if (const auto err = validate_feature_lattice(kForgeCollabMask, supported_mask, committed_mask, detail::kFramePrefixSize); err.code != FormatErrc::none)
    return fail_res<Bytes>(err);
  auto env = encode_hfev_signed_envelope_v21(ev);
  return env ? Result<Bytes>::success(detail::encode_frame(kHfevMagic, ev.version, env.value())) : env;
}

[[nodiscard]] inline Result<CollabEventV21> decode_hfev_v21(
    std::span<const Byte> input, std::uint64_t supported_mask = kFullV22Mask, std::uint64_t committed_mask = kFullV22Mask) {
  if (const auto err = validate_feature_lattice(kForgeCollabMask, supported_mask, committed_mask, detail::kFramePrefixSize); err.code != FormatErrc::none)
    return fail_res<CollabEventV21>(err);
  auto frame = detail::decode_frame(input, kHfevMagic, {2, 1, 1}, kHfevUnsignedSeqNSize + 3U + kMaxHfevSignatureBytes);
  if (!frame) return fail_res<CollabEventV21>(frame.error());
  const auto payload = frame.value().payload;
  if (payload.size() < kHfevUnsignedSeq0Size + 3U) return fail_res<CollabEventV21>(FormatErrc::truncated, detail::kFramePrefixSize + payload.size());
  const Byte opt_tag = payload[116];
  if (opt_tag > 1U) return fail_res<CollabEventV21>(FormatErrc::noncanonical, detail::kFramePrefixSize + 116, opt_tag);
  const std::size_t ulen = (opt_tag == 0U) ? kHfevUnsignedSeq0Size : kHfevUnsignedSeqNSize;
  if (payload.size() < ulen + 3U) return fail_res<CollabEventV21>(FormatErrc::truncated, detail::kFramePrefixSize + payload.size());
  auto body = decode_hfev_unsigned_body_v21(payload.first(ulen));
  if (!body) return fail_res<CollabEventV21>(body.error().code, detail::kFramePrefixSize + body.error().offset, body.error().context);
  detail::Reader r(payload.subspan(ulen));
  CollabEventV21 ev; ev.version = frame.value().version; ev.body = std::move(body.value());
  Byte alg_raw{};
  if (!r.u8(alg_raw) || !r.var16(ev.signature, kMaxHfevSignatureBytes))
    return fail_res<CollabEventV21>(FormatErrc::truncated, detail::kFramePrefixSize + ulen + r.position());
  if (r.remaining() != 0U) return fail_res<CollabEventV21>(FormatErrc::trailing_bytes, detail::kFramePrefixSize + ulen + r.position(), r.remaining());
  if (alg_raw != 1U && alg_raw != 2U) return fail_res<CollabEventV21>(FormatErrc::invalid_field, detail::kFramePrefixSize + ulen, alg_raw);
  ev.sig_alg = static_cast<HfevSigAlg>(alg_raw);
  if (ev.sig_alg == HfevSigAlg::ed25519) {
    if (ev.signature.size() != 64U) return fail_res<CollabEventV21>(FormatErrc::length_mismatch, detail::kFramePrefixSize + ulen + 1U, ev.signature.size());
    if (std::all_of(ev.signature.begin(), ev.signature.end(), [](Byte b) { return b == 0U; }))
      return fail_res<CollabEventV21>(FormatErrc::invalid_field, detail::kFramePrefixSize + ulen + 3U);
  } else if (ev.signature.empty()) {
    return fail_res<CollabEventV21>(FormatErrc::invalid_field, detail::kFramePrefixSize + ulen + 1U);
  }
  return Result<CollabEventV21>::success(std::move(ev));
}

// 5. HFEV 8 Frozen Canonical LE Payload Codecs (monorepo_gitlab_v21.md §3.4)
[[nodiscard]] inline Digest256 compute_hfev_payload_digest_v21(HfevEventKind kind, std::span<const Byte> canonical_payload) noexcept {
  harnessfs::platform::crypto::Blake3Hasher h;
  h.update(kHfevPayloadV21Domain); h.update_le16(static_cast<std::uint16_t>(kind)); h.update(canonical_payload);
  return h.finalize();
}

struct HfevMrCreatedPayload {
  Uuid mr_id{}; Bytes src_ref{}, dst_ref{}; Digest256 head_commit{}, title_digest{};
  friend bool operator==(const HfevMrCreatedPayload&, const HfevMrCreatedPayload&) = default;
};
struct HfevMrUpdatedPayload {
  Uuid mr_id{}; Digest256 old_head{}, new_head{}; std::uint64_t rev{};
  friend bool operator==(const HfevMrUpdatedPayload&, const HfevMrUpdatedPayload&) = default;
};
struct HfevReviewCommentPayload {
  Uuid mr_id{}; Bytes anchor_path{}; Digest256 commit_id{}; std::uint32_t line_no{}; Digest256 body_digest{};
  friend bool operator==(const HfevReviewCommentPayload&, const HfevReviewCommentPayload&) = default;
};
struct HfevReviewResolvedPayload {
  Uuid mr_id{}; Digest256 comment_event_id{}; std::uint8_t verdict{};
  friend bool operator==(const HfevReviewResolvedPayload&, const HfevReviewResolvedPayload&) = default;
};
struct HfevApprovalGrantedPayload {
  Uuid mr_id{}; Digest256 target_head_commit{}, target_tree{}; std::uint64_t codeowners_epoch{};
  friend bool operator==(const HfevApprovalGrantedPayload&, const HfevApprovalGrantedPayload&) = default;
};
struct HfevApprovalRevokedPayload {
  Uuid mr_id{}; Digest256 approval_event_id{}; std::uint8_t reason{};
  friend bool operator==(const HfevApprovalRevokedPayload&, const HfevApprovalRevokedPayload&) = default;
};
struct HfevCheckCompletedPayload {
  Uuid job_id{}; std::uint32_t attempt{}; Digest256 candidate_commit{}, candidate_tree{}, pipeline_digest{};
  std::uint64_t train_gen{}; Uuid lease_id{}; std::int16_t exit_status{}; std::optional<Digest256> artifact_root{};
  friend bool operator==(const HfevCheckCompletedPayload&, const HfevCheckCompletedPayload&) = default;
};
struct HfevTrainStatePayload {
  Uuid train_id{}; std::uint64_t train_gen{}; std::uint8_t state{}; Uuid mr_id{}; Digest256 base_commit{}; std::optional<Digest256> spec_commit{};
  friend bool operator==(const HfevTrainStatePayload&, const HfevTrainStatePayload&) = default;
};

[[nodiscard]] inline Result<Bytes> encode_hfev_payload(const HfevMrCreatedPayload& p) {
  if (detail::all_zero(p.mr_id) || !is_valid_git_ref_name(p.src_ref) || !is_valid_git_ref_name(p.dst_ref) ||
      p.src_ref == p.dst_ref || detail::all_zero(p.head_commit) || detail::all_zero(p.title_digest))
    return fail_res<Bytes>(FormatErrc::invalid_field);
  Writer w(84 + p.src_ref.size() + p.dst_ref.size());
  w.fixed(p.mr_id); w.var16(p.src_ref); w.var16(p.dst_ref); w.fixed(p.head_commit); w.fixed(p.title_digest);
  return Result<Bytes>::success(std::move(w).take());
}
[[nodiscard]] inline Result<Bytes> encode_hfev_payload(const HfevMrUpdatedPayload& p) {
  if (detail::all_zero(p.mr_id) || detail::all_zero(p.old_head) || detail::all_zero(p.new_head) || p.rev == 0) return fail_res<Bytes>(FormatErrc::invalid_field);
  Writer w(88); w.fixed(p.mr_id); w.fixed(p.old_head); w.fixed(p.new_head); w.u64(p.rev);
  return Result<Bytes>::success(std::move(w).take());
}
[[nodiscard]] inline Result<Bytes> encode_hfev_payload(const HfevReviewCommentPayload& p) {
  if (detail::all_zero(p.mr_id) || !is_valid_hfcm_scope_path(p.anchor_path) || detail::all_zero(p.commit_id) || p.line_no == 0 || detail::all_zero(p.body_digest))
    return fail_res<Bytes>(FormatErrc::invalid_field);
  Writer w(86 + p.anchor_path.size()); w.fixed(p.mr_id); w.var16(p.anchor_path); w.fixed(p.commit_id); w.u32(p.line_no); w.fixed(p.body_digest);
  return Result<Bytes>::success(std::move(w).take());
}
[[nodiscard]] inline Result<Bytes> encode_hfev_payload(const HfevReviewResolvedPayload& p) {
  if (detail::all_zero(p.mr_id) || detail::all_zero(p.comment_event_id) || p.verdict == 0U) return fail_res<Bytes>(FormatErrc::invalid_field);
  Writer w(49); w.fixed(p.mr_id); w.fixed(p.comment_event_id); w.u8(p.verdict);
  return Result<Bytes>::success(std::move(w).take());
}
[[nodiscard]] inline Result<Bytes> encode_hfev_payload(const HfevApprovalGrantedPayload& p) {
  if (detail::all_zero(p.mr_id) || detail::all_zero(p.target_head_commit) || detail::all_zero(p.target_tree) || p.codeowners_epoch == 0)
    return fail_res<Bytes>(FormatErrc::invalid_field);
  Writer w(88); w.fixed(p.mr_id); w.fixed(p.target_head_commit); w.fixed(p.target_tree); w.u64(p.codeowners_epoch);
  return Result<Bytes>::success(std::move(w).take());
}
[[nodiscard]] inline Result<Bytes> encode_hfev_payload(const HfevApprovalRevokedPayload& p) {
  if (detail::all_zero(p.mr_id) || detail::all_zero(p.approval_event_id) || p.reason == 0U) return fail_res<Bytes>(FormatErrc::invalid_field);
  Writer w(49); w.fixed(p.mr_id); w.fixed(p.approval_event_id); w.u8(p.reason);
  return Result<Bytes>::success(std::move(w).take());
}
[[nodiscard]] inline Result<Bytes> encode_hfev_payload(const HfevCheckCompletedPayload& p) {
  if (detail::all_zero(p.job_id) || p.attempt == 0 || detail::all_zero(p.candidate_commit) || detail::all_zero(p.candidate_tree) ||
      detail::all_zero(p.pipeline_digest) || detail::all_zero(p.lease_id))
    return fail_res<Bytes>(FormatErrc::invalid_field);
  Writer w(175);
  w.fixed(p.job_id); w.u32(p.attempt); w.fixed(p.candidate_commit); w.fixed(p.candidate_tree); w.fixed(p.pipeline_digest);
  w.u64(p.train_gen); w.fixed(p.lease_id); w.i16(p.exit_status); w.opt_d32(p.artifact_root);
  return Result<Bytes>::success(std::move(w).take());
}
[[nodiscard]] inline Result<Bytes> encode_hfev_payload(const HfevTrainStatePayload& p) {
  if (detail::all_zero(p.train_id) || p.train_gen == 0 || p.state == 0U || detail::all_zero(p.mr_id) || detail::all_zero(p.base_commit))
    return fail_res<Bytes>(FormatErrc::invalid_field);
  Writer w(106); w.fixed(p.train_id); w.u64(p.train_gen); w.u8(p.state); w.fixed(p.mr_id); w.fixed(p.base_commit); w.opt_d32(p.spec_commit);
  return Result<Bytes>::success(std::move(w).take());
}

template <class T, class ReadFn>
[[nodiscard]] inline Result<T> finish_hfev_payload_decode(std::span<const Byte> input, ReadFn&& read_fn) {
  detail::Reader r(input);
  T p{}; bool noncanon = false;
  if (!read_fn(r, p, noncanon)) return fail_res<T>(noncanon ? FormatErrc::noncanonical : FormatErrc::truncated, r.position());
  if (r.remaining() != 0U) return fail_res<T>(FormatErrc::trailing_bytes, r.position());
  return encode_hfev_payload(p) ? Result<T>::success(std::move(p)) : fail_res<T>(FormatErrc::invalid_field);
}

[[nodiscard]] inline Result<HfevMrCreatedPayload> decode_hfev_mr_created_payload(std::span<const Byte> in) {
  return finish_hfev_payload_decode<HfevMrCreatedPayload>(in, [](detail::Reader& r, HfevMrCreatedPayload& p, bool&) {
    return r.fixed(p.mr_id) && r.var16(p.src_ref, 1024U) && r.var16(p.dst_ref, 1024U) && r.fixed(p.head_commit) && r.fixed(p.title_digest);
  });
}
[[nodiscard]] inline Result<HfevMrUpdatedPayload> decode_hfev_mr_updated_payload(std::span<const Byte> in) {
  return finish_hfev_payload_decode<HfevMrUpdatedPayload>(in, [](detail::Reader& r, HfevMrUpdatedPayload& p, bool&) {
    return r.fixed(p.mr_id) && r.fixed(p.old_head) && r.fixed(p.new_head) && r.u64(p.rev);
  });
}
[[nodiscard]] inline Result<HfevReviewCommentPayload> decode_hfev_review_comment_payload(std::span<const Byte> in) {
  return finish_hfev_payload_decode<HfevReviewCommentPayload>(in, [](detail::Reader& r, HfevReviewCommentPayload& p, bool&) {
    return r.fixed(p.mr_id) && r.var16(p.anchor_path, kMaxHfcmScopePathBytes) && r.fixed(p.commit_id) && r.u32(p.line_no) && r.fixed(p.body_digest);
  });
}
[[nodiscard]] inline Result<HfevReviewResolvedPayload> decode_hfev_review_resolved_payload(std::span<const Byte> in) {
  return finish_hfev_payload_decode<HfevReviewResolvedPayload>(in, [](detail::Reader& r, HfevReviewResolvedPayload& p, bool&) {
    return r.fixed(p.mr_id) && r.fixed(p.comment_event_id) && r.u8(p.verdict);
  });
}
[[nodiscard]] inline Result<HfevApprovalGrantedPayload> decode_hfev_approval_granted_payload(std::span<const Byte> in) {
  return finish_hfev_payload_decode<HfevApprovalGrantedPayload>(in, [](detail::Reader& r, HfevApprovalGrantedPayload& p, bool&) {
    return r.fixed(p.mr_id) && r.fixed(p.target_head_commit) && r.fixed(p.target_tree) && r.u64(p.codeowners_epoch);
  });
}
[[nodiscard]] inline Result<HfevApprovalRevokedPayload> decode_hfev_approval_revoked_payload(std::span<const Byte> in) {
  return finish_hfev_payload_decode<HfevApprovalRevokedPayload>(in, [](detail::Reader& r, HfevApprovalRevokedPayload& p, bool&) {
    return r.fixed(p.mr_id) && r.fixed(p.approval_event_id) && r.u8(p.reason);
  });
}
[[nodiscard]] inline Result<HfevCheckCompletedPayload> decode_hfev_check_completed_payload(std::span<const Byte> in) {
  return finish_hfev_payload_decode<HfevCheckCompletedPayload>(in, [](detail::Reader& r, HfevCheckCompletedPayload& p, bool& nc) {
    return r.fixed(p.job_id) && r.u32(p.attempt) && r.fixed(p.candidate_commit) && r.fixed(p.candidate_tree) &&
           r.fixed(p.pipeline_digest) && r.u64(p.train_gen) && r.fixed(p.lease_id) && r.i16(p.exit_status) && r.opt_d32(p.artifact_root, nc);
  });
}
[[nodiscard]] inline Result<HfevTrainStatePayload> decode_hfev_train_state_payload(std::span<const Byte> in) {
  return finish_hfev_payload_decode<HfevTrainStatePayload>(in, [](detail::Reader& r, HfevTrainStatePayload& p, bool& nc) {
    return r.fixed(p.train_id) && r.u64(p.train_gen) && r.u8(p.state) && r.fixed(p.mr_id) && r.fixed(p.base_commit) && r.opt_d32(p.spec_commit, nc);
  });
}

}  // namespace harnessfs::format::w6
