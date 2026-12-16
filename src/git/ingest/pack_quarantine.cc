#include <harnessfs/git/ingest/pack_quarantine.hpp>

#include <harnessfs/platform/crypto/blake3.hpp>
#include <harnessfs/platform/crypto/sha256.hpp>

#include <zlib.h>

#include <algorithm>
#include <array>
#include <cstring>
#include <deque>
#include <limits>
#include <string_view>
#include <utility>

namespace harnessfs::git::ingest {
namespace {

inline constexpr std::uint8_t kGitPackObjCommit = 1U;
inline constexpr std::uint8_t kGitPackObjTree = 2U;
inline constexpr std::uint8_t kGitPackObjBlob = 3U;
inline constexpr std::uint8_t kGitPackObjTag = 4U;
inline constexpr std::uint8_t kGitPackObjOfsDelta = 6U;
inline constexpr std::uint8_t kGitPackObjRefDelta = 7U;

inline constexpr std::string_view kIdentityRecordDomain =
    format::w6::domain_tag("HFS-GIT-IDENT-v2.1");
inline constexpr std::string_view kUnmappedShadowSha256Domain =
    format::w6::domain_tag("HFS-GIT-UNMAPPED-SHA256-v2.1");
inline constexpr std::string_view kUnmappedShadowSha1Domain =
    format::w6::domain_tag("HFS-GIT-UNMAPPED-SHA1-v2.1");
inline constexpr std::string_view kCommitExactDigestDomain =
    format::w6::domain_tag("HFS-GIT-COMMIT-EXACT-v2.1");
inline constexpr std::string_view kTagExactDigestDomain =
    format::w6::domain_tag("HFS-GIT-TAG-EXACT-v2.1");

template <std::size_t N>
[[nodiscard]] bool is_all_zero_arr(const std::array<Byte, N>& a) noexcept {
  return std::all_of(a.begin(), a.end(), [](Byte b) { return b == 0U; });
}

[[nodiscard]] constexpr bool add_u64_overflow(std::uint64_t a, std::uint64_t b, std::uint64_t& out) noexcept {
  if (a > std::numeric_limits<std::uint64_t>::max() - b) return true;
  out = a + b;
  return false;
}

[[nodiscard]] constexpr std::uint32_t read_be32(const Byte* p) noexcept {
  return (static_cast<std::uint32_t>(p[0]) << 24U) |
         (static_cast<std::uint32_t>(p[1]) << 16U) |
         (static_cast<std::uint32_t>(p[2]) << 8U) |
         static_cast<std::uint32_t>(p[3]);
}

[[nodiscard]] std::optional<oid::GitObjectKind> pack_wire_type_to_git_kind(std::uint8_t wire_type) noexcept {
  switch (wire_type) {
    case kGitPackObjCommit:
      return oid::GitObjectKind::commit;
    case kGitPackObjTree:
      return oid::GitObjectKind::tree;
    case kGitPackObjBlob:
      return oid::GitObjectKind::blob;
    case kGitPackObjTag:
      return oid::GitObjectKind::tag;
    default:
      return std::nullopt;
  }
}

[[nodiscard]] GitLimitsV21 clamp_or_validate_effective_limits(const GitLimitsV21& base,
    const std::optional<GitLimitsV21>& override_opt, LimitViolationKind& violation_out) noexcept {
  violation_out = validate_downward_git_limits(base);
  if (violation_out != LimitViolationKind::none) return base;
  if (!override_opt.has_value()) return base;

  const auto& ov = *override_opt;
  violation_out = validate_downward_git_limits(ov);
  if (violation_out != LimitViolationKind::none) return ov;

  if (ov.max_wants > base.max_wants || ov.max_haves > base.max_haves || ov.max_pkt_lines > base.max_pkt_lines ||
      ov.max_neg_rounds > base.max_neg_rounds || ov.max_visited_commits > base.max_visited_commits ||
      ov.max_deepen > base.max_deepen || ov.max_pack_compressed > base.max_pack_compressed ||
      ov.max_pack_inflated > base.max_pack_inflated ||
      ov.max_pack_reconstructed > base.max_pack_reconstructed || ov.max_delta_depth > base.max_delta_depth ||
      ov.max_delta_work_units > base.max_delta_work_units ||
      ov.max_objects_per_push > base.max_objects_per_push ||
      ov.max_concurrent_ingest > base.max_concurrent_ingest ||
      ov.global_quarantine_disk_cap > base.global_quarantine_disk_cap ||
      ov.per_principal_neg_deadline_ns > base.per_principal_neg_deadline_ns) {
    violation_out = LimitViolationKind::exceeds_frozen_v21_ceiling;
  }
  return ov;
}

struct InflateEntryOutcome {
  Bytes inflated{};
  std::size_t compressed_consumed{0};
};

[[nodiscard]] IngestResult<InflateEntryOutcome> inflate_pack_zlib_entry(std::span<const Byte> compressed_tail,
    std::size_t pack_offset_for_err, std::uint64_t declared_size, std::uint64_t max_pack_inflated,
    std::uint64_t& total_inflated_accum, QuarantineLease& lease) {
  if (compressed_tail.empty()) {
    return IngestResult<InflateEntryOutcome>::failure(PackIngestErrc::truncated_pack, LimitViolationKind::none,
        pack_offset_for_err);
  }
  std::uint64_t projected_inflated = 0;
  if (add_u64_overflow(total_inflated_accum, declared_size, projected_inflated) ||
      projected_inflated > max_pack_inflated) {
    return IngestResult<InflateEntryOutcome>::failure(PackIngestErrc::pack_limit_exceeded,
        LimitViolationKind::pack_inflated_bytes, pack_offset_for_err);
  }

  z_stream zs{};
  if (::inflateInit(&zs) != Z_OK) {
    return IngestResult<InflateEntryOutcome>::failure(
        PackIngestErrc::zlib_inflate_failed, LimitViolationKind::none, pack_offset_for_err);
  }

  struct ZGuard {
    z_stream* s;
    ~ZGuard() { ::inflateEnd(s); }
  } guard{&zs};

  InflateEntryOutcome out;
  out.inflated.reserve(static_cast<std::size_t>(std::min<std::uint64_t>(declared_size, 65536U)));

  std::array<Byte, 32768> chunk_buf{};
  std::size_t in_pos = 0;
  bool reached_end = false;

  while (!reached_end) {
    if (zs.avail_in == 0U && in_pos < compressed_tail.size()) {
      const std::size_t feed = std::min<std::size_t>(compressed_tail.size() - in_pos, 64U * 1024U * 1024U);
      zs.next_in = const_cast<Bytef*>(compressed_tail.data() + in_pos);
      zs.avail_in = static_cast<uInt>(feed);
      in_pos += feed;
    }

    zs.next_out = chunk_buf.data();
    zs.avail_out = static_cast<uInt>(chunk_buf.size());
    const uInt avail_in_before = zs.avail_in;

    const int zrc = ::inflate(&zs, Z_NO_FLUSH);
    const std::size_t produced = chunk_buf.size() - zs.avail_out;
    const uInt consumed_now = avail_in_before - zs.avail_in;

    if (produced > 0U) {
      std::uint64_t next_total = 0;
      if (add_u64_overflow(total_inflated_accum, produced, next_total) || next_total > max_pack_inflated) {
        return IngestResult<InflateEntryOutcome>::failure(PackIngestErrc::pack_limit_exceeded,
            LimitViolationKind::pack_inflated_bytes, pack_offset_for_err);
      }
      if (out.inflated.size() + produced > declared_size) {
        return IngestResult<InflateEntryOutcome>::failure(
            PackIngestErrc::inflated_size_mismatch, LimitViolationKind::none, pack_offset_for_err);
      }
      if (const auto disk_v = lease.try_expand_disk_reservation(produced); disk_v != LimitViolationKind::none) {
        return IngestResult<InflateEntryOutcome>::failure(
            PackIngestErrc::pack_limit_exceeded, disk_v, pack_offset_for_err);
      }
      total_inflated_accum = next_total;
      out.inflated.insert(out.inflated.end(), chunk_buf.data(), chunk_buf.data() + produced);
    }

    if (zrc == Z_STREAM_END) {
      reached_end = true;
      break;
    }
    if (zrc == Z_BUF_ERROR) {
      if (zs.avail_in == 0U && in_pos >= compressed_tail.size()) {
        return IngestResult<InflateEntryOutcome>::failure(
            PackIngestErrc::truncated_pack, LimitViolationKind::none, pack_offset_for_err);
      }
      if (produced == 0U && consumed_now == 0U) {
        return IngestResult<InflateEntryOutcome>::failure(
            PackIngestErrc::zlib_inflate_failed, LimitViolationKind::none, pack_offset_for_err);
      }
      continue;
    }
    if (zrc != Z_OK) {
      return IngestResult<InflateEntryOutcome>::failure(
          PackIngestErrc::zlib_inflate_failed, LimitViolationKind::none, pack_offset_for_err);
    }
    if (produced == 0U && consumed_now == 0U && in_pos >= compressed_tail.size()) {
      return IngestResult<InflateEntryOutcome>::failure(
          PackIngestErrc::truncated_pack, LimitViolationKind::none, pack_offset_for_err);
    }
  }

  out.compressed_consumed = in_pos - static_cast<std::size_t>(zs.avail_in);
  if (out.compressed_consumed == 0U) {
    return IngestResult<InflateEntryOutcome>::failure(
        PackIngestErrc::zlib_inflate_failed, LimitViolationKind::none, pack_offset_for_err);
  }
  if (out.inflated.size() != declared_size) {
    return IngestResult<InflateEntryOutcome>::failure(
        PackIngestErrc::inflated_size_mismatch, LimitViolationKind::none, pack_offset_for_err);
  }
  return IngestResult<InflateEntryOutcome>::success(std::move(out));
}

[[nodiscard]] bool read_delta_varint(std::span<const Byte> delta, std::size_t& pos,
                                     std::uint64_t& out) noexcept {
  out = 0ULL;
  unsigned shift = 0U;
  while (pos < delta.size()) {
    const Byte b = delta[pos++];
    if (shift >= 64U || (shift == 63U && (b & 0x7FU) > 1U)) return false;
    out |= (static_cast<std::uint64_t>(b & 0x7FU) << shift);
    if ((b & 0x80U) == 0U) return true;
    shift += 7U;
  }
  return false;
}

[[nodiscard]] IngestResult<Bytes> apply_git_delta_bounded(std::span<const Byte> base_bytes,
    std::span<const Byte> delta_stream, std::size_t pack_offset_for_err, std::uint64_t max_pack_reconstructed,
    std::uint64_t max_delta_work_units, std::uint64_t& total_reconstructed_accum,
    std::uint64_t& total_delta_work_accum, QuarantineLease& lease) {
  std::size_t pos = 0;
  std::uint64_t expected_src_len = 0;
  std::uint64_t expected_dst_len = 0;
  if (!read_delta_varint(delta_stream, pos, expected_src_len) ||
      !read_delta_varint(delta_stream, pos, expected_dst_len)) {
    return IngestResult<Bytes>::failure(PackIngestErrc::malformed_delta_stream, LimitViolationKind::none,
                                        pack_offset_for_err);
  }
  if (expected_src_len != base_bytes.size()) {
    return IngestResult<Bytes>::failure(PackIngestErrc::malformed_delta_stream, LimitViolationKind::none,
                                        pack_offset_for_err);
  }

  std::uint64_t next_reconstructed = 0;
  if (add_u64_overflow(total_reconstructed_accum, expected_dst_len, next_reconstructed) ||
      next_reconstructed > max_pack_reconstructed) {
    return IngestResult<Bytes>::failure(PackIngestErrc::pack_limit_exceeded,
        LimitViolationKind::pack_reconstructed_bytes, pack_offset_for_err);
  }
  if (expected_dst_len > static_cast<std::uint64_t>(std::numeric_limits<std::size_t>::max())) {
    return IngestResult<Bytes>::failure(PackIngestErrc::pack_limit_exceeded,
        LimitViolationKind::pack_reconstructed_bytes, pack_offset_for_err);
  }

  // Pre-check work units before allocating huge target buffers so a delta-work
  // bomb declaring a 64 MiB output under a 50k work-unit budget fails O(1)!
  std::uint64_t min_work_needed = 0;
  if (add_u64_overflow(total_delta_work_accum, expected_dst_len, min_work_needed) ||
      min_work_needed > max_delta_work_units) {
    return IngestResult<Bytes>::failure(PackIngestErrc::pack_limit_exceeded,
        LimitViolationKind::delta_work_units, pack_offset_for_err);
  }

  if (const auto disk_v = lease.try_expand_disk_reservation(expected_dst_len);
      disk_v != LimitViolationKind::none) {
    return IngestResult<Bytes>::failure(PackIngestErrc::pack_limit_exceeded, disk_v, pack_offset_for_err);
  }

  Bytes out;
  out.reserve(static_cast<std::size_t>(std::min<std::uint64_t>(expected_dst_len, 65536ULL)));

  while (pos < delta_stream.size()) {
    const Byte cmd = delta_stream[pos++];
    if ((cmd & 0x80U) != 0U) {
      std::uint64_t copy_off = 0;
      std::uint64_t copy_len = 0;
      if ((cmd & 0x01U) != 0U) {
        if (pos >= delta_stream.size()) {
          return IngestResult<Bytes>::failure(PackIngestErrc::malformed_delta_stream, LimitViolationKind::none,
              pack_offset_for_err);
        }
        copy_off |= static_cast<std::uint64_t>(delta_stream[pos++]);
      }
      if ((cmd & 0x02U) != 0U) {
        if (pos >= delta_stream.size()) {
          return IngestResult<Bytes>::failure(PackIngestErrc::malformed_delta_stream, LimitViolationKind::none,
              pack_offset_for_err);
        }
        copy_off |= (static_cast<std::uint64_t>(delta_stream[pos++]) << 8U);
      }
      if ((cmd & 0x04U) != 0U) {
        if (pos >= delta_stream.size()) {
          return IngestResult<Bytes>::failure(PackIngestErrc::malformed_delta_stream, LimitViolationKind::none,
              pack_offset_for_err);
        }
        copy_off |= (static_cast<std::uint64_t>(delta_stream[pos++]) << 16U);
      }
      if ((cmd & 0x08U) != 0U) {
        if (pos >= delta_stream.size()) {
          return IngestResult<Bytes>::failure(PackIngestErrc::malformed_delta_stream, LimitViolationKind::none,
              pack_offset_for_err);
        }
        copy_off |= (static_cast<std::uint64_t>(delta_stream[pos++]) << 24U);
      }
      if ((cmd & 0x10U) != 0U) {
        if (pos >= delta_stream.size()) {
          return IngestResult<Bytes>::failure(PackIngestErrc::malformed_delta_stream, LimitViolationKind::none,
              pack_offset_for_err);
        }
        copy_len |= static_cast<std::uint64_t>(delta_stream[pos++]);
      }
      if ((cmd & 0x20U) != 0U) {
        if (pos >= delta_stream.size()) {
          return IngestResult<Bytes>::failure(PackIngestErrc::malformed_delta_stream, LimitViolationKind::none,
              pack_offset_for_err);
        }
        copy_len |= (static_cast<std::uint64_t>(delta_stream[pos++]) << 8U);
      }
      if ((cmd & 0x40U) != 0U) {
        if (pos >= delta_stream.size()) {
          return IngestResult<Bytes>::failure(PackIngestErrc::malformed_delta_stream, LimitViolationKind::none,
              pack_offset_for_err);
        }
        copy_len |= (static_cast<std::uint64_t>(delta_stream[pos++]) << 16U);
      }
      if (copy_len == 0ULL) copy_len = 0x10000ULL;

      std::uint64_t copy_end = 0;
      if (add_u64_overflow(copy_off, copy_len, copy_end) || copy_end > base_bytes.size() ||
          out.size() + copy_len > expected_dst_len) {
        return IngestResult<Bytes>::failure(PackIngestErrc::malformed_delta_stream, LimitViolationKind::none,
            pack_offset_for_err);
      }
      std::uint64_t next_work = 0;
      if (add_u64_overflow(total_delta_work_accum, 1ULL + copy_len, next_work) ||
          next_work > max_delta_work_units) {
        return IngestResult<Bytes>::failure(PackIngestErrc::pack_limit_exceeded,
            LimitViolationKind::delta_work_units, pack_offset_for_err);
      }
      total_delta_work_accum = next_work;
      out.insert(out.end(), base_bytes.begin() + static_cast<std::ptrdiff_t>(copy_off),
                 base_bytes.begin() + static_cast<std::ptrdiff_t>(copy_end));
    } else if (cmd != 0U) {
      const std::size_t lit_len = static_cast<std::size_t>(cmd);
      if (pos + lit_len > delta_stream.size() || out.size() + lit_len > expected_dst_len) {
        return IngestResult<Bytes>::failure(PackIngestErrc::malformed_delta_stream, LimitViolationKind::none,
            pack_offset_for_err);
      }
      std::uint64_t next_work = 0;
      if (add_u64_overflow(total_delta_work_accum, 1ULL + lit_len, next_work) ||
          next_work > max_delta_work_units) {
        return IngestResult<Bytes>::failure(PackIngestErrc::pack_limit_exceeded,
            LimitViolationKind::delta_work_units, pack_offset_for_err);
      }
      total_delta_work_accum = next_work;
      out.insert(out.end(), delta_stream.begin() + static_cast<std::ptrdiff_t>(pos), delta_stream.begin() +
                     static_cast<std::ptrdiff_t>(pos + lit_len));
      pos += lit_len;
    } else {
      return IngestResult<Bytes>::failure(PackIngestErrc::malformed_delta_stream, LimitViolationKind::none,
          pack_offset_for_err);
    }
  }

  if (out.size() != expected_dst_len) {
    return IngestResult<Bytes>::failure(PackIngestErrc::malformed_delta_stream, LimitViolationKind::none,
                                        pack_offset_for_err);
  }
  total_reconstructed_accum = next_reconstructed;
  return IngestResult<Bytes>::success(std::move(out));
}

struct ReconstructedOidTriple {
  format::w6::GitOidV21 pack_oid{};
  oid::Sha1Digest raw_sha1{};
  Digest256 raw_sha256{};
  std::optional<oid::GitObjectBindingV2> blob_binding{};
};

[[nodiscard]] IngestResult<ReconstructedOidTriple> reconstruct_canonical_oids(oid::GitObjectKind kind,
    format::w6::GitOidAlg pack_alg, std::span<const Byte> body, std::size_t pack_offset_for_err) {
  ReconstructedOidTriple out;
  if (kind == oid::GitObjectKind::blob) {
    auto streamer = oid::DualHashBlobStreamer::create(body.size());
    if (!streamer) {
      return IngestResult<ReconstructedOidTriple>::failure(
          PackIngestErrc::internal_promotion_error, LimitViolationKind::none, pack_offset_for_err);
    }
    if (const auto err = streamer.value().append_bytes(body); err.code != oid::GitOidErrc::none) {
      if (err.code == oid::GitOidErrc::sha1_collision_detected) {
        return IngestResult<ReconstructedOidTriple>::failure(
            PackIngestErrc::sha1_collision_detected, LimitViolationKind::none,
            pack_offset_for_err, err.collision_info);
      }
      return IngestResult<ReconstructedOidTriple>::failure(
          PackIngestErrc::internal_promotion_error, LimitViolationKind::none, pack_offset_for_err);
    }
    auto fin = streamer.value().finalize();
    if (!fin) {
      if (fin.error().code == oid::GitOidErrc::sha1_collision_detected) {
        return IngestResult<ReconstructedOidTriple>::failure(
            PackIngestErrc::sha1_collision_detected, LimitViolationKind::none,
            pack_offset_for_err, fin.error().collision_info);
      }
      return IngestResult<ReconstructedOidTriple>::failure(
          PackIngestErrc::internal_promotion_error, LimitViolationKind::none, pack_offset_for_err);
    }
    out.raw_sha1 = fin.value().sha1_oid;
    out.raw_sha256 = fin.value().sha256_oid;
    out.pack_oid = fin.value().oid_for(pack_alg);
    out.blob_binding = std::move(fin.value());
    return IngestResult<ReconstructedOidTriple>::success(std::move(out));
  }

  auto s1 = oid::compute_git_sha1_object_oid(kind, body);
  if (!s1) {
    if (s1.error().code == oid::GitOidErrc::sha1_collision_detected) {
      return IngestResult<ReconstructedOidTriple>::failure(
          PackIngestErrc::sha1_collision_detected, LimitViolationKind::none,
          pack_offset_for_err, s1.error().collision_info);
    }
    return IngestResult<ReconstructedOidTriple>::failure(
        PackIngestErrc::internal_promotion_error, LimitViolationKind::none, pack_offset_for_err);
  }
  auto s256 = oid::compute_git_sha256_object_oid(kind, body);
  if (!s256) {
    return IngestResult<ReconstructedOidTriple>::failure(
        PackIngestErrc::internal_promotion_error, LimitViolationKind::none, pack_offset_for_err);
  }
  out.raw_sha1 = s1.value();
  out.raw_sha256 = s256.value();
  out.pack_oid = (pack_alg == format::w6::GitOidAlg::sha1)
                     ? oid::make_sha1_git_oid(out.raw_sha1)
                     : oid::make_sha256_git_oid(out.raw_sha256);
  return IngestResult<ReconstructedOidTriple>::success(std::move(out));
}

struct ParsedGitTreeEntry {
  Bytes name{};
  format::w6::HfdtEntryKind entry_kind{format::w6::HfdtEntryKind::file};
  std::uint8_t executable{0};
  format::w6::GitOidV21 child_oid{};
};

[[nodiscard]] IngestResult<std::vector<ParsedGitTreeEntry>>
parse_canonical_git_tree(format::w6::GitOidAlg alg, std::span<const Byte> raw_tree,
                         std::size_t pack_offset_for_err) {
  const std::size_t oid_len = (alg == format::w6::GitOidAlg::sha1) ? 20U : 32U;
  std::vector<ParsedGitTreeEntry> entries;
  std::size_t pos = 0;

  while (pos < raw_tree.size()) {
    const std::size_t mode_start = pos;
    while (pos < raw_tree.size() && raw_tree[pos] != static_cast<Byte>(' ')) {
      if (raw_tree[pos] < static_cast<Byte>('0') || raw_tree[pos] > static_cast<Byte>('7') ||
          (pos - mode_start) >= 7U) {
        return IngestResult<std::vector<ParsedGitTreeEntry>>::failure(
            PackIngestErrc::malformed_tree_object, LimitViolationKind::none, pack_offset_for_err);
      }
      ++pos;
    }
    if (pos == mode_start || pos >= raw_tree.size()) {
      return IngestResult<std::vector<ParsedGitTreeEntry>>::failure(
          PackIngestErrc::malformed_tree_object, LimitViolationKind::none, pack_offset_for_err);
    }
    const std::string_view mode_sv(reinterpret_cast<const char*>(raw_tree.data() + mode_start),
        pos - mode_start);
    ++pos;  // consume ' '

    ParsedGitTreeEntry entry;
    if (mode_sv == "100644") {
      entry.entry_kind = format::w6::HfdtEntryKind::file;
      entry.executable = 0U;
    } else if (mode_sv == "100755") {
      entry.entry_kind = format::w6::HfdtEntryKind::file;
      entry.executable = 1U;
    } else if (mode_sv == "120000") {
      entry.entry_kind = format::w6::HfdtEntryKind::symlink;
      entry.executable = 0U;
    } else if (mode_sv == "40000") {
      entry.entry_kind = format::w6::HfdtEntryKind::dir;
      entry.executable = 0U;
    } else if (mode_sv == "160000") {
      entry.entry_kind = format::w6::HfdtEntryKind::gitlink;
      entry.executable = 0U;
    } else {
      return IngestResult<std::vector<ParsedGitTreeEntry>>::failure(
          PackIngestErrc::malformed_tree_object, LimitViolationKind::none, pack_offset_for_err);
    }

    const std::size_t name_start = pos;
    while (pos < raw_tree.size() && raw_tree[pos] != 0U) {
      ++pos;
    }
    if (pos >= raw_tree.size()) {
      return IngestResult<std::vector<ParsedGitTreeEntry>>::failure(
          PackIngestErrc::malformed_tree_object, LimitViolationKind::none, pack_offset_for_err);
    }
    const std::span<const Byte> name_span = raw_tree.subspan(name_start, pos - name_start);
    if (!format::w6::is_safe_hfdt_filename(name_span)) {
      return IngestResult<std::vector<ParsedGitTreeEntry>>::failure(
          PackIngestErrc::unsafe_tree_entry_name, LimitViolationKind::none, pack_offset_for_err);
    }
    entry.name.assign(name_span.begin(), name_span.end());
    ++pos;  // consume NUL

    if (pos + oid_len > raw_tree.size()) {
      return IngestResult<std::vector<ParsedGitTreeEntry>>::failure(
          PackIngestErrc::malformed_tree_object, LimitViolationKind::none, pack_offset_for_err);
    }
    entry.child_oid.alg = alg;
    entry.child_oid.raw.assign(raw_tree.begin() + static_cast<std::ptrdiff_t>(pos),
        raw_tree.begin() + static_cast<std::ptrdiff_t>(pos + oid_len));
    pos += oid_len;

    if (!format::w6::is_valid_git_oid(entry.child_oid)) {
      return IngestResult<std::vector<ParsedGitTreeEntry>>::failure(
          PackIngestErrc::malformed_tree_object, LimitViolationKind::none, pack_offset_for_err);
    }

    if (!entries.empty()) {
      const auto& prev = entries.back();
      if (!oid::git_tree_entry_less(prev.name, prev.entry_kind, entry.name, entry.entry_kind)) {
        return IngestResult<std::vector<ParsedGitTreeEntry>>::failure(
            PackIngestErrc::noncanonical_tree_order, LimitViolationKind::none, pack_offset_for_err);
      }
    }
    entries.push_back(std::move(entry));
  }

  return IngestResult<std::vector<ParsedGitTreeEntry>>::success(std::move(entries));
}

[[nodiscard]] Digest256 compute_identity_digest(const oid::GitIdentityLine& id) noexcept {
  platform::crypto::Blake3Hasher h;
  h.update(kIdentityRecordDomain);
  h.update_le64(id.name.size());
  h.update(id.name);
  h.update_le64(id.email.size());
  h.update(id.email);
  return h.finalize();
}

[[nodiscard]] Digest256 compute_shadow_sha256(oid::GitObjectKind kind, const oid::Sha1Digest& sha1) noexcept {
  platform::crypto::Blake3Hasher h;
  h.update(kUnmappedShadowSha256Domain);
  const Byte k = static_cast<Byte>(kind);
  h.update(std::span<const Byte>(&k, 1U));
  h.update(sha1);
  return h.finalize();
}

[[nodiscard]] oid::Sha1Digest compute_shadow_sha1(oid::GitObjectKind kind, const Digest256& sha256) noexcept {
  platform::crypto::Blake3Hasher h;
  h.update(kUnmappedShadowSha1Domain);
  const Byte k = static_cast<Byte>(kind);
  h.update(std::span<const Byte>(&k, 1U));
  h.update(sha256);
  const Digest256 full = h.finalize();
  oid::Sha1Digest out{};
  std::copy_n(full.begin(), 20U, out.begin());
  if (is_all_zero_arr(out)) out[0] = 1U;
  return out;
}

// Topological bottom-up order over directed dependency edges (u depends on v ->
// v appears before u). Returns nullopt if a cycle exists.
[[nodiscard]] std::optional<std::vector<std::size_t>> topological_bottom_up(std::size_t node_count,
    const std::vector<std::vector<std::size_t>>& deps_of) {
  std::vector<std::size_t> indeg(node_count, 0U);
  std::vector<std::vector<std::size_t>> dependents(node_count);
  for (std::size_t u = 0; u != node_count; ++u) {
    for (const std::size_t v : deps_of[u]) {
      dependents[v].push_back(u);
      ++indeg[u];
    }
  }
  std::deque<std::size_t> ready;
  for (std::size_t i = 0; i != node_count; ++i) {
    if (indeg[i] == 0U) ready.push_back(i);
  }
  std::vector<std::size_t> order;
  order.reserve(node_count);
  while (!ready.empty()) {
    const std::size_t v = ready.front();
    ready.pop_front();
    order.push_back(v);
    for (const std::size_t u : dependents[v]) {
      if (--indeg[u] == 0U) ready.push_back(u);
    }
  }
  if (order.size() != node_count) return std::nullopt;
  return order;
}

}  // namespace

std::size_t QuarantinedRepositoryCasStore::RepoAclKeyHash::operator()(const RepoAclKey& k) const noexcept {
  std::size_t h1 = 0;
  std::size_t h2 = 0;
  std::memcpy(&h1, k.principal_id.data(), sizeof(h1));
  std::memcpy(&h2, k.repository_id.data(), sizeof(h2));
  return h1 ^ (h2 << 1U);
}

std::size_t QuarantinedRepositoryCasStore::RepoOidKeyHash::operator()(const RepoOidKey& k) const noexcept {
  std::size_t h1 = 0;
  std::memcpy(&h1, k.repository_id.data(), sizeof(h1));
  return h1 ^ (std::hash<std::string>{}(k.oid_hex) << 1U);
}

void QuarantinedRepositoryCasStore::grant_repository_access(const Digest256& principal_id,
    const platform::ports::AuthorityScope& authority_scope, const Uuid& repository_id, bool can_read,
    bool can_ingest) {
  std::lock_guard<std::mutex> lock(mu_);
  acls_[{principal_id, repository_id}] = {authority_scope, can_read, can_ingest};
}

void QuarantinedRepositoryCasStore::grant_hidden_oid_restriction(const Uuid& repository_id,
    const format::w6::GitOidV21& restricted_oid, const Digest256& allowed_principal) {
  const std::string hex = oid::format_git_oid_hex(restricted_oid);
  if (hex.empty()) return;
  std::lock_guard<std::mutex> lock(mu_);
  restricted_oids_[{repository_id, hex}].insert(allowed_principal);
}

bool QuarantinedRepositoryCasStore::authorize_repository_ingest(const Digest256& principal_id,
    const platform::ports::AuthorityScope& authority_scope, const Uuid& repository_id) const {
  if (is_all_zero_arr(principal_id) || is_all_zero_arr(repository_id) ||
      is_all_zero_arr(authority_scope.authority_scope_id) || authority_scope.authority_epoch == 0ULL) {
    return false;
  }
  std::lock_guard<std::mutex> lock(mu_);
  const auto it = acls_.find({principal_id, repository_id});
  if (it == acls_.end()) return false;
  return it->second.can_ingest && it->second.scope.authority_scope_id == authority_scope.authority_scope_id &&
         it->second.scope.authority_epoch == authority_scope.authority_epoch;
}

ExternalLookupOutcome
QuarantinedRepositoryCasStore::resolve_authorized_external_object(const Digest256& principal_id,
    const Uuid& repository_id, const format::w6::GitOidV21& oid) const {
  const std::string hex = oid::format_git_oid_hex(oid);
  if (hex.empty()) return {ExternalLookupVerdict::not_found, std::nullopt};

  bool exists_in_shared_cas = bindings_.find_by_git_oid(oid).has_value();

  std::lock_guard<std::mutex> lock(mu_);
  const auto acl_it = acls_.find({principal_id, repository_id});
  if (acl_it == acls_.end() || !acl_it->second.can_read) {
    return {ExternalLookupVerdict::unauthorized, std::nullopt};
  }

  const RepoOidKey rkey{repository_id, hex};
  const auto restr_it = restricted_oids_.find(rkey);
  if (restr_it != restricted_oids_.end() && restr_it->second.find(principal_id) == restr_it->second.end()) {
    return {ExternalLookupVerdict::unauthorized, std::nullopt};
  }

  const auto obj_it = repo_objects_.find(rkey);
  if (obj_it != repo_objects_.end()) {
    return {ExternalLookupVerdict::found_authorized, obj_it->second};
  }

  if (exists_in_shared_cas) {
    // Object exists in shared CAS from a DIFFERENT repository: fail closed to
    // prevent cross-repository thin-pack delta base existence/content probing!
    return {ExternalLookupVerdict::unauthorized, std::nullopt};
  }
  return {ExternalLookupVerdict::not_found, std::nullopt};
}

void QuarantinedRepositoryCasStore::put_blob_payload(const Digest256& blob_cid, Bytes payload) {
  std::lock_guard<std::mutex> lock(mu_);
  blobs_[blob_cid] = std::move(payload);
}

std::optional<Bytes> QuarantinedRepositoryCasStore::find_blob_payload(const Digest256& blob_cid) const {
  std::lock_guard<std::mutex> lock(mu_);
  const auto it = blobs_.find(blob_cid);
  return it == blobs_.end() ? std::nullopt : std::make_optional(it->second);
}

std::size_t QuarantinedRepositoryCasStore::blob_count() const noexcept {
  std::lock_guard<std::mutex> lock(mu_);
  return blobs_.size();
}

void QuarantinedRepositoryCasStore::record_authorized_repo_object(const Uuid& repository_id,
    const format::w6::GitOidV21& oid, oid::GitObjectKind kind, const Digest256& native_id, Bytes raw_git_body) {
  const std::string hex = oid::format_git_oid_hex(oid);
  if (hex.empty()) return;
  std::lock_guard<std::mutex> lock(mu_);
  repo_objects_[{repository_id, hex}] = {kind, oid, native_id, std::move(raw_git_body)};
}

bool QuarantinedRepositoryCasStore::repository_owns_oid(
    const Uuid& repository_id, const format::w6::GitOidV21& oid) const {
  const std::string hex = oid::format_git_oid_hex(oid);
  if (hex.empty()) return false;
  std::lock_guard<std::mutex> lock(mu_);
  return repo_objects_.find({repository_id, hex}) != repo_objects_.end();
}

IngestResult<PackIngestReport> QuarantinePackIngestor::ingest_pack(const PackIngestRequest& request,
    QuarantinedRepositoryCasStore& target_store, const PackIngestAuthorizer* custom_authorizer) {
  if (is_all_zero_arr(request.repository_id) || is_all_zero_arr(request.principal_id) ||
      (request.oid_alg != format::w6::GitOidAlg::sha1 && request.oid_alg != format::w6::GitOidAlg::sha256)) {
    return IngestResult<PackIngestReport>::failure(PackIngestErrc::invalid_argument);
  }

  LimitViolationKind limit_cfg_v = LimitViolationKind::none;
  const GitLimitsV21 active_limits = clamp_or_validate_effective_limits(
      admission_.limits(), request.override_limits, limit_cfg_v);
  if (limit_cfg_v != LimitViolationKind::none) {
    return IngestResult<PackIngestReport>::failure(PackIngestErrc::invalid_limits_configuration, limit_cfg_v);
  }

  if (request.pack_bytes.size() > active_limits.max_pack_compressed) {
    return IngestResult<PackIngestReport>::failure(PackIngestErrc::pack_limit_exceeded,
        LimitViolationKind::pack_compressed_bytes);
  }

  LimitViolationKind acquire_v = LimitViolationKind::none;
  auto lease_opt = admission_.try_acquire(request.pack_bytes.size(), &acquire_v);
  if (!lease_opt.has_value()) {
    return IngestResult<PackIngestReport>::failure(PackIngestErrc::pack_limit_exceeded, acquire_v);
  }
  QuarantineLease lease = std::move(*lease_opt);
  if (request.pack_bytes.size() > active_limits.global_quarantine_disk_cap) {
    return IngestResult<PackIngestReport>::failure(PackIngestErrc::pack_limit_exceeded,
        LimitViolationKind::global_quarantine_disk_cap);
  }

  const PackIngestAuthorizer& auth = custom_authorizer != nullptr ? *custom_authorizer : target_store;
  if (!auth.authorize_repository_ingest(request.principal_id, request.authority_scope, request.repository_id)) {
    return IngestResult<PackIngestReport>::failure(PackIngestErrc::unauthorized_repository_access);
  }

  const std::size_t hash_len = (request.oid_alg == format::w6::GitOidAlg::sha1) ? 20U : 32U;
  if (request.pack_bytes.size() < 12U + hash_len) {
    return IngestResult<PackIngestReport>::failure(PackIngestErrc::truncated_pack, LimitViolationKind::none,
        request.pack_bytes.size());
  }

  const Byte* raw = request.pack_bytes.data();
  if (raw[0] != static_cast<Byte>('P') || raw[1] != static_cast<Byte>('A') ||
      raw[2] != static_cast<Byte>('C') || raw[3] != static_cast<Byte>('K')) {
    return IngestResult<PackIngestReport>::failure(
        PackIngestErrc::bad_pack_magic, LimitViolationKind::none, 0U);
  }

  const std::uint32_t pack_ver = read_be32(raw + 4U);
  if (pack_ver != 2U) {
    return IngestResult<PackIngestReport>::failure(
        PackIngestErrc::unsupported_pack_version, LimitViolationKind::none, 4U);
  }

  const std::uint32_t num_objects = read_be32(raw + 8U);
  if (num_objects > active_limits.max_objects_per_push) {
    return IngestResult<PackIngestReport>::failure(PackIngestErrc::pack_limit_exceeded,
        LimitViolationKind::objects_per_push, 8U);
  }

  // Invariant 1 (V22-GRILL-R2-60): Verify trailing pack SHA-1 / SHA-256
  // checksum BEFORE unpacking or interning any object.
  const std::size_t data_end = request.pack_bytes.size() - hash_len;
  const std::span<const Byte> pack_body = request.pack_bytes.first(data_end);
  const std::span<const Byte> pack_trailer = request.pack_bytes.subspan(data_end, hash_len);
  if (request.oid_alg == format::w6::GitOidAlg::sha1) {
    oid::Sha1DcHasher pack_sha1;
    pack_sha1.update(pack_body);
    const auto fin = pack_sha1.finalize();
    if (fin.detection.collision_detected) {
      return IngestResult<PackIngestReport>::failure(
          PackIngestErrc::sha1_collision_detected, LimitViolationKind::none, data_end, fin.detection);
    }
    if (!std::equal(fin.standard_sha1.begin(), fin.standard_sha1.end(), pack_trailer.begin())) {
      return IngestResult<PackIngestReport>::failure(
          PackIngestErrc::bad_pack_checksum, LimitViolationKind::none, data_end);
    }
  } else {
    auto sha256_res = platform::crypto::Sha256Hasher::create();
    if (!sha256_res || !sha256_res.value().update(pack_body)) {
      return IngestResult<PackIngestReport>::failure(PackIngestErrc::internal_promotion_error);
    }
    auto fin = sha256_res.value().finalize();
    if (!fin) {
      return IngestResult<PackIngestReport>::failure(PackIngestErrc::internal_promotion_error);
    }
    if (!std::equal(fin.value().begin(), fin.value().end(), pack_trailer.begin())) {
      return IngestResult<PackIngestReport>::failure(
          PackIngestErrc::bad_pack_checksum, LimitViolationKind::none, data_end);
    }
  }

  struct QuarantineEntry {
    std::size_t pack_offset{0};
    std::uint8_t wire_type{0};
    std::uint64_t declared_inflated_size{0};
    std::size_t ofs_base_index{0};
    format::w6::GitOidV21 ref_base_oid{};
    Bytes inflated_stream{};

    bool resolved{false};
    std::uint32_t delta_depth{0};
    oid::GitObjectKind kind{oid::GitObjectKind::blob};
    Bytes reconstructed{};
    ReconstructedOidTriple oids{};
    std::string oid_hex{};
  };

  std::vector<QuarantineEntry> entries;
  entries.reserve(num_objects);
  std::unordered_map<std::size_t, std::size_t> offset_to_index;
  offset_to_index.reserve(num_objects);

  std::uint64_t total_inflated_bytes = 0ULL;
  std::uint64_t total_reconstructed_bytes = 0ULL;
  std::uint64_t total_delta_work_units = 0ULL;

  std::size_t cursor = 12U;
  for (std::uint32_t idx = 0; idx != num_objects; ++idx) {
    if (cursor >= data_end) {
      return IngestResult<PackIngestReport>::failure(
          PackIngestErrc::truncated_pack, LimitViolationKind::none, cursor);
    }
    QuarantineEntry qe;
    qe.pack_offset = cursor;

    Byte b = pack_body[cursor++];
    qe.wire_type = static_cast<std::uint8_t>((b >> 4U) & 0x07U);
    if (qe.wire_type == 0U || qe.wire_type == 5U || qe.wire_type > 7U) {
      return IngestResult<PackIngestReport>::failure(
          PackIngestErrc::malformed_pack_entry, LimitViolationKind::none, qe.pack_offset);
    }
    qe.declared_inflated_size = static_cast<std::uint64_t>(b & 0x0FU);
    unsigned shift = 4U;
    while ((b & 0x80U) != 0U) {
      if (cursor >= data_end || shift >= 64U || (shift == 60U && (pack_body[cursor] & 0x7FU) > 0x0FU)) {
        return IngestResult<PackIngestReport>::failure(
            PackIngestErrc::malformed_pack_entry, LimitViolationKind::none, qe.pack_offset);
      }
      b = pack_body[cursor++];
      qe.declared_inflated_size |= (static_cast<std::uint64_t>(b & 0x7FU) << shift);
      shift += 7U;
    }

    if (qe.wire_type == kGitPackObjOfsDelta) {
      if (cursor >= data_end) {
        return IngestResult<PackIngestReport>::failure(
            PackIngestErrc::truncated_pack, LimitViolationKind::none, cursor);
      }
      Byte c = pack_body[cursor++];
      std::uint64_t neg_off = static_cast<std::uint64_t>(c & 0x7FU);
      while ((c & 0x80U) != 0U) {
        if (cursor >= data_end || neg_off >= (std::numeric_limits<std::uint64_t>::max() >> 7U) - 1U) {
          return IngestResult<PackIngestReport>::failure(
              PackIngestErrc::malformed_pack_entry, LimitViolationKind::none, qe.pack_offset);
        }
        c = pack_body[cursor++];
        neg_off = ((neg_off + 1ULL) << 7U) | static_cast<std::uint64_t>(c & 0x7FU);
      }
      if (neg_off == 0ULL || neg_off > qe.pack_offset) {
        return IngestResult<PackIngestReport>::failure(
            PackIngestErrc::missing_delta_base, LimitViolationKind::none, qe.pack_offset);
      }
      const std::size_t base_off = qe.pack_offset - static_cast<std::size_t>(neg_off);
      const auto bit = offset_to_index.find(base_off);
      if (bit == offset_to_index.end()) {
        return IngestResult<PackIngestReport>::failure(
            PackIngestErrc::missing_delta_base, LimitViolationKind::none, qe.pack_offset);
      }
      qe.ofs_base_index = bit->second;
    } else if (qe.wire_type == kGitPackObjRefDelta) {
      if (cursor + hash_len > data_end) {
        return IngestResult<PackIngestReport>::failure(
            PackIngestErrc::truncated_pack, LimitViolationKind::none, cursor);
      }
      qe.ref_base_oid.alg = request.oid_alg;
      qe.ref_base_oid.raw.assign(pack_body.begin() + static_cast<std::ptrdiff_t>(cursor),
          pack_body.begin() + static_cast<std::ptrdiff_t>(cursor + hash_len));
      cursor += hash_len;
      if (!format::w6::is_valid_git_oid(qe.ref_base_oid)) {
        return IngestResult<PackIngestReport>::failure(
            PackIngestErrc::malformed_pack_entry, LimitViolationKind::none, qe.pack_offset);
      }
    }

    auto inf = inflate_pack_zlib_entry(pack_body.subspan(cursor, data_end - cursor), qe.pack_offset,
        qe.declared_inflated_size, active_limits.max_pack_inflated, total_inflated_bytes, lease);
    if (!inf) {
      return IngestResult<PackIngestReport>::failure(inf.error().code, inf.error().limit_violation,
          inf.error().pack_byte_offset, inf.error().collision_info);
    }
    if (lease.reserved_bytes() > active_limits.global_quarantine_disk_cap) {
      return IngestResult<PackIngestReport>::failure(PackIngestErrc::pack_limit_exceeded,
          LimitViolationKind::global_quarantine_disk_cap, qe.pack_offset);
    }

    cursor += inf.value().compressed_consumed;
    qe.inflated_stream = std::move(inf.value().inflated);
    offset_to_index.emplace(qe.pack_offset, entries.size());
    entries.push_back(std::move(qe));
  }

  if (cursor != data_end) {
    return IngestResult<PackIngestReport>::failure(PackIngestErrc::trailing_bytes_before_checksum,
        LimitViolationKind::none, cursor);
  }

  // Invariant 2 (V22-GRILL-R2-60): Reconstruct canonical Git OIDs from
  // (type, size, reconstructed_bytes) + resolve delta chains under depth & work
  // limits + authorized thin-pack base checks.
  std::unordered_map<std::string, std::size_t> quarantine_oid_to_idx;
  quarantine_oid_to_idx.reserve(num_objects);
  std::size_t unresolved_count = 0;
  std::uint32_t delta_objects_resolved = 0;
  std::uint32_t external_thin_bases_resolved = 0;
  std::uint32_t max_observed_delta_depth = 0;

  const auto finalize_resolved_entry = [&](std::size_t idx) -> std::optional<PackIngestError> {
    auto& e = entries[idx];
    auto oid_res = reconstruct_canonical_oids(e.kind, request.oid_alg, e.reconstructed, e.pack_offset);
    if (!oid_res) return oid_res.error();
    e.oids = std::move(oid_res.value());
    e.oid_hex = oid::format_git_oid_hex(e.oids.pack_oid);
    e.resolved = true;

    const auto existing_q = quarantine_oid_to_idx.find(e.oid_hex);
    if (existing_q != quarantine_oid_to_idx.end()) {
      const auto& prev = entries[existing_q->second];
      if (prev.kind != e.kind || prev.reconstructed != e.reconstructed) {
        return PackIngestError{PackIngestErrc::oid_payload_collision,
                               LimitViolationKind::none, e.pack_offset, {}};
      }
    } else {
      quarantine_oid_to_idx.emplace(e.oid_hex, idx);
    }

    if (const auto cas_bnd = target_store.bindings().find_by_git_oid(e.oids.pack_oid); cas_bnd.has_value()) {
      if (cas_bnd->object_kind != e.kind || cas_bnd->logical_bytes != e.reconstructed.size()) {
        return PackIngestError{PackIngestErrc::oid_payload_collision,
                               LimitViolationKind::none, e.pack_offset, {}};
      }
      if (e.kind == oid::GitObjectKind::blob && e.oids.blob_binding && cas_bnd->exact_payload_digest !=
              e.oids.blob_binding->exact_payload_digest) {
        return PackIngestError{PackIngestErrc::oid_payload_collision,
                               LimitViolationKind::none, e.pack_offset, {}};
      }
    }
    return std::nullopt;
  };

  for (std::size_t i = 0; i != entries.size(); ++i) {
    auto& e = entries[i];
    const auto base_kind = pack_wire_type_to_git_kind(e.wire_type);
    if (!base_kind.has_value()) {
      ++unresolved_count;
      continue;
    }
    std::uint64_t next_rec = 0;
    if (add_u64_overflow(total_reconstructed_bytes, e.inflated_stream.size(), next_rec) ||
        next_rec > active_limits.max_pack_reconstructed) {
      return IngestResult<PackIngestReport>::failure(PackIngestErrc::pack_limit_exceeded,
          LimitViolationKind::pack_reconstructed_bytes, e.pack_offset);
    }
    total_reconstructed_bytes = next_rec;
    e.kind = *base_kind;
    e.delta_depth = 0U;
    e.reconstructed = std::move(e.inflated_stream);
    if (const auto err = finalize_resolved_entry(i); err.has_value()) {
      return IngestResult<PackIngestReport>::failure(err->code, err->limit_violation, err->pack_byte_offset,
          err->collision_info);
    }
  }

  std::unordered_map<std::string, ExternalBaseObject> external_object_cache;
  const auto lookup_external = [&](const format::w6::GitOidV21& ext_oid)
      -> ExternalLookupOutcome {
    const std::string hex = oid::format_git_oid_hex(ext_oid);
    if (const auto it = external_object_cache.find(hex); it != external_object_cache.end()) {
      return {ExternalLookupVerdict::found_authorized, it->second};
    }
    auto res = auth.resolve_authorized_external_object(request.principal_id, request.repository_id, ext_oid);
    if (res.verdict == ExternalLookupVerdict::found_authorized && res.object.has_value()) {
      external_object_cache.emplace(hex, *res.object);
    }
    return res;
  };

  while (unresolved_count > 0U) {
    bool progress = false;

    for (std::size_t i = 0; i != entries.size(); ++i) {
      auto& e = entries[i];
      if (e.resolved) continue;

      const Byte* base_ptr = nullptr;
      std::size_t base_len = 0;
      oid::GitObjectKind base_kind = oid::GitObjectKind::blob;
      std::uint32_t next_depth = 1U;

      if (e.wire_type == kGitPackObjOfsDelta) {
        const auto& base_e = entries[e.ofs_base_index];
        if (!base_e.resolved) continue;
        base_ptr = base_e.reconstructed.data();
        base_len = base_e.reconstructed.size();
        base_kind = base_e.kind;
        next_depth = base_e.delta_depth + 1U;
      } else {
        const std::string base_hex = oid::format_git_oid_hex(e.ref_base_oid);
        const auto qit = quarantine_oid_to_idx.find(base_hex);
        if (qit == quarantine_oid_to_idx.end()) continue;
        const auto& base_e = entries[qit->second];
        base_ptr = base_e.reconstructed.data();
        base_len = base_e.reconstructed.size();
        base_kind = base_e.kind;
        next_depth = base_e.delta_depth + 1U;
      }

      if (next_depth > active_limits.max_delta_depth) {
        return IngestResult<PackIngestReport>::failure(PackIngestErrc::pack_limit_exceeded,
            LimitViolationKind::delta_depth, e.pack_offset);
      }

      auto applied = apply_git_delta_bounded(std::span<const Byte>(base_ptr, base_len), e.inflated_stream,
          e.pack_offset, active_limits.max_pack_reconstructed,
          active_limits.max_delta_work_units, total_reconstructed_bytes, total_delta_work_units, lease);
      if (!applied) {
        return IngestResult<PackIngestReport>::failure(applied.error().code, applied.error().limit_violation,
            applied.error().pack_byte_offset);
      }
      if (lease.reserved_bytes() > active_limits.global_quarantine_disk_cap) {
        return IngestResult<PackIngestReport>::failure(PackIngestErrc::pack_limit_exceeded,
            LimitViolationKind::global_quarantine_disk_cap, e.pack_offset);
      }

      e.inflated_stream = Bytes{};
      e.kind = base_kind;
      e.delta_depth = next_depth;
      e.reconstructed = std::move(applied.value());
      if (const auto err = finalize_resolved_entry(i); err.has_value()) {
        return IngestResult<PackIngestReport>::failure(err->code, err->limit_violation, err->pack_byte_offset,
            err->collision_info);
      }
      max_observed_delta_depth = std::max(max_observed_delta_depth, e.delta_depth);
      ++delta_objects_resolved;
      --unresolved_count;
      progress = true;
    }

    if (progress || unresolved_count == 0U) continue;

    // Attempt external authorized thin-pack base resolution for REF_DELTA.
    std::optional<PackIngestError> deferred_external_err;
    for (std::size_t i = 0; i != entries.size(); ++i) {
      auto& e = entries[i];
      if (e.resolved || e.wire_type != kGitPackObjRefDelta) continue;

      if (!request.allow_thin_pack) {
        return IngestResult<PackIngestReport>::failure(
            PackIngestErrc::thin_pack_not_allowed, LimitViolationKind::none, e.pack_offset);
      }

      const auto ext = lookup_external(e.ref_base_oid);
      if (ext.verdict == ExternalLookupVerdict::unauthorized) {
        return IngestResult<PackIngestReport>::failure(PackIngestErrc::unauthorized_thin_pack_base,
            LimitViolationKind::none, e.pack_offset);
      }
      if (ext.verdict != ExternalLookupVerdict::found_authorized || !ext.object.has_value()) {
        if (!deferred_external_err.has_value()) {
          deferred_external_err = PackIngestError{
              PackIngestErrc::missing_delta_base, LimitViolationKind::none, e.pack_offset, {}};
        }
        continue;
      }

      if (1U > active_limits.max_delta_depth) {
        return IngestResult<PackIngestReport>::failure(PackIngestErrc::pack_limit_exceeded,
            LimitViolationKind::delta_depth, e.pack_offset);
      }

      auto applied = apply_git_delta_bounded(ext.object->raw_git_body, e.inflated_stream, e.pack_offset,
          active_limits.max_pack_reconstructed, active_limits.max_delta_work_units, total_reconstructed_bytes,
          total_delta_work_units, lease);
      if (!applied) {
        return IngestResult<PackIngestReport>::failure(applied.error().code, applied.error().limit_violation,
            applied.error().pack_byte_offset);
      }
      if (lease.reserved_bytes() > active_limits.global_quarantine_disk_cap) {
        return IngestResult<PackIngestReport>::failure(PackIngestErrc::pack_limit_exceeded,
            LimitViolationKind::global_quarantine_disk_cap, e.pack_offset);
      }

      e.inflated_stream = Bytes{};
      e.kind = ext.object->kind;
      e.delta_depth = 1U;
      e.reconstructed = std::move(applied.value());
      if (const auto err = finalize_resolved_entry(i); err.has_value()) {
        return IngestResult<PackIngestReport>::failure(err->code, err->limit_violation, err->pack_byte_offset,
            err->collision_info);
      }
      max_observed_delta_depth = std::max(max_observed_delta_depth, 1U);
      ++delta_objects_resolved;
      ++external_thin_bases_resolved;
      --unresolved_count;
      progress = true;
    }

    if (!progress) {
      if (deferred_external_err.has_value()) {
        return IngestResult<PackIngestReport>::failure(deferred_external_err->code, LimitViolationKind::none,
            deferred_external_err->pack_byte_offset);
      }
      return IngestResult<PackIngestReport>::failure(PackIngestErrc::delta_cycle_detected);
    }
  }

  // Deduplicated unique quarantined objects by OID for closure & promotion.
  std::vector<std::size_t> unique_entry_indices;
  unique_entry_indices.reserve(quarantine_oid_to_idx.size());
  for (std::size_t i = 0; i != entries.size(); ++i) {
    if (quarantine_oid_to_idx[entries[i].oid_hex] == i) {
      unique_entry_indices.push_back(i);
    }
  }

  // Helper resolving any closure reference OID in (quarantine U authorized repo).
  struct ResolvedRefKind {
    oid::GitObjectKind kind{oid::GitObjectKind::blob};
    bool in_quarantine{false};
    std::size_t quarantine_entry_idx{0};
    Digest256 external_native_id{};
  };

  const auto resolve_closure_oid = [&](const format::w6::GitOidV21& ref_oid, std::size_t err_offset)
      -> IngestResult<ResolvedRefKind> {
    const std::string hex = oid::format_git_oid_hex(ref_oid);
    if (const auto qit = quarantine_oid_to_idx.find(hex); qit != quarantine_oid_to_idx.end()) {
      return IngestResult<ResolvedRefKind>::success({entries[qit->second].kind, true, qit->second, {}});
    }
    const auto ext = lookup_external(ref_oid);
    if (ext.verdict == ExternalLookupVerdict::unauthorized) {
      return IngestResult<ResolvedRefKind>::failure(
          PackIngestErrc::unauthorized_thin_pack_base, LimitViolationKind::none, err_offset);
    }
    if (ext.verdict != ExternalLookupVerdict::found_authorized || !ext.object.has_value()) {
      return IngestResult<ResolvedRefKind>::failure(
          PackIngestErrc::missing_closure_object, LimitViolationKind::none, err_offset);
    }
    return IngestResult<ResolvedRefKind>::success({ext.object->kind, false, 0U, ext.object->native_id});
  };

  // Invariant 3 (V22-GRILL-R2-60): Complete transitive object-closure,
  // type-compatibility, cycle detection, and expected target verification
  // BEFORE any target store mutation!
  std::vector<std::size_t> blob_entries;
  std::vector<std::size_t> tree_entries;
  std::vector<std::size_t> commit_entries;
  std::vector<std::size_t> tag_entries;
  for (const std::size_t idx : unique_entry_indices) {
    switch (entries[idx].kind) {
      case oid::GitObjectKind::blob:
        blob_entries.push_back(idx);
        break;
      case oid::GitObjectKind::tree:
        tree_entries.push_back(idx);
        break;
      case oid::GitObjectKind::commit:
        commit_entries.push_back(idx);
        break;
      case oid::GitObjectKind::tag:
        tag_entries.push_back(idx);
        break;
    }
  }

  std::unordered_map<std::size_t, std::size_t> tree_entry_to_local;
  for (std::size_t ti = 0; ti != tree_entries.size(); ++ti) {
    tree_entry_to_local.emplace(tree_entries[ti], ti);
  }
  std::vector<std::vector<ParsedGitTreeEntry>> parsed_trees(tree_entries.size());
  std::vector<std::vector<std::size_t>> tree_deps(tree_entries.size());
  std::vector<format::w6::GitOidV21> external_gitlink_oids;

  for (std::size_t ti = 0; ti != tree_entries.size(); ++ti) {
    const auto& te = entries[tree_entries[ti]];
    auto pt = parse_canonical_git_tree(request.oid_alg, te.reconstructed, te.pack_offset);
    if (!pt) {
      return IngestResult<PackIngestReport>::failure(pt.error().code, LimitViolationKind::none,
          pt.error().pack_byte_offset);
    }
    for (const auto& item : pt.value()) {
      if (item.entry_kind == format::w6::HfdtEntryKind::gitlink) {
        // Gitlinks (160000) are typed external terminal references: NEVER
        // dereferenced into quarantine or local CAS.
        external_gitlink_oids.push_back(item.child_oid);
        continue;
      }
      auto target_ref = resolve_closure_oid(item.child_oid, te.pack_offset);
      if (!target_ref) {
        return IngestResult<PackIngestReport>::failure(target_ref.error().code, LimitViolationKind::none,
            target_ref.error().pack_byte_offset);
      }
      const oid::GitObjectKind expected_child_kind = (item.entry_kind == format::w6::HfdtEntryKind::dir)
              ? oid::GitObjectKind::tree
              : oid::GitObjectKind::blob;
      if (target_ref.value().kind != expected_child_kind) {
        return IngestResult<PackIngestReport>::failure(
            PackIngestErrc::closure_type_mismatch, LimitViolationKind::none, te.pack_offset);
      }
      if (item.entry_kind == format::w6::HfdtEntryKind::dir && target_ref.value().in_quarantine) {
        tree_deps[ti].push_back(tree_entry_to_local.at(target_ref.value().quarantine_entry_idx));
      }
    }
    parsed_trees[ti] = std::move(pt.value());
  }

  const auto tree_topo = topological_bottom_up(tree_entries.size(), tree_deps);
  if (!tree_topo.has_value()) {
    return IngestResult<PackIngestReport>::failure(PackIngestErrc::object_graph_cycle);
  }

  std::unordered_map<std::size_t, std::size_t> commit_entry_to_local;
  for (std::size_t ci = 0; ci != commit_entries.size(); ++ci) {
    commit_entry_to_local.emplace(commit_entries[ci], ci);
  }
  std::vector<oid::GitCommitSpec> parsed_commits(commit_entries.size());
  std::vector<std::vector<std::size_t>> commit_deps(commit_entries.size());

  for (std::size_t ci = 0; ci != commit_entries.size(); ++ci) {
    const auto& ce = entries[commit_entries[ci]];
    auto pc = oid::parse_git_commit_body(request.oid_alg, ce.reconstructed);
    if (!pc || pc.value().parent_oids.size() > format::w6::kMaxHfcmParents) {
      return IngestResult<PackIngestReport>::failure(
          PackIngestErrc::malformed_commit_object, LimitViolationKind::none, ce.pack_offset);
    }
    auto tree_ref = resolve_closure_oid(pc.value().tree_oid, ce.pack_offset);
    if (!tree_ref) {
      return IngestResult<PackIngestReport>::failure(tree_ref.error().code, LimitViolationKind::none,
          tree_ref.error().pack_byte_offset);
    }
    if (tree_ref.value().kind != oid::GitObjectKind::tree) {
      return IngestResult<PackIngestReport>::failure(
          PackIngestErrc::closure_type_mismatch, LimitViolationKind::none, ce.pack_offset);
    }

    for (std::size_t pi = 0; pi != pc.value().parent_oids.size(); ++pi) {
      const auto& p_oid = pc.value().parent_oids[pi];
      for (std::size_t pj = 0; pj != pi; ++pj) {
        if (pc.value().parent_oids[pj] == p_oid) {
          return IngestResult<PackIngestReport>::failure(
              PackIngestErrc::malformed_commit_object, LimitViolationKind::none, ce.pack_offset);
        }
      }
      auto parent_ref = resolve_closure_oid(p_oid, ce.pack_offset);
      if (!parent_ref) {
        return IngestResult<PackIngestReport>::failure(parent_ref.error().code, LimitViolationKind::none,
            parent_ref.error().pack_byte_offset);
      }
      if (parent_ref.value().kind != oid::GitObjectKind::commit) {
        return IngestResult<PackIngestReport>::failure(
            PackIngestErrc::closure_type_mismatch, LimitViolationKind::none, ce.pack_offset);
      }
      if (parent_ref.value().in_quarantine) {
        commit_deps[ci].push_back(commit_entry_to_local.at(parent_ref.value().quarantine_entry_idx));
      }
    }
    parsed_commits[ci] = std::move(pc.value());
  }

  const auto commit_topo = topological_bottom_up(commit_entries.size(), commit_deps);
  if (!commit_topo.has_value()) {
    return IngestResult<PackIngestReport>::failure(PackIngestErrc::object_graph_cycle);
  }

  std::unordered_map<std::size_t, std::size_t> tag_entry_to_local;
  for (std::size_t gi = 0; gi != tag_entries.size(); ++gi) {
    tag_entry_to_local.emplace(tag_entries[gi], gi);
  }
  std::vector<oid::GitTagSpec> parsed_tags(tag_entries.size());
  std::vector<std::vector<std::size_t>> tag_deps(tag_entries.size());

  for (std::size_t gi = 0; gi != tag_entries.size(); ++gi) {
    const auto& ge = entries[tag_entries[gi]];
    auto pg = oid::parse_git_tag_body(request.oid_alg, ge.reconstructed);
    if (!pg) {
      return IngestResult<PackIngestReport>::failure(
          PackIngestErrc::malformed_tag_object, LimitViolationKind::none, ge.pack_offset);
    }
    auto target_ref = resolve_closure_oid(pg.value().target_oid, ge.pack_offset);
    if (!target_ref) {
      return IngestResult<PackIngestReport>::failure(target_ref.error().code, LimitViolationKind::none,
          target_ref.error().pack_byte_offset);
    }
    if (target_ref.value().kind != pg.value().target_kind) {
      return IngestResult<PackIngestReport>::failure(
          PackIngestErrc::closure_type_mismatch, LimitViolationKind::none, ge.pack_offset);
    }
    if (pg.value().target_kind == oid::GitObjectKind::tag && target_ref.value().in_quarantine) {
      tag_deps[gi].push_back(tag_entry_to_local.at(target_ref.value().quarantine_entry_idx));
    }
    parsed_tags[gi] = std::move(pg.value());
  }

  const auto tag_topo = topological_bottom_up(tag_entries.size(), tag_deps);
  if (!tag_topo.has_value()) {
    return IngestResult<PackIngestReport>::failure(PackIngestErrc::object_graph_cycle);
  }

  // Verify advertised / expected ref target OIDs & types.
  for (const auto& exp : request.expected_targets) {
    if (!format::w6::is_valid_git_oid(exp.expected_oid) || exp.expected_oid.alg != request.oid_alg) {
      return IngestResult<PackIngestReport>::failure(PackIngestErrc::invalid_argument);
    }
    auto resolved = resolve_closure_oid(exp.expected_oid, 0U);
    if (!resolved) {
      if (resolved.error().code == PackIngestErrc::unauthorized_thin_pack_base) {
        return IngestResult<PackIngestReport>::failure(PackIngestErrc::unauthorized_thin_pack_base);
      }
      return IngestResult<PackIngestReport>::failure(PackIngestErrc::expected_target_missing);
    }
    if (exp.expected_kind.has_value() && resolved.value().kind != *exp.expected_kind) {
      return IngestResult<PackIngestReport>::failure(PackIngestErrc::expected_target_type_mismatch);
    }
  }

  // Pre-stage ALL native HFDT nodes, HFCM commits, PreservedGitEnvelopes, and
  // GitObjectBindingV2 records inside quarantine-local staging stores BEFORE
  // mutating target_store, guaranteeing 0 published objects on any error!
  tree::HfdtTreeStore staged_trees;
  oid::SignedGitEnvelopeStore staged_envelopes;
  oid::GitObjectBindingTable staged_bindings;

  std::unordered_map<std::string, oid::GitObjectBindingV2>
      staged_binding_by_hex;
  staged_binding_by_hex.reserve(unique_entry_indices.size());

  const auto find_any_binding = [&](const format::w6::GitOidV21& oid)
      -> std::optional<oid::GitObjectBindingV2> {
    if (const auto s = staged_bindings.find_by_git_oid(oid); s.has_value()) {
      return s;
    }
    return target_store.bindings().find_by_git_oid(oid);
  };

  const auto verify_compatible_with_target_cas = [&](const oid::GitObjectBindingV2& bnd, std::size_t err_off)
      -> std::optional<PackIngestError> {
    if (const auto ex1 = target_store.bindings().find_by_sha1(bnd.sha1_oid); ex1.has_value()) {
      if (ex1->object_kind != bnd.object_kind || ex1->native_id != bnd.native_id ||
          ex1->exact_payload_digest != bnd.exact_payload_digest || ex1->logical_bytes != bnd.logical_bytes) {
        return PackIngestError{PackIngestErrc::oid_payload_collision, LimitViolationKind::none, err_off, {}};
      }
    }
    if (const auto ex2 = target_store.bindings().find_by_sha256(bnd.sha256_oid); ex2.has_value()) {
      if (ex2->object_kind != bnd.object_kind || ex2->native_id != bnd.native_id ||
          ex2->exact_payload_digest != bnd.exact_payload_digest || ex2->logical_bytes != bnd.logical_bytes) {
        return PackIngestError{PackIngestErrc::oid_payload_collision, LimitViolationKind::none, err_off, {}};
      }
    }
    return std::nullopt;
  };

  // 1. Stage blobs
  for (const std::size_t idx : blob_entries) {
    const auto& be = entries[idx];
    const auto& bnd = *be.oids.blob_binding;
    if (const auto cerr = verify_compatible_with_target_cas(bnd, be.pack_offset); cerr.has_value()) {
      return IngestResult<PackIngestReport>::failure(cerr->code, cerr->limit_violation, cerr->pack_byte_offset);
    }
    auto reg = staged_bindings.register_binding(bnd);
    if (!reg) {
      return IngestResult<PackIngestReport>::failure(
          PackIngestErrc::oid_payload_collision, LimitViolationKind::none, be.pack_offset);
    }
    staged_binding_by_hex.emplace(be.oid_hex, bnd);
  }

  // 2. Stage trees bottom-up into HFDT v2.1
  std::vector<Digest256> staged_tree_hfdt_ids(tree_entries.size());
  for (const std::size_t local_ti : *tree_topo) {
    const std::size_t entry_idx = tree_entries[local_ti];
    const auto& te = entries[entry_idx];

    Digest256 dir_root = staged_trees.empty_tree_id();
    Bytes alt_body;
    bool alt_mapped_exact = true;

    for (const auto& item : parsed_trees[local_ti]) {
      tree::HfdtEntrySpec spec;
      spec.name = item.name;
      spec.entry_kind = item.entry_kind;
      spec.executable = item.executable;

      if (item.entry_kind == format::w6::HfdtEntryKind::gitlink) {
        spec.target_gitlink = item.child_oid;
        const format::w6::GitOidAlg alt_alg = (request.oid_alg == format::w6::GitOidAlg::sha1)
                ? format::w6::GitOidAlg::sha256
                : format::w6::GitOidAlg::sha1;
        std::optional<format::w6::GitOidV21> translated;
        if (request.gitlink_map != nullptr) {
          translated = request.gitlink_map->translate(item.child_oid, alt_alg);
        }
        if (translated.has_value()) {
          const std::string_view m = oid::git_wire_mode_for_entry(item.entry_kind, item.executable);
          alt_body.insert(alt_body.end(), reinterpret_cast<const Byte*>(m.data()),
                          reinterpret_cast<const Byte*>(m.data()) + m.size());
          alt_body.push_back(static_cast<Byte>(' '));
          alt_body.insert(alt_body.end(), item.name.begin(), item.name.end());
          alt_body.push_back(0U);
          alt_body.insert(alt_body.end(), translated->raw.begin(), translated->raw.end());
        } else {
          alt_mapped_exact = false;
        }
      } else {
        const auto child_bnd = find_any_binding(item.child_oid);
        if (!child_bnd.has_value()) {
          return IngestResult<PackIngestReport>::failure(PackIngestErrc::internal_promotion_error,
              LimitViolationKind::none, te.pack_offset);
        }
        spec.target_digest = child_bnd->native_id;
        if (alt_mapped_exact) {
          const std::string_view m = oid::git_wire_mode_for_entry(item.entry_kind, item.executable);
          alt_body.insert(alt_body.end(), reinterpret_cast<const Byte*>(m.data()),
                          reinterpret_cast<const Byte*>(m.data()) + m.size());
          alt_body.push_back(static_cast<Byte>(' '));
          alt_body.insert(alt_body.end(), item.name.begin(), item.name.end());
          alt_body.push_back(0U);
          if (request.oid_alg == format::w6::GitOidAlg::sha1) {
            alt_body.insert(alt_body.end(), child_bnd->sha256_oid.begin(), child_bnd->sha256_oid.end());
          } else {
            alt_body.insert(alt_body.end(), child_bnd->sha1_oid.begin(), child_bnd->sha1_oid.end());
          }
        }
      }

      auto next_dir = staged_trees.upsert_entry(dir_root, spec);
      if (!next_dir) {
        return IngestResult<PackIngestReport>::failure(
            PackIngestErrc::malformed_tree_object, LimitViolationKind::none, te.pack_offset);
      }
      dir_root = next_dir.value();
    }

    staged_tree_hfdt_ids[local_ti] = dir_root;

    oid::GitObjectBindingV2 tbnd;
    tbnd.object_kind = oid::GitObjectKind::tree;
    tbnd.native_id = dir_root;
    tbnd.logical_bytes = te.reconstructed.size();
    tbnd.object_generation = 1ULL;

    if (request.oid_alg == format::w6::GitOidAlg::sha1) {
      tbnd.sha1_oid = te.oids.raw_sha1;
      if (alt_mapped_exact) {
        auto s256 = oid::compute_git_sha256_object_oid(oid::GitObjectKind::tree, alt_body);
        if (!s256) {
          return IngestResult<PackIngestReport>::failure(PackIngestErrc::internal_promotion_error);
        }
        tbnd.sha256_oid = s256.value();
        tbnd.exact_payload_digest = oid::compute_exact_git_wire_digest(
            oid::GitObjectKind::tree, te.reconstructed, alt_body);
      } else {
        tbnd.sha256_oid = compute_shadow_sha256(oid::GitObjectKind::tree, tbnd.sha1_oid);
        tbnd.exact_payload_digest = oid::compute_exact_git_wire_digest(
            oid::GitObjectKind::tree, te.reconstructed, {});
      }
    } else {
      tbnd.sha256_oid = te.oids.raw_sha256;
      if (alt_mapped_exact) {
        auto s1 = oid::compute_git_sha1_object_oid(oid::GitObjectKind::tree, alt_body);
        if (!s1) {
          if (s1.error().code == oid::GitOidErrc::sha1_collision_detected) {
            return IngestResult<PackIngestReport>::failure(PackIngestErrc::sha1_collision_detected,
                LimitViolationKind::none, te.pack_offset, s1.error().collision_info);
          }
          return IngestResult<PackIngestReport>::failure(PackIngestErrc::internal_promotion_error);
        }
        tbnd.sha1_oid = s1.value();
        tbnd.exact_payload_digest = oid::compute_exact_git_wire_digest(
            oid::GitObjectKind::tree, alt_body, te.reconstructed);
      } else {
        tbnd.sha1_oid = compute_shadow_sha1(oid::GitObjectKind::tree, tbnd.sha256_oid);
        tbnd.exact_payload_digest = oid::compute_exact_git_wire_digest(
            oid::GitObjectKind::tree, {}, te.reconstructed);
      }
    }

    if (const auto cerr = verify_compatible_with_target_cas(tbnd, te.pack_offset); cerr.has_value()) {
      return IngestResult<PackIngestReport>::failure(cerr->code, cerr->limit_violation, cerr->pack_byte_offset);
    }
    if (!staged_bindings.find_by_sha1(tbnd.sha1_oid).has_value()) {
      auto reg = staged_bindings.register_binding(tbnd);
      if (!reg) {
        return IngestResult<PackIngestReport>::failure(
            PackIngestErrc::oid_payload_collision, LimitViolationKind::none, te.pack_offset);
      }
    }
    staged_binding_by_hex.emplace(te.oid_hex, tbnd);
  }

  // 3. Stage commits bottom-up into SignedGitEnvelopeStore + HFCM v2.1
  struct StagedCommitBundle {
    std::size_t entry_idx{0};
    oid::PreservedGitEnvelope envelope{};
    format::w6::CommitRecordV21 hfcm_record{};
    Digest256 hfcm_commit_id{};
    oid::GitObjectBindingV2 binding{};
  };
  std::vector<StagedCommitBundle> staged_commits;
  staged_commits.reserve(commit_entries.size());

  for (const std::size_t local_ci : *commit_topo) {
    const std::size_t entry_idx = commit_entries[local_ci];
    const auto& ce = entries[entry_idx];
    const auto& spec = parsed_commits[local_ci];

    auto env_res = staged_envelopes.ingest_raw_commit(request.oid_alg, ce.reconstructed);
    if (!env_res) {
      return IngestResult<PackIngestReport>::failure(
          PackIngestErrc::malformed_commit_object, LimitViolationKind::none, ce.pack_offset);
    }

    const auto tree_bnd = find_any_binding(spec.tree_oid);
    if (!tree_bnd.has_value()) {
      return IngestResult<PackIngestReport>::failure(
          PackIngestErrc::internal_promotion_error, LimitViolationKind::none, ce.pack_offset);
    }

    format::w6::CommitRecordV21 hfcm;
    hfcm.repository_id = request.repository_id;
    hfcm.tree_root = tree_bnd->native_id;
    hfcm.parents.reserve(spec.parent_oids.size());
    for (const auto& p_oid : spec.parent_oids) {
      const auto p_bnd = find_any_binding(p_oid);
      if (!p_bnd.has_value()) {
        return IngestResult<PackIngestReport>::failure(
            PackIngestErrc::internal_promotion_error, LimitViolationKind::none, ce.pack_offset);
      }
      hfcm.parents.push_back(p_bnd->native_id);
    }
    // Deduplicate only if two distinct Git parent commits mapped to identical
    // HFCM payload (not possible with imported_git_envelope set, but validate).
    hfcm.scope_kind = format::w6::HfcmScopeKind::repository;
    hfcm.author_record = compute_identity_digest(spec.author);
    hfcm.committer_record = compute_identity_digest(spec.committer);
    hfcm.authored_s = spec.author.timestamp_s;
    hfcm.authored_off_m = spec.author.tz_offset_minutes;
    hfcm.committed_s = spec.committer.timestamp_s;
    hfcm.committed_off_m = spec.committer.tz_offset_minutes;
    hfcm.message_object = format::w6::compute_blob_cid_v2(spec.message);
    hfcm.imported_git_envelope = env_res.value().envelope_digest;

    auto commit_id_res = format::w6::compute_hfcm_commit_id_v21(hfcm);
    if (!commit_id_res) {
      return IngestResult<PackIngestReport>::failure(
          PackIngestErrc::malformed_commit_object, LimitViolationKind::none, ce.pack_offset);
    }

    // Translate commit envelope to alternate algorithm via merged view
    oid::GitCommitSpec alt_spec = spec;
    const format::w6::GitOidAlg alt_alg = (request.oid_alg == format::w6::GitOidAlg::sha1)
            ? format::w6::GitOidAlg::sha256
            : format::w6::GitOidAlg::sha1;
    alt_spec.tree_oid = tree_bnd->oid_for(alt_alg);
    alt_spec.parent_oids.clear();
    for (const auto& p_oid : spec.parent_oids) {
      alt_spec.parent_oids.push_back(find_any_binding(p_oid)->oid_for(alt_alg));
    }
    alt_spec.extra_headers.erase(std::remove_if(alt_spec.extra_headers.begin(), alt_spec.extra_headers.end(),
                       [](const auto& kv) {
                         return kv.first == "gpgsig" ||
                                kv.first == "gpgsig-sha256";
                       }), alt_spec.extra_headers.end());
    auto alt_body = oid::serialize_git_commit_body(alt_spec);
    if (!alt_body) {
      return IngestResult<PackIngestReport>::failure(
          PackIngestErrc::malformed_commit_object, LimitViolationKind::none, ce.pack_offset);
    }

    oid::GitObjectBindingV2 cbnd;
    cbnd.object_kind = oid::GitObjectKind::commit;
    cbnd.native_id = commit_id_res.value();
    cbnd.logical_bytes = ce.reconstructed.size();
    cbnd.object_generation = 1ULL;

    platform::crypto::Blake3Hasher exact_h;
    exact_h.update(kCommitExactDigestDomain);
    exact_h.update(env_res.value().envelope_digest);
    cbnd.exact_payload_digest = exact_h.finalize();

    if (request.oid_alg == format::w6::GitOidAlg::sha1) {
      cbnd.sha1_oid = ce.oids.raw_sha1;
      auto s256 = oid::compute_git_sha256_object_oid(oid::GitObjectKind::commit, alt_body.value());
      if (!s256) {
        return IngestResult<PackIngestReport>::failure(PackIngestErrc::internal_promotion_error);
      }
      cbnd.sha256_oid = s256.value();
    } else {
      cbnd.sha256_oid = ce.oids.raw_sha256;
      auto s1 = oid::compute_git_sha1_object_oid(oid::GitObjectKind::commit, alt_body.value());
      if (!s1) {
        if (s1.error().code == oid::GitOidErrc::sha1_collision_detected) {
          return IngestResult<PackIngestReport>::failure(
              PackIngestErrc::sha1_collision_detected, LimitViolationKind::none,
              ce.pack_offset, s1.error().collision_info);
        }
        return IngestResult<PackIngestReport>::failure(PackIngestErrc::internal_promotion_error);
      }
      cbnd.sha1_oid = s1.value();
    }

    if (const auto cerr = verify_compatible_with_target_cas(cbnd, ce.pack_offset); cerr.has_value()) {
      return IngestResult<PackIngestReport>::failure(cerr->code, cerr->limit_violation, cerr->pack_byte_offset);
    }
    auto reg = staged_bindings.register_binding(cbnd);
    if (!reg) {
      return IngestResult<PackIngestReport>::failure(
          PackIngestErrc::oid_payload_collision, LimitViolationKind::none, ce.pack_offset);
    }
    staged_binding_by_hex.emplace(ce.oid_hex, cbnd);
    staged_commits.push_back({entry_idx, std::move(env_res.value()),
                              std::move(hfcm), commit_id_res.value(), cbnd});
  }

  // 4. Stage tags bottom-up into SignedGitEnvelopeStore
  struct StagedTagBundle {
    std::size_t entry_idx{0};
    oid::PreservedGitEnvelope envelope{};
    oid::GitObjectBindingV2 binding{};
  };
  std::vector<StagedTagBundle> staged_tags;
  staged_tags.reserve(tag_entries.size());

  for (const std::size_t local_gi : *tag_topo) {
    const std::size_t entry_idx = tag_entries[local_gi];
    const auto& ge = entries[entry_idx];
    const auto& spec = parsed_tags[local_gi];

    auto env_res = staged_envelopes.ingest_raw_tag(request.oid_alg, ge.reconstructed);
    if (!env_res) {
      return IngestResult<PackIngestReport>::failure(
          PackIngestErrc::malformed_tag_object, LimitViolationKind::none, ge.pack_offset);
    }

    const auto target_bnd = find_any_binding(spec.target_oid);
    if (!target_bnd.has_value()) {
      return IngestResult<PackIngestReport>::failure(
          PackIngestErrc::internal_promotion_error, LimitViolationKind::none, ge.pack_offset);
    }

    const format::w6::GitOidAlg alt_alg = (request.oid_alg == format::w6::GitOidAlg::sha1)
            ? format::w6::GitOidAlg::sha256
            : format::w6::GitOidAlg::sha1;
    oid::GitTagSpec alt_spec = spec;
    alt_spec.target_oid = target_bnd->oid_for(alt_alg);
    auto alt_body = oid::serialize_git_tag_body(alt_spec);
    if (!alt_body) {
      return IngestResult<PackIngestReport>::failure(
          PackIngestErrc::malformed_tag_object, LimitViolationKind::none, ge.pack_offset);
    }

    oid::GitObjectBindingV2 gbnd;
    gbnd.object_kind = oid::GitObjectKind::tag;
    gbnd.native_id = env_res.value().envelope_digest;
    gbnd.logical_bytes = ge.reconstructed.size();
    gbnd.object_generation = 1ULL;

    platform::crypto::Blake3Hasher exact_h;
    exact_h.update(kTagExactDigestDomain);
    exact_h.update(env_res.value().envelope_digest);
    gbnd.exact_payload_digest = exact_h.finalize();

    if (request.oid_alg == format::w6::GitOidAlg::sha1) {
      gbnd.sha1_oid = ge.oids.raw_sha1;
      auto s256 = oid::compute_git_sha256_object_oid(oid::GitObjectKind::tag, alt_body.value());
      if (!s256) {
        return IngestResult<PackIngestReport>::failure(PackIngestErrc::internal_promotion_error);
      }
      gbnd.sha256_oid = s256.value();
    } else {
      gbnd.sha256_oid = ge.oids.raw_sha256;
      auto s1 = oid::compute_git_sha1_object_oid(oid::GitObjectKind::tag, alt_body.value());
      if (!s1) {
        if (s1.error().code == oid::GitOidErrc::sha1_collision_detected) {
          return IngestResult<PackIngestReport>::failure(
              PackIngestErrc::sha1_collision_detected, LimitViolationKind::none,
              ge.pack_offset, s1.error().collision_info);
        }
        return IngestResult<PackIngestReport>::failure(PackIngestErrc::internal_promotion_error);
      }
      gbnd.sha1_oid = s1.value();
    }

    if (const auto cerr = verify_compatible_with_target_cas(gbnd, ge.pack_offset); cerr.has_value()) {
      return IngestResult<PackIngestReport>::failure(cerr->code, cerr->limit_violation, cerr->pack_byte_offset);
    }
    auto reg = staged_bindings.register_binding(gbnd);
    if (!reg) {
      return IngestResult<PackIngestReport>::failure(
          PackIngestErrc::oid_payload_collision, LimitViolationKind::none, ge.pack_offset);
    }
    staged_binding_by_hex.emplace(ge.oid_hex, gbnd);
    staged_tags.push_back({entry_idx, std::move(env_res.value()), gbnd});
  }

  // ALL invariants, limits, authorizations, and native schema validations have
  // succeeded 100%. Atomically promote staged objects to target_store!
  PackIngestReport report;
  report.declared_objects = num_objects;
  report.blobs_ingested = static_cast<std::uint32_t>(blob_entries.size());
  report.trees_ingested = static_cast<std::uint32_t>(tree_entries.size());
  report.commits_ingested = static_cast<std::uint32_t>(commit_entries.size());
  report.tags_ingested = static_cast<std::uint32_t>(tag_entries.size());
  report.delta_objects_resolved = delta_objects_resolved;
  report.external_thin_bases_resolved = external_thin_bases_resolved;
  report.external_gitlinks_recorded = static_cast<std::uint32_t>(external_gitlink_oids.size());
  report.max_observed_delta_depth = max_observed_delta_depth;
  report.compressed_pack_bytes = request.pack_bytes.size();
  report.total_inflated_bytes = total_inflated_bytes;
  report.total_reconstructed_bytes = total_reconstructed_bytes;
  report.total_delta_work_units = total_delta_work_units;
  report.external_gitlink_oids = std::move(external_gitlink_oids);
  report.published_objects.reserve(unique_entry_indices.size());

  for (const std::size_t idx : blob_entries) {
    auto& be = entries[idx];
    const auto& bnd = staged_binding_by_hex.at(be.oid_hex);
    (void)target_store.bindings().register_binding(bnd);
    target_store.put_blob_payload(bnd.native_id, be.reconstructed);
    target_store.record_authorized_repo_object(
        request.repository_id, be.oids.pack_oid, oid::GitObjectKind::blob, bnd.native_id, be.reconstructed);
    report.published_objects.push_back({oid::GitObjectKind::blob, be.oids.pack_oid, bnd.native_id,
                                        be.reconstructed.size(), be.delta_depth});
  }

  for (const std::size_t local_ti : *tree_topo) {
    const std::size_t idx = tree_entries[local_ti];
    auto& te = entries[idx];
    const Digest256 hfdt_id = staged_tree_hfdt_ids[local_ti];
    auto reachable_nodes = staged_trees.export_reachable_nodes(hfdt_id, false);
    if (!reachable_nodes) {
      return IngestResult<PackIngestReport>::failure(PackIngestErrc::internal_promotion_error);
    }
    for (const auto& node : reachable_nodes.value()) {
      (void)target_store.trees().ingest_node(node);
    }
    const auto& bnd = staged_binding_by_hex.at(te.oid_hex);
    if (!target_store.bindings().find_by_sha1(bnd.sha1_oid).has_value()) {
      (void)target_store.bindings().register_binding(bnd);
    }
    target_store.record_authorized_repo_object(
        request.repository_id, te.oids.pack_oid, oid::GitObjectKind::tree, hfdt_id, te.reconstructed);
    report.published_objects.push_back({oid::GitObjectKind::tree, te.oids.pack_oid, hfdt_id,
                                        te.reconstructed.size(), te.delta_depth});
  }

  for (auto& sc : staged_commits) {
    auto& ce = entries[sc.entry_idx];
    (void)target_store.envelopes().ingest_raw_commit(request.oid_alg, ce.reconstructed);
    if (!target_store.commits().contains(sc.hfcm_commit_id)) {
      auto ing = target_store.commits().ingest_commit(sc.hfcm_record, true, &target_store.trees());
      if (!ing) {
        return IngestResult<PackIngestReport>::failure(PackIngestErrc::internal_promotion_error);
      }
    }
    (void)target_store.bindings().register_binding(sc.binding);
    target_store.record_authorized_repo_object(
        request.repository_id, ce.oids.pack_oid, oid::GitObjectKind::commit,
        sc.hfcm_commit_id, ce.reconstructed);
    report.published_objects.push_back({oid::GitObjectKind::commit, ce.oids.pack_oid, sc.hfcm_commit_id,
                                        ce.reconstructed.size(), ce.delta_depth});
  }

  for (auto& st : staged_tags) {
    auto& ge = entries[st.entry_idx];
    (void)target_store.envelopes().ingest_raw_tag(request.oid_alg, ge.reconstructed);
    (void)target_store.bindings().register_binding(st.binding);
    target_store.record_authorized_repo_object(request.repository_id, ge.oids.pack_oid, oid::GitObjectKind::tag,
        st.binding.native_id, ge.reconstructed);
    report.published_objects.push_back({oid::GitObjectKind::tag, ge.oids.pack_oid, st.binding.native_id,
                                        ge.reconstructed.size(), ge.delta_depth});
  }

  return IngestResult<PackIngestReport>::success(std::move(report));
}

}  // namespace harnessfs::git::ingest
