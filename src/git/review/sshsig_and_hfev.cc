#include <harnessfs/git/review/sshsig_and_hfev.hpp>

#include <algorithm>
#include <array>
#include <cstring>
#include <utility>

namespace harnessfs::git::review {
namespace {

inline constexpr std::string_view kSshSigMagic = "SSHSIG";
inline constexpr std::string_view kSshKeyTypeEd25519 = "ssh-ed25519";
inline constexpr std::string_view kSshHashSha256 = "sha256";
inline constexpr std::string_view kPemHeader = "-----BEGIN SSH SIGNATURE-----";
inline constexpr std::string_view kPemFooter = "-----END SSH SIGNATURE-----";

inline constexpr std::array<Byte, 4> kHfevLog0x43Magic{'H', 'F', 'E', 'L'};
inline constexpr std::array<Byte, 4> kMrProj0x44Magic{'H', 'F', 'M', 'P'};
inline constexpr std::array<Byte, 4> kEntProj0x45Magic{'H', 'F', 'E', 'P'};
inline constexpr std::string_view kReviewProjDomain =
    format::w6::domain_tag("HFS-GIT-REVPROJ-v2.1");

void append_be32(Bytes& out, std::uint32_t v) {
  out.push_back(static_cast<Byte>((v >> 24U) & 0xFFU));
  out.push_back(static_cast<Byte>((v >> 16U) & 0xFFU));
  out.push_back(static_cast<Byte>((v >> 8U) & 0xFFU));
  out.push_back(static_cast<Byte>(v & 0xFFU));
}

void append_be64(Bytes& out, std::uint64_t v) {
  for (int shift = 56; shift >= 0; shift -= 8) {
    out.push_back(static_cast<Byte>((v >> static_cast<unsigned>(shift)) & 0xFFU));
  }
}

void append_ssh_str(Bytes& out, std::span<const Byte> s) {
  append_be32(out, static_cast<std::uint32_t>(s.size()));
  out.insert(out.end(), s.begin(), s.end());
}

void append_ssh_str(Bytes& out, std::string_view sv) {
  append_ssh_str(out, std::span<const Byte>(
                          reinterpret_cast<const Byte*>(sv.data()), sv.size()));
}

[[nodiscard]] bool read_be32(std::span<const Byte> in, std::size_t& pos,
                             std::uint32_t& out) noexcept {
  if (pos + 4U > in.size()) return false;
  out = (static_cast<std::uint32_t>(in[pos]) << 24U) |
        (static_cast<std::uint32_t>(in[pos + 1U]) << 16U) |
        (static_cast<std::uint32_t>(in[pos + 2U]) << 8U) |
        static_cast<std::uint32_t>(in[pos + 3U]);
  pos += 4U;
  return true;
}

[[nodiscard]] bool read_ssh_str(std::span<const Byte> in, std::size_t& pos,
                                std::span<const Byte>& out) noexcept {
  std::uint32_t len = 0;
  if (!read_be32(in, pos, len) || pos + len > in.size()) return false;
  out = in.subspan(pos, len);
  pos += len;
  return true;
}

[[nodiscard]] bool is_valid_sshsig_namespace(std::string_view ns) noexcept {
  if (ns.empty() || ns.size() > 256U) return false;
  for (const char ch : ns) {
    const auto u = static_cast<unsigned char>(ch);
    if (u <= 0x20U || u >= 0x7FU) return false;
  }
  return true;
}

[[nodiscard]] ReviewResult<Bytes> build_sshsig_preimage_sha256(
    std::string_view ssh_namespace, std::span<const Byte> message) {
  if (!is_valid_sshsig_namespace(ssh_namespace)) {
    return ReviewResult<Bytes>::failure(ReviewErrc::invalid_argument,
                                        "invalid SSHSIG namespace");
  }
  const auto msg_sha256 = platform::crypto::sha256(message);
  if (!msg_sha256) {
    return ReviewResult<Bytes>::failure(ReviewErrc::invalid_argument,
                                        "SHA-256 backend failure");
  }
  Bytes pre;
  pre.reserve(64U + ssh_namespace.size());
  pre.insert(pre.end(), reinterpret_cast<const Byte*>(kSshSigMagic.data()),
             reinterpret_cast<const Byte*>(kSshSigMagic.data()) +
                 kSshSigMagic.size());
  append_ssh_str(pre, ssh_namespace);
  append_ssh_str(pre, std::string_view{});
  append_ssh_str(pre, kSshHashSha256);
  append_ssh_str(pre, std::span<const Byte>(msg_sha256.value()));
  return ReviewResult<Bytes>::success(std::move(pre));
}

[[nodiscard]] Bytes encode_mr_projection_0x44(
    const MaterializedMergeRequestV21& mr) {
  format::Writer w(192U + mr.source_ref.size() + mr.target_ref.size());
  w.fixed(mr.repository_id);
  w.fixed(mr.mr_id);
  w.var16(mr.source_ref);
  w.var16(mr.target_ref);
  w.fixed(mr.initial_head_commit);
  w.fixed(mr.current_head_commit);
  w.fixed(mr.title_digest);
  w.u64(mr.revision);
  w.fixed(mr.creator_key_id);
  w.fixed(mr.last_event_id);
  w.u32(mr.open_thread_count);
  w.u32(mr.resolved_thread_count);
  w.u32(mr.active_approval_count);
  w.u8(mr.latest_train_state);
  return format::detail::encode_frame(kMrProj0x44Magic,
                                      format::w6::kForgeV21Version, w.bytes());
}

[[nodiscard]] Bytes encode_thread_projection_0x45(
    const MaterializedReviewThreadV21& th) {
  format::Writer w(192U + th.anchor_path.size());
  w.u8(static_cast<Byte>(EntitySubkind0x45::review_thread));
  w.fixed(th.mr_id);
  w.fixed(th.comment_event_id);
  w.var16(th.anchor_path);
  w.fixed(th.commit_id);
  w.u32(th.line_no);
  w.fixed(th.body_digest);
  w.fixed(th.author_key_id);
  w.u8(th.resolved ? 1U : 0U);
  w.u8(th.resolution_verdict);
  w.opt_d32(th.resolved_by_event_id);
  return format::detail::encode_frame(kEntProj0x45Magic,
                                      format::w6::kForgeV21Version, w.bytes());
}

[[nodiscard]] Bytes encode_approval_projection_0x45(
    const MaterializedApprovalRecordV21& ap) {
  format::Writer w(160U);
  w.u8(static_cast<Byte>(EntitySubkind0x45::approval_vote));
  w.fixed(ap.mr_id);
  w.fixed(ap.approval_event_id);
  w.fixed(ap.approver_key_id);
  w.u64(ap.approver_key_epoch);
  w.fixed(ap.target_head_commit);
  w.fixed(ap.target_tree);
  w.u64(ap.codeowners_epoch);
  w.u8(ap.revoked ? 1U : 0U);
  w.u8(ap.revoke_reason);
  return format::detail::encode_frame(kEntProj0x45Magic,
                                      format::w6::kForgeV21Version, w.bytes());
}

[[nodiscard]] Bytes encode_check_projection_0x45(
    const MaterializedCheckRecordV21& ck) {
  format::Writer w(216U);
  w.u8(static_cast<Byte>(EntitySubkind0x45::ci_check));
  w.fixed(ck.job_id);
  w.fixed(ck.check_event_id);
  w.u32(ck.attempt);
  w.fixed(ck.candidate_commit);
  w.fixed(ck.candidate_tree);
  w.fixed(ck.pipeline_digest);
  w.u64(ck.train_gen);
  w.fixed(ck.lease_id);
  w.i16(ck.exit_status);
  w.opt_d32(ck.artifact_root);
  return format::detail::encode_frame(kEntProj0x45Magic,
                                      format::w6::kForgeV21Version, w.bytes());
}

[[nodiscard]] Bytes encode_train_projection_0x45(
    const MaterializedTrainRecordV21& tr) {
  format::Writer w(148U);
  w.u8(static_cast<Byte>(EntitySubkind0x45::train_entry));
  w.fixed(tr.train_id);
  w.fixed(tr.train_event_id);
  w.u64(tr.train_gen);
  w.u8(tr.state);
  w.fixed(tr.mr_id);
  w.fixed(tr.base_commit);
  w.opt_d32(tr.spec_commit);
  return format::detail::encode_frame(kEntProj0x45Magic,
                                      format::w6::kForgeV21Version, w.bytes());
}

}  // namespace

std::string armor_sshsig_pem(std::span<const Byte> binary_sshsig) {
  static constexpr char kB64[] =
      "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";
  std::string body;
  body.reserve(((binary_sshsig.size() + 2U) / 3U) * 4U);
  std::size_t i = 0;
  while (i + 3U <= binary_sshsig.size()) {
    const std::uint32_t v = (static_cast<std::uint32_t>(binary_sshsig[i]) << 16U) |
                            (static_cast<std::uint32_t>(binary_sshsig[i + 1U]) << 8U) |
                            static_cast<std::uint32_t>(binary_sshsig[i + 2U]);
    body.push_back(kB64[(v >> 18U) & 0x3FU]);
    body.push_back(kB64[(v >> 12U) & 0x3FU]);
    body.push_back(kB64[(v >> 6U) & 0x3FU]);
    body.push_back(kB64[v & 0x3FU]);
    i += 3U;
  }
  const std::size_t rem = binary_sshsig.size() - i;
  if (rem == 1U) {
    const std::uint32_t v = static_cast<std::uint32_t>(binary_sshsig[i]) << 16U;
    body.push_back(kB64[(v >> 18U) & 0x3FU]);
    body.push_back(kB64[(v >> 12U) & 0x3FU]);
    body.push_back('=');
    body.push_back('=');
  } else if (rem == 2U) {
    const std::uint32_t v = (static_cast<std::uint32_t>(binary_sshsig[i]) << 16U) |
                            (static_cast<std::uint32_t>(binary_sshsig[i + 1U]) << 8U);
    body.push_back(kB64[(v >> 18U) & 0x3FU]);
    body.push_back(kB64[(v >> 12U) & 0x3FU]);
    body.push_back(kB64[(v >> 6U) & 0x3FU]);
    body.push_back('=');
  }

  std::string out(kPemHeader);
  out.push_back('\n');
  for (std::size_t pos = 0; pos < body.size(); pos += 70U) {
    out.append(body.substr(pos, 70U));
    out.push_back('\n');
  }
  out.append(kPemFooter);
  out.push_back('\n');
  return out;
}

ReviewResult<Bytes> dearmor_sshsig_pem(std::string_view pem_text) {
  while (!pem_text.empty() &&
         (pem_text.back() == '\n' || pem_text.back() == '\r')) {
    pem_text.remove_suffix(1U);
  }
  if (!pem_text.starts_with(kPemHeader) || !pem_text.ends_with(kPemFooter)) {
    return ReviewResult<Bytes>::failure(ReviewErrc::sshsig_malformed,
                                        "missing SSH SIGNATURE PEM boundaries");
  }
  std::string_view mid = pem_text.substr(
      kPemHeader.size(),
      pem_text.size() - kPemHeader.size() - kPemFooter.size());
  std::string compact;
  compact.reserve(mid.size());
  for (const char ch : mid) {
    if (ch == '\n' || ch == '\r') continue;
    compact.push_back(ch);
  }
  if (compact.empty() || (compact.size() % 4U) != 0U) {
    return ReviewResult<Bytes>::failure(ReviewErrc::sshsig_malformed,
                                        "invalid SSHSIG base64 length");
  }

  auto b64_val = [](char c) -> int {
    if (c >= 'A' && c <= 'Z') return c - 'A';
    if (c >= 'a' && c <= 'z') return c - 'a' + 26;
    if (c >= '0' && c <= '9') return c - '0' + 52;
    if (c == '+') return 62;
    if (c == '/') return 63;
    return -1;
  };

  Bytes out;
  out.reserve((compact.size() / 4U) * 3U);
  for (std::size_t i = 0; i < compact.size(); i += 4U) {
    const bool last = (i + 4U == compact.size());
    const int a = b64_val(compact[i]);
    const int b = b64_val(compact[i + 1U]);
    if (a < 0 || b < 0) {
      return ReviewResult<Bytes>::failure(ReviewErrc::sshsig_malformed,
                                          "bad base64 char");
    }
    if (compact[i + 2U] == '=') {
      if (!last || compact[i + 3U] != '=' || (b & 0x0F) != 0) {
        return ReviewResult<Bytes>::failure(ReviewErrc::sshsig_malformed,
                                            "noncanonical base64 padding");
      }
      out.push_back(static_cast<Byte>((a << 2) | (b >> 4)));
    } else if (compact[i + 3U] == '=') {
      const int c = b64_val(compact[i + 2U]);
      if (!last || c < 0 || (c & 0x03) != 0) {
        return ReviewResult<Bytes>::failure(ReviewErrc::sshsig_malformed,
                                            "noncanonical base64 padding");
      }
      out.push_back(static_cast<Byte>((a << 2) | (b >> 4)));
      out.push_back(static_cast<Byte>(((b & 0x0F) << 4) | (c >> 2)));
    } else {
      const int c = b64_val(compact[i + 2U]);
      const int d = b64_val(compact[i + 3U]);
      if (c < 0 || d < 0) {
        return ReviewResult<Bytes>::failure(ReviewErrc::sshsig_malformed,
                                            "bad base64 char");
      }
      out.push_back(static_cast<Byte>((a << 2) | (b >> 4)));
      out.push_back(static_cast<Byte>(((b & 0x0F) << 4) | (c >> 2)));
      out.push_back(static_cast<Byte>(((c & 0x03) << 6) | d));
    }
  }
  return ReviewResult<Bytes>::success(std::move(out));
}

ReviewResult<Bytes> sign_sshsig_ed25519_v1(
    std::span<const Byte, 32> ed25519_seed,
    const Ed25519PublicKey& public_key, std::string_view ssh_namespace,
    std::span<const Byte> message, bool pem_armor) {
  const auto kp = platform::crypto::ed25519_from_seed(ed25519_seed);
  if (!kp || kp.value().public_key != public_key) {
    return ReviewResult<Bytes>::failure(
        ReviewErrc::invalid_argument,
        "ed25519_seed does not match provided public_key");
  }
  auto pre = build_sshsig_preimage_sha256(ssh_namespace, message);
  if (!pre) return pre;

  const auto sig = platform::crypto::ed25519_sign(ed25519_seed, pre.value());
  if (!sig) {
    return ReviewResult<Bytes>::failure(ReviewErrc::signature_invalid,
                                        "Ed25519 sign failed");
  }

  Bytes pk_blob;
  pk_blob.reserve(51U);
  append_ssh_str(pk_blob, kSshKeyTypeEd25519);
  append_ssh_str(pk_blob, std::span<const Byte>(public_key));

  Bytes sig_blob;
  sig_blob.reserve(83U);
  append_ssh_str(sig_blob, kSshKeyTypeEd25519);
  append_ssh_str(sig_blob, std::span<const Byte>(sig.value()));

  Bytes bin;
  bin.reserve(180U + ssh_namespace.size());
  bin.insert(bin.end(), reinterpret_cast<const Byte*>(kSshSigMagic.data()),
             reinterpret_cast<const Byte*>(kSshSigMagic.data()) +
                 kSshSigMagic.size());
  append_be32(bin, 1U);
  append_ssh_str(bin, pk_blob);
  append_ssh_str(bin, ssh_namespace);
  append_ssh_str(bin, std::string_view{});
  append_ssh_str(bin, kSshHashSha256);
  append_ssh_str(bin, sig_blob);

  if (!pem_armor) return ReviewResult<Bytes>::success(std::move(bin));
  const std::string armored = armor_sshsig_pem(bin);
  return ReviewResult<Bytes>::success(
      Bytes(reinterpret_cast<const Byte*>(armored.data()),
            reinterpret_cast<const Byte*>(armored.data()) + armored.size()));
}

ReviewError verify_sshsig_ed25519_v1(std::span<const Byte> sig_blob_or_pem,
                                     const Ed25519PublicKey& expected_public_key,
                                     std::string_view expected_namespace,
                                     std::span<const Byte> message) {
  if (!is_valid_sshsig_namespace(expected_namespace)) {
    return {ReviewErrc::invalid_argument, {}, "invalid expected_namespace"};
  }
  Bytes decoded_pem;
  std::span<const Byte> bin = sig_blob_or_pem;
  if (sig_blob_or_pem.size() >= kPemHeader.size() &&
      std::memcmp(sig_blob_or_pem.data(), kPemHeader.data(),
                  kPemHeader.size()) == 0) {
    auto unarmored = dearmor_sshsig_pem(std::string_view(
        reinterpret_cast<const char*>(sig_blob_or_pem.data()),
        sig_blob_or_pem.size()));
    if (!unarmored) return unarmored.error();
    decoded_pem = std::move(unarmored.value());
    bin = decoded_pem;
  }

  if (bin.size() < 10U ||
      std::memcmp(bin.data(), kSshSigMagic.data(), kSshSigMagic.size()) != 0) {
    return {ReviewErrc::sshsig_malformed, {}, "missing SSHSIG magic preamble"};
  }
  std::size_t pos = kSshSigMagic.size();
  std::uint32_t version = 0;
  std::span<const Byte> pk_blob{};
  std::span<const Byte> ns_span{};
  std::span<const Byte> reserved_span{};
  std::span<const Byte> hash_alg_span{};
  std::span<const Byte> sig_blob{};
  if (!read_be32(bin, pos, version) || version != 1U ||
      !read_ssh_str(bin, pos, pk_blob) || !read_ssh_str(bin, pos, ns_span) ||
      !read_ssh_str(bin, pos, reserved_span) ||
      !read_ssh_str(bin, pos, hash_alg_span) ||
      !read_ssh_str(bin, pos, sig_blob) || pos != bin.size() ||
      !reserved_span.empty()) {
    return {ReviewErrc::sshsig_malformed, {}, "malformed SSHSIG v1 structure"};
  }

  const std::string_view got_ns(reinterpret_cast<const char*>(ns_span.data()),
                                ns_span.size());
  if (got_ns != expected_namespace) {
    return {ReviewErrc::sshsig_namespace_mismatch, {},
            "SSHSIG namespace mismatch"};
  }
  const std::string_view got_hash(
      reinterpret_cast<const char*>(hash_alg_span.data()),
      hash_alg_span.size());
  if (got_hash != kSshHashSha256) {
    return {ReviewErrc::sshsig_malformed, {},
            "unsupported SSHSIG hash_algorithm"};
  }

  std::size_t pk_pos = 0;
  std::span<const Byte> pk_type{};
  std::span<const Byte> pk_raw{};
  if (!read_ssh_str(pk_blob, pk_pos, pk_type) ||
      !read_ssh_str(pk_blob, pk_pos, pk_raw) || pk_pos != pk_blob.size() ||
      std::string_view(reinterpret_cast<const char*>(pk_type.data()),
                       pk_type.size()) != kSshKeyTypeEd25519 ||
      pk_raw.size() != 32U) {
    return {ReviewErrc::sshsig_malformed, {}, "invalid ssh-ed25519 pubkey blob"};
  }
  if (!std::equal(pk_raw.begin(), pk_raw.end(), expected_public_key.begin())) {
    return {ReviewErrc::signature_invalid, {},
            "SSHSIG embedded public key mismatch"};
  }

  std::size_t sg_pos = 0;
  std::span<const Byte> sg_type{};
  std::span<const Byte> sg_raw{};
  if (!read_ssh_str(sig_blob, sg_pos, sg_type) ||
      !read_ssh_str(sig_blob, sg_pos, sg_raw) || sg_pos != sig_blob.size() ||
      std::string_view(reinterpret_cast<const char*>(sg_type.data()),
                       sg_type.size()) != kSshKeyTypeEd25519 ||
      sg_raw.size() != 64U) {
    return {ReviewErrc::sshsig_malformed, {}, "invalid ssh-ed25519 sig blob"};
  }

  std::array<Byte, 64> sig64{};
  std::copy_n(sg_raw.begin(), 64U, sig64.begin());
  if (format::detail::all_zero(sig64)) {
    return {ReviewErrc::signature_invalid, {}, "all-zero Ed25519 signature"};
  }

  auto pre = build_sshsig_preimage_sha256(expected_namespace, message);
  if (!pre) return pre.error();
  if (!platform::crypto::ed25519_verify(expected_public_key, pre.value(),
                                        sig64)) {
    return {ReviewErrc::signature_invalid, {},
            "SSHSIG Ed25519 signature verification failed"};
  }
  return {};
}

ReviewResult<format::w6::CollabEventV21> sign_hfev_sshsig_v21(
    format::w6::CollabEventUnsignedV21 body,
    std::span<const Byte, 32> ed25519_seed,
    const Ed25519PublicKey& public_key, bool pem_armor) {
  const auto digest = format::w6::compute_hfev_signing_digest_v22(
      body, format::w6::HfevSigAlg::ssh_ed25519_sshsig);
  if (!digest) {
    return ReviewResult<format::w6::CollabEventV21>::failure(
        ReviewErrc::format_invalid, "invalid CollabEventUnsignedV21",
        digest.error());
  }
  auto sshsig = sign_sshsig_ed25519_v1(
      ed25519_seed, public_key, format::w6::kHfevSshSigNamespace,
      std::span<const Byte>(digest.value()), pem_armor);
  if (!sshsig) {
    return ReviewResult<format::w6::CollabEventV21>::failure(
        sshsig.error().code, sshsig.error().detail,
        sshsig.error().format_error);
  }
  format::w6::CollabEventV21 ev;
  ev.body = std::move(body);
  ev.sig_alg = format::w6::HfevSigAlg::ssh_ed25519_sshsig;
  ev.signature = std::move(sshsig.value());
  return ReviewResult<format::w6::CollabEventV21>::success(std::move(ev));
}

ReviewError verify_hfev_signature_v21(
    const format::w6::CollabEventV21& ev,
    const Ed25519PublicKey& actor_public_key) {
  const auto wire = format::w6::encode_hfev_v21(ev);
  if (!wire) {
    return {ReviewErrc::format_invalid, wire.error(),
            "noncanonical or invalid HFEV v2.1 envelope"};
  }
  if (ev.sig_alg == format::w6::HfevSigAlg::ed25519) {
    if (!format::w6::verify_hfev_ed25519_v21(ev, actor_public_key)) {
      return {ReviewErrc::signature_invalid, {},
              "HFEV v2.1 native Ed25519 verification failed"};
    }
    return {};
  }
  if (ev.sig_alg == format::w6::HfevSigAlg::ssh_ed25519_sshsig) {
    const auto digest = format::w6::compute_hfev_signing_digest_v22(
        ev.body, format::w6::HfevSigAlg::ssh_ed25519_sshsig);
    if (!digest) {
      return {ReviewErrc::format_invalid, digest.error(),
              "HFEV v2.2 signing digest failure"};
    }
    return verify_sshsig_ed25519_v1(ev.signature, actor_public_key,
                                    format::w6::kHfevSshSigNamespace,
                                    std::span<const Byte>(digest.value()));
  }
  return {ReviewErrc::unsupported_sig_alg, {}, "unknown HfevSigAlg"};
}

format::w6::HfevEventKind payload_event_kind(
    const HfevTypedPayloadV21& payload) noexcept {
  return static_cast<format::w6::HfevEventKind>(payload.index() + 1U);
}

ReviewResult<Bytes> encode_typed_hfev_payload(
    const HfevTypedPayloadV21& payload) {
  auto res = std::visit(
      [](const auto& p) { return format::w6::encode_hfev_payload(p); },
      payload);
  if (!res) {
    return ReviewResult<Bytes>::failure(
        ReviewErrc::format_invalid, "canonical HFEV payload encode failed",
        res.error());
  }
  return ReviewResult<Bytes>::success(std::move(res.value()));
}

ReviewResult<HfevTypedPayloadV21> decode_typed_hfev_payload(
    format::w6::HfevEventKind kind, std::span<const Byte> payload_bytes) {
  auto wrap = [](auto r) -> ReviewResult<HfevTypedPayloadV21> {
    if (!r) {
      return ReviewResult<HfevTypedPayloadV21>::failure(
          ReviewErrc::format_invalid, "canonical HFEV payload decode failed",
          r.error());
    }
    return ReviewResult<HfevTypedPayloadV21>::success(
        HfevTypedPayloadV21{std::move(r.value())});
  };

  switch (kind) {
    case format::w6::HfevEventKind::mr_created:
      return wrap(format::w6::decode_hfev_mr_created_payload(payload_bytes));
    case format::w6::HfevEventKind::mr_updated:
      return wrap(format::w6::decode_hfev_mr_updated_payload(payload_bytes));
    case format::w6::HfevEventKind::review_comment:
      return wrap(
          format::w6::decode_hfev_review_comment_payload(payload_bytes));
    case format::w6::HfevEventKind::review_resolved:
      return wrap(
          format::w6::decode_hfev_review_resolved_payload(payload_bytes));
    case format::w6::HfevEventKind::approval_granted:
      return wrap(
          format::w6::decode_hfev_approval_granted_payload(payload_bytes));
    case format::w6::HfevEventKind::approval_revoked:
      return wrap(
          format::w6::decode_hfev_approval_revoked_payload(payload_bytes));
    case format::w6::HfevEventKind::check_completed:
      return wrap(
          format::w6::decode_hfev_check_completed_payload(payload_bytes));
    case format::w6::HfevEventKind::train_state:
      return wrap(format::w6::decode_hfev_train_state_payload(payload_bytes));
  }
  return ReviewResult<HfevTypedPayloadV21>::failure(
      ReviewErrc::format_invalid, "unknown HfevEventKind");
}

Bytes make_cf_hfev_log_key_0x43(const Uuid& repository_id,
                                const Digest256& stream_id,
                                std::uint64_t stream_sequence) {
  Bytes k;
  k.reserve(57U);
  k.push_back(kHfevStreamLogPrefix0x43);
  k.insert(k.end(), repository_id.begin(), repository_id.end());
  k.insert(k.end(), stream_id.begin(), stream_id.end());
  append_be64(k, stream_sequence);
  return k;
}

Bytes make_cf_mr_proj_key_0x44(const Uuid& repository_id, const Uuid& mr_id) {
  format::Writer w(33U);
  w.u8(kMrProjectionPrefix0x44);
  w.fixed(repository_id);
  w.fixed(mr_id);
  return std::move(w).take();
}

Bytes make_cf_entity_proj_key_0x45(const Uuid& repository_id,
                                   const Uuid& owner_id,
                                   EntitySubkind0x45 subkind,
                                   const Digest256& entity_id) {
  format::Writer w(66U);
  w.u8(kMrEntityProjectionPrefix0x45);
  w.fixed(repository_id);
  w.fixed(owner_id);
  w.u8(static_cast<Byte>(subkind));
  w.fixed(entity_id);
  return std::move(w).take();
}

ReviewResult<Bytes> encode_hfev_log_record_0x43(
    const format::w6::CollabEventV21& ev,
    std::span<const Byte> canonical_payload) {
  auto ev_bytes = format::w6::encode_hfev_v21(ev);
  if (!ev_bytes) {
    return ReviewResult<Bytes>::failure(ReviewErrc::format_invalid,
                                        "encode_hfev_v21 failed",
                                        ev_bytes.error());
  }
  format::Writer w(8U + ev_bytes.value().size() + canonical_payload.size());
  w.var32(ev_bytes.value());
  w.var32(canonical_payload);
  return ReviewResult<Bytes>::success(format::detail::encode_frame(
      kHfevLog0x43Magic, format::w6::kForgeV21Version, w.bytes()));
}

ReviewResult<std::pair<format::w6::CollabEventV21, Bytes>>
decode_hfev_log_record_0x43(std::span<const Byte> record_bytes) {
  auto frame = format::detail::decode_frame(record_bytes, kHfevLog0x43Magic,
                                            {2, 1, 1}, 64U * 1024U);
  if (!frame) {
    return ReviewResult<std::pair<format::w6::CollabEventV21, Bytes>>::failure(
        ReviewErrc::format_invalid, "bad HFEL 0x43 frame", frame.error());
  }
  format::detail::Reader r(frame.value().payload);
  Bytes ev_wire;
  Bytes payload;
  if (!r.var32(ev_wire, 16384U) || !r.var32(payload, 32768U) ||
      r.remaining() != 0U) {
    return ReviewResult<std::pair<format::w6::CollabEventV21, Bytes>>::failure(
        ReviewErrc::format_invalid, "truncated HFEL 0x43 payload");
  }
  auto ev = format::w6::decode_hfev_v21(ev_wire);
  if (!ev) {
    return ReviewResult<std::pair<format::w6::CollabEventV21, Bytes>>::failure(
        ReviewErrc::format_invalid, "invalid HFEV in 0x43 record", ev.error());
  }
  return ReviewResult<std::pair<format::w6::CollabEventV21, Bytes>>::success(
      {std::move(ev.value()), std::move(payload)});
}

ReviewError CollabSignerRegistry::register_signer(
    const platform::ports::ScopedKeyDescriptor& descriptor) {
  if (format::detail::all_zero(descriptor.key_id) ||
      descriptor.key_epoch == 0U ||
      format::detail::all_zero(descriptor.public_key) ||
      format::detail::all_zero(descriptor.scope.cluster_uuid) ||
      format::detail::all_zero(descriptor.scope.authority_scope_id) ||
      !platform::ports::is_valid_key_role(descriptor.role)) {
    return {ReviewErrc::invalid_argument, {}, "invalid ScopedKeyDescriptor"};
  }
  std::lock_guard<std::mutex> lock(mu_);
  const auto map_key = std::make_pair(descriptor.key_id, descriptor.key_epoch);
  const auto it = keys_.find(map_key);
  if (it != keys_.end() && it->second.descriptor != descriptor) {
    return {ReviewErrc::invalid_argument, {},
            "conflicting descriptor for (key_id, key_epoch)"};
  }
  keys_[map_key] = {descriptor, it != keys_.end() ? it->second.revoked : false};
  return {};
}

ReviewError CollabSignerRegistry::revoke_signer_epoch(const Digest256& key_id,
                                                      std::uint64_t key_epoch) {
  std::lock_guard<std::mutex> lock(mu_);
  const auto it = keys_.find(std::make_pair(key_id, key_epoch));
  if (it == keys_.end()) {
    return {ReviewErrc::key_untrusted_or_revoked, {}, "unknown signer epoch"};
  }
  it->second.revoked = true;
  return {};
}

ReviewError CollabSignerRegistry::revoke_signer_all(const Digest256& key_id) {
  std::lock_guard<std::mutex> lock(mu_);
  bool found = false;
  for (auto& [mk, entry] : keys_) {
    if (mk.first == key_id) {
      entry.revoked = true;
      found = true;
    }
  }
  if (!found) {
    return {ReviewErrc::key_untrusted_or_revoked, {}, "unknown signer key_id"};
  }
  return {};
}

ReviewResult<platform::ports::ScopedKeyDescriptor>
CollabSignerRegistry::resolve_trusted_signer(
    const Digest256& key_id, std::uint64_t key_epoch,
    const Uuid& expected_cluster_uuid,
    const Digest256& expected_authority_scope,
    platform::ports::KeyRole required_role) const {
  std::lock_guard<std::mutex> lock(mu_);
  const auto it = keys_.find(std::make_pair(key_id, key_epoch));
  if (it == keys_.end() || it->second.revoked) {
    return ReviewResult<platform::ports::ScopedKeyDescriptor>::failure(
        ReviewErrc::key_untrusted_or_revoked,
        "signer key missing or revoked in CollabSignerRegistry");
  }
  const auto& desc = it->second.descriptor;
  if (desc.role != required_role) {
    return ReviewResult<platform::ports::ScopedKeyDescriptor>::failure(
        ReviewErrc::key_role_violation, "signer KeyRole isolation violation");
  }
  if (desc.scope.cluster_uuid != expected_cluster_uuid) {
    return ReviewResult<platform::ports::ScopedKeyDescriptor>::failure(
        ReviewErrc::cluster_uuid_mismatch,
        "signer cluster_uuid does not match event origin_cluster_uuid");
  }
  if (desc.scope.authority_scope_id != expected_authority_scope) {
    return ReviewResult<platform::ports::ScopedKeyDescriptor>::failure(
        ReviewErrc::authority_scope_mismatch,
        "signer authority_scope_id does not match event authority_scope");
  }
  return ReviewResult<platform::ports::ScopedKeyDescriptor>::success(desc);
}

HfevEventLogEngine::HfevEventLogEngine(
    const CollabSignerRegistry& signer_registry,
    std::optional<AuthorityScope> pinned_live_scope,
    const platform::ports::w6::Wave6CapabilityAuthPort* auth_port) noexcept
    : signer_registry_(signer_registry),
      pinned_live_scope_(std::move(pinned_live_scope)),
      auth_port_(auth_port) {}

ReviewResult<AppendedHfevOutcome> HfevEventLogEngine::append_event(
    const format::w6::CollabEventV21& event,
    const HfevTypedPayloadV21& typed_payload) {
  if (payload_event_kind(typed_payload) != event.body.event_kind) {
    return ReviewResult<AppendedHfevOutcome>::failure(
        ReviewErrc::invalid_argument,
        "typed_payload kind does not match event.body.event_kind");
  }
  auto encoded_payload = encode_typed_hfev_payload(typed_payload);
  if (!encoded_payload) {
    return ReviewResult<AppendedHfevOutcome>::failure(
        encoded_payload.error().code, encoded_payload.error().detail,
        encoded_payload.error().format_error);
  }
  return append_raw_event(event, encoded_payload.value());
}

ReviewResult<AppendedHfevOutcome> HfevEventLogEngine::append_raw_event(
    const format::w6::CollabEventV21& event,
    std::span<const Byte> canonical_payload) {
  if (pinned_live_scope_.has_value()) {
    if (event.body.origin_cluster_uuid != pinned_live_scope_->cluster_uuid) {
      return ReviewResult<AppendedHfevOutcome>::failure(
          ReviewErrc::cluster_uuid_mismatch,
          "HFEV origin_cluster_uuid mismatch against live cluster");
    }
    if (event.body.authority_scope != pinned_live_scope_->authority_scope_id ||
        event.body.authority_epoch != pinned_live_scope_->authority_epoch) {
      return ReviewResult<AppendedHfevOutcome>::failure(
          ReviewErrc::authority_scope_mismatch,
          "HFEV authority_scope or authority_epoch mismatch");
    }
  }

  // Verify canonical payload grammar AND exact payload_digest binding.
  auto decoded_payload =
      decode_typed_hfev_payload(event.body.event_kind, canonical_payload);
  if (!decoded_payload) {
    return ReviewResult<AppendedHfevOutcome>::failure(
        decoded_payload.error().code, decoded_payload.error().detail,
        decoded_payload.error().format_error);
  }
  auto reencoded = encode_typed_hfev_payload(decoded_payload.value());
  if (!reencoded ||
      !std::equal(reencoded.value().begin(), reencoded.value().end(),
                  canonical_payload.begin(), canonical_payload.end())) {
    return ReviewResult<AppendedHfevOutcome>::failure(
        ReviewErrc::format_invalid, "noncanonical HFEV payload encoding");
  }
  const Digest256 expected_pdig = format::w6::compute_hfev_payload_digest_v21(
      event.body.event_kind, canonical_payload);
  if (event.body.payload_digest != expected_pdig) {
    return ReviewResult<AppendedHfevOutcome>::failure(
        ReviewErrc::payload_digest_mismatch,
        "HFEV payload_digest does not match canonical LE payload");
  }

  // Verify signer trust, KeyRole::developer_ci isolation, revocation status,
  // and algorithm-bound cryptographic signature.
  const auto signer = signer_registry_.resolve_trusted_signer(
      event.body.actor_key_id, event.body.actor_key_epoch,
      event.body.origin_cluster_uuid, event.body.authority_scope,
      platform::ports::KeyRole::developer_ci);
  if (!signer) {
    return ReviewResult<AppendedHfevOutcome>::failure(signer.error().code,
                                                      signer.error().detail);
  }
  if (auth_port_ != nullptr) {
    const AuthorityScope ev_scope{event.body.origin_cluster_uuid, {},
                                  event.body.authority_scope,
                                  event.body.authority_epoch};
    if (const auto kr = auth_port_->verify_key_role_isolation(
            event.body.actor_key_id, platform::ports::KeyRole::developer_ci,
            ev_scope);
        !kr) {
      return ReviewResult<AppendedHfevOutcome>::failure(
          kr.error().code == platform::ports::PortErrc::revoked_key
              ? ReviewErrc::key_untrusted_or_revoked
              : ReviewErrc::key_role_violation,
          kr.error().message);
    }
    if (const auto cv = auth_port_->verify_collab_event_v21(event); !cv) {
      return ReviewResult<AppendedHfevOutcome>::failure(
          ReviewErrc::signature_invalid, cv.error().message);
    }
  }
  if (const auto sig_err =
          verify_hfev_signature_v21(event, signer.value().public_key);
      sig_err.code != ReviewErrc::none) {
    return ReviewResult<AppendedHfevOutcome>::failure(
        sig_err.code, sig_err.detail, sig_err.format_error);
  }

  std::lock_guard<std::mutex> lock(mu_);
  return apply_verified_locked(event, canonical_payload,
                               decoded_payload.value());
}

ReviewResult<AppendedHfevOutcome> HfevEventLogEngine::apply_verified_locked(
    const format::w6::CollabEventV21& event,
    std::span<const Byte> canonical_payload,
    const HfevTypedPayloadV21& decoded_payload) {
  if (!pinned_live_scope_.has_value()) {
    if (!dr_origin_cluster_uuid_.has_value()) {
      dr_origin_cluster_uuid_ = event.body.origin_cluster_uuid;
    } else if (*dr_origin_cluster_uuid_ != event.body.origin_cluster_uuid) {
      return ReviewResult<AppendedHfevOutcome>::failure(
          ReviewErrc::cluster_uuid_mismatch,
          "inconsistent origin_cluster_uuid during standalone DR replay");
    }
  }

  const auto ev_id_res = format::w6::compute_hfev_event_id_v21(event);
  if (!ev_id_res) {
    return ReviewResult<AppendedHfevOutcome>::failure(
        ReviewErrc::format_invalid, "compute_hfev_event_id_v21 failed",
        ev_id_res.error());
  }
  const Digest256 event_id = ev_id_res.value();

  // Strict per-stream append-only sequence & predecessor hash chain check
  // (V21-GRILL-R3-C16).
  const auto tip_it = stream_tips_.find(event.body.stream_id);
  if (tip_it == stream_tips_.end()) {
    if (event.body.stream_sequence != 0U ||
        event.body.previous_event.has_value()) {
      return ReviewResult<AppendedHfevOutcome>::failure(
          ReviewErrc::stream_sequence_out_of_order,
          "initial event on stream must have stream_sequence == 0");
    }
  } else {
    if (tip_it->second.repository_id != event.body.repository_id ||
        tip_it->second.origin_cluster_uuid != event.body.origin_cluster_uuid) {
      return ReviewResult<AppendedHfevOutcome>::failure(
          ReviewErrc::authority_scope_mismatch,
          "stream_id bound to different repository/cluster");
    }
    if (event.body.stream_sequence <= tip_it->second.last_sequence) {
      return ReviewResult<AppendedHfevOutcome>::failure(
          ReviewErrc::duplicate_stream_sequence,
          "duplicate or regressed HFEV stream_sequence");
    }
    if (event.body.stream_sequence != tip_it->second.last_sequence + 1ULL) {
      return ReviewResult<AppendedHfevOutcome>::failure(
          ReviewErrc::stream_sequence_out_of_order,
          "gap in HFEV stream_sequence");
    }
    if (!event.body.previous_event.has_value() ||
        *event.body.previous_event != tip_it->second.last_event_id) {
      return ReviewResult<AppendedHfevOutcome>::failure(
          ReviewErrc::previous_event_mismatch,
          "HFEV previous_event hash chain broken");
    }
  }

  auto rec_0x43 = encode_hfev_log_record_0x43(event, canonical_payload);
  if (!rec_0x43) {
    return ReviewResult<AppendedHfevOutcome>::failure(rec_0x43.error().code,
                                                      rec_0x43.error().detail);
  }

  const Uuid& repo_id = event.body.repository_id;
  std::vector<format::w6::ApplyKvDeltaV22> deltas;

  auto recompute_active_approvals = [&](const Uuid& mr_id,
                                        const Digest256& head_commit) {
    std::uint32_t cnt = 0;
    for (const auto& [ak, ap] : approvals_) {
      if (ak.first == repo_id && ap.mr_id == mr_id && !ap.revoked &&
          ap.target_head_commit == head_commit) {
        ++cnt;
      }
    }
    return cnt;
  };

  if (const auto* p =
          std::get_if<format::w6::HfevMrCreatedPayload>(&decoded_payload)) {
    const auto mr_key = std::make_pair(repo_id, p->mr_id);
    if (mrs_.find(mr_key) != mrs_.end()) {
      return ReviewResult<AppendedHfevOutcome>::failure(
          ReviewErrc::invalid_argument, "duplicate MR_CREATED for mr_id");
    }
    MaterializedMergeRequestV21 mr;
    mr.repository_id = repo_id;
    mr.mr_id = p->mr_id;
    mr.source_ref = p->src_ref;
    mr.target_ref = p->dst_ref;
    mr.initial_head_commit = p->head_commit;
    mr.current_head_commit = p->head_commit;
    mr.title_digest = p->title_digest;
    mr.revision = 1ULL;
    mr.creator_key_id = event.body.actor_key_id;
    mr.last_event_id = event_id;
    mrs_[mr_key] = mr;

    deltas.push_back({publication::kCfVersionRefsId,
                      make_cf_mr_proj_key_0x44(repo_id, p->mr_id),
                      format::w6::ApplyKvOp::put,
                      encode_mr_projection_0x44(mr)});
  } else if (const auto* p = std::get_if<format::w6::HfevMrUpdatedPayload>(
                 &decoded_payload)) {
    const auto mr_it = mrs_.find(std::make_pair(repo_id, p->mr_id));
    if (mr_it == mrs_.end()) {
      return ReviewResult<AppendedHfevOutcome>::failure(
          ReviewErrc::unknown_referenced_entity, "MR_UPDATED on unknown mr_id");
    }
    if (mr_it->second.current_head_commit != p->old_head ||
        p->rev != mr_it->second.revision + 1ULL) {
      return ReviewResult<AppendedHfevOutcome>::failure(
          ReviewErrc::invalid_argument,
          "MR_UPDATED old_head or revision sequence mismatch");
    }
    mr_it->second.current_head_commit = p->new_head;
    mr_it->second.revision = p->rev;
    mr_it->second.last_event_id = event_id;
    mr_it->second.active_approval_count =
        recompute_active_approvals(p->mr_id, p->new_head);
    deltas.push_back({publication::kCfVersionRefsId,
                      make_cf_mr_proj_key_0x44(repo_id, p->mr_id),
                      format::w6::ApplyKvOp::put,
                      encode_mr_projection_0x44(mr_it->second)});
  } else if (const auto* p = std::get_if<format::w6::HfevReviewCommentPayload>(
                 &decoded_payload)) {
    const auto mr_it = mrs_.find(std::make_pair(repo_id, p->mr_id));
    if (mr_it == mrs_.end()) {
      return ReviewResult<AppendedHfevOutcome>::failure(
          ReviewErrc::unknown_referenced_entity,
          "REVIEW_COMMENT on unknown mr_id");
    }
    MaterializedReviewThreadV21 th;
    th.mr_id = p->mr_id;
    th.comment_event_id = event_id;
    th.anchor_path = p->anchor_path;
    th.commit_id = p->commit_id;
    th.line_no = p->line_no;
    th.body_digest = p->body_digest;
    th.author_key_id = event.body.actor_key_id;
    threads_[std::make_pair(repo_id, event_id)] = th;

    mr_it->second.open_thread_count += 1U;
    mr_it->second.last_event_id = event_id;
    deltas.push_back({publication::kCfVersionRefsId,
                      make_cf_mr_proj_key_0x44(repo_id, p->mr_id),
                      format::w6::ApplyKvOp::put,
                      encode_mr_projection_0x44(mr_it->second)});
    deltas.push_back(
        {publication::kCfVersionRefsId,
         make_cf_entity_proj_key_0x45(
             repo_id, p->mr_id, EntitySubkind0x45::review_thread, event_id),
         format::w6::ApplyKvOp::put, encode_thread_projection_0x45(th)});
  } else if (const auto* p =
                 std::get_if<format::w6::HfevReviewResolvedPayload>(
                     &decoded_payload)) {
    const auto mr_it = mrs_.find(std::make_pair(repo_id, p->mr_id));
    const auto th_it =
        threads_.find(std::make_pair(repo_id, p->comment_event_id));
    if (mr_it == mrs_.end() || th_it == threads_.end() ||
        th_it->second.mr_id != p->mr_id) {
      return ReviewResult<AppendedHfevOutcome>::failure(
          ReviewErrc::unknown_referenced_entity,
          "REVIEW_RESOLVED references unknown MR or comment_event_id");
    }
    if (!th_it->second.resolved) {
      th_it->second.resolved = true;
      if (mr_it->second.open_thread_count > 0U) {
        mr_it->second.open_thread_count -= 1U;
      }
      mr_it->second.resolved_thread_count += 1U;
    }
    th_it->second.resolution_verdict = p->verdict;
    th_it->second.resolved_by_event_id = event_id;
    mr_it->second.last_event_id = event_id;

    deltas.push_back({publication::kCfVersionRefsId,
                      make_cf_mr_proj_key_0x44(repo_id, p->mr_id),
                      format::w6::ApplyKvOp::put,
                      encode_mr_projection_0x44(mr_it->second)});
    deltas.push_back({publication::kCfVersionRefsId,
                      make_cf_entity_proj_key_0x45(
                          repo_id, p->mr_id, EntitySubkind0x45::review_thread,
                          p->comment_event_id),
                      format::w6::ApplyKvOp::put,
                      encode_thread_projection_0x45(th_it->second)});
  } else if (const auto* p =
                 std::get_if<format::w6::HfevApprovalGrantedPayload>(
                     &decoded_payload)) {
    const auto mr_it = mrs_.find(std::make_pair(repo_id, p->mr_id));
    if (mr_it == mrs_.end()) {
      return ReviewResult<AppendedHfevOutcome>::failure(
          ReviewErrc::unknown_referenced_entity,
          "APPROVAL_GRANTED on unknown mr_id");
    }
    MaterializedApprovalRecordV21 ap;
    ap.mr_id = p->mr_id;
    ap.approval_event_id = event_id;
    ap.approver_key_id = event.body.actor_key_id;
    ap.approver_key_epoch = event.body.actor_key_epoch;
    ap.target_head_commit = p->target_head_commit;
    ap.target_tree = p->target_tree;
    ap.codeowners_epoch = p->codeowners_epoch;
    approvals_[std::make_pair(repo_id, event_id)] = ap;

    mr_it->second.last_event_id = event_id;
    mr_it->second.active_approval_count =
        recompute_active_approvals(p->mr_id, mr_it->second.current_head_commit);
    deltas.push_back({publication::kCfVersionRefsId,
                      make_cf_mr_proj_key_0x44(repo_id, p->mr_id),
                      format::w6::ApplyKvOp::put,
                      encode_mr_projection_0x44(mr_it->second)});
    deltas.push_back(
        {publication::kCfVersionRefsId,
         make_cf_entity_proj_key_0x45(
             repo_id, p->mr_id, EntitySubkind0x45::approval_vote, event_id),
         format::w6::ApplyKvOp::put, encode_approval_projection_0x45(ap)});
  } else if (const auto* p =
                 std::get_if<format::w6::HfevApprovalRevokedPayload>(
                     &decoded_payload)) {
    const auto mr_it = mrs_.find(std::make_pair(repo_id, p->mr_id));
    const auto ap_it =
        approvals_.find(std::make_pair(repo_id, p->approval_event_id));
    if (mr_it == mrs_.end() || ap_it == approvals_.end() ||
        ap_it->second.mr_id != p->mr_id) {
      return ReviewResult<AppendedHfevOutcome>::failure(
          ReviewErrc::unknown_referenced_entity,
          "APPROVAL_REVOKED references unknown MR or approval_event_id");
    }
    ap_it->second.revoked = true;
    ap_it->second.revoke_reason = p->reason;
    mr_it->second.last_event_id = event_id;
    mr_it->second.active_approval_count =
        recompute_active_approvals(p->mr_id, mr_it->second.current_head_commit);

    deltas.push_back({publication::kCfVersionRefsId,
                      make_cf_mr_proj_key_0x44(repo_id, p->mr_id),
                      format::w6::ApplyKvOp::put,
                      encode_mr_projection_0x44(mr_it->second)});
    deltas.push_back({publication::kCfVersionRefsId,
                      make_cf_entity_proj_key_0x45(
                          repo_id, p->mr_id, EntitySubkind0x45::approval_vote,
                          p->approval_event_id),
                      format::w6::ApplyKvOp::put,
                      encode_approval_projection_0x45(ap_it->second)});
  } else if (const auto* p =
                 std::get_if<format::w6::HfevCheckCompletedPayload>(
                     &decoded_payload)) {
    MaterializedCheckRecordV21 ck;
    ck.job_id = p->job_id;
    ck.check_event_id = event_id;
    ck.attempt = p->attempt;
    ck.candidate_commit = p->candidate_commit;
    ck.candidate_tree = p->candidate_tree;
    ck.pipeline_digest = p->pipeline_digest;
    ck.train_gen = p->train_gen;
    ck.lease_id = p->lease_id;
    ck.exit_status = p->exit_status;
    ck.artifact_root = p->artifact_root;
    checks_[std::make_pair(repo_id, event_id)] = ck;

    deltas.push_back(
        {publication::kCfVersionRefsId,
         make_cf_entity_proj_key_0x45(
             repo_id, p->job_id, EntitySubkind0x45::ci_check, event_id),
         format::w6::ApplyKvOp::put, encode_check_projection_0x45(ck)});
  } else if (const auto* p = std::get_if<format::w6::HfevTrainStatePayload>(
                 &decoded_payload)) {
    const auto mr_it = mrs_.find(std::make_pair(repo_id, p->mr_id));
    if (mr_it == mrs_.end()) {
      return ReviewResult<AppendedHfevOutcome>::failure(
          ReviewErrc::unknown_referenced_entity,
          "TRAIN_STATE references unknown mr_id");
    }
    MaterializedTrainRecordV21 tr;
    tr.train_id = p->train_id;
    tr.train_event_id = event_id;
    tr.train_gen = p->train_gen;
    tr.state = p->state;
    tr.mr_id = p->mr_id;
    tr.base_commit = p->base_commit;
    tr.spec_commit = p->spec_commit;
    trains_[std::make_pair(repo_id, event_id)] = tr;

    mr_it->second.latest_train_state = p->state;
    mr_it->second.last_event_id = event_id;
    deltas.push_back({publication::kCfVersionRefsId,
                      make_cf_mr_proj_key_0x44(repo_id, p->mr_id),
                      format::w6::ApplyKvOp::put,
                      encode_mr_projection_0x44(mr_it->second)});
    deltas.push_back(
        {publication::kCfVersionRefsId,
         make_cf_entity_proj_key_0x45(
             repo_id, p->mr_id, EntitySubkind0x45::train_entry, event_id),
         format::w6::ApplyKvOp::put, encode_train_projection_0x45(tr)});
  }

  Bytes log_key = make_cf_hfev_log_key_0x43(repo_id, event.body.stream_id,
                                            event.body.stream_sequence);
  deltas.push_back({publication::kCfVersionRefsId, std::move(log_key),
                    format::w6::ApplyKvOp::put, std::move(rec_0x43.value())});

  std::sort(deltas.begin(), deltas.end(), [](const auto& a, const auto& b) {
    if (a.cf_id != b.cf_id) return a.cf_id < b.cf_id;
    return std::lexicographical_compare(a.key.begin(), a.key.end(),
                                        b.key.begin(), b.key.end());
  });
  for (const auto& d : deltas) {
    cf_kv_0x43_0x45_[d.key] = d.value;
  }

  stream_tips_[event.body.stream_id] = {event.body.origin_cluster_uuid, repo_id,
                                        event.body.stream_sequence, event_id};

  AppendedHfevOutcome out;
  out.event_id = event_id;
  out.stream_sequence = event.body.stream_sequence;
  out.kv_deltas_0x43_to_0x45 = std::move(deltas);
  return ReviewResult<AppendedHfevOutcome>::success(std::move(out));
}

ReviewError HfevEventLogEngine::replay_from_0x43_kv(
    const std::map<Bytes, Bytes>& cf_version_refs_kv) {
  HfevEventLogEngine scratch(signer_registry_, pinned_live_scope_, auth_port_);
  for (const auto& [k, v] : cf_version_refs_kv) {
    if (k.empty() || k.front() != kHfevStreamLogPrefix0x43) continue;
    if (k.size() != 57U) {
      return {ReviewErrc::format_invalid, {}, "malformed 0x43 log key length"};
    }
    auto dec = decode_hfev_log_record_0x43(v);
    if (!dec) return dec.error();
    const Bytes expected_k = make_cf_hfev_log_key_0x43(
        dec.value().first.body.repository_id, dec.value().first.body.stream_id,
        dec.value().first.body.stream_sequence);
    if (k != expected_k) {
      return {ReviewErrc::format_invalid, {},
              "0x43 key does not match decoded HFEV identity"};
    }
    auto app = scratch.append_raw_event(dec.value().first, dec.value().second);
    if (!app) return app.error();
  }

  std::lock_guard<std::mutex> lock(mu_);
  dr_origin_cluster_uuid_ = scratch.dr_origin_cluster_uuid_;
  stream_tips_ = std::move(scratch.stream_tips_);
  mrs_ = std::move(scratch.mrs_);
  threads_ = std::move(scratch.threads_);
  approvals_ = std::move(scratch.approvals_);
  checks_ = std::move(scratch.checks_);
  trains_ = std::move(scratch.trains_);
  cf_kv_0x43_0x45_ = std::move(scratch.cf_kv_0x43_0x45_);
  return {};
}

std::optional<MaterializedMergeRequestV21>
HfevEventLogEngine::get_merge_request(const Uuid& repository_id,
                                      const Uuid& mr_id) const {
  std::lock_guard<std::mutex> lock(mu_);
  const auto it = mrs_.find(std::make_pair(repository_id, mr_id));
  return it == mrs_.end() ? std::nullopt : std::make_optional(it->second);
}

std::vector<MaterializedReviewThreadV21>
HfevEventLogEngine::list_review_threads(const Uuid& repository_id,
                                        const Uuid& mr_id) const {
  std::lock_guard<std::mutex> lock(mu_);
  std::vector<MaterializedReviewThreadV21> out;
  for (const auto& [k, th] : threads_) {
    if (k.first == repository_id && th.mr_id == mr_id) out.push_back(th);
  }
  return out;
}

std::vector<MaterializedApprovalRecordV21> HfevEventLogEngine::list_approvals(
    const Uuid& repository_id, const Uuid& mr_id) const {
  std::lock_guard<std::mutex> lock(mu_);
  std::vector<MaterializedApprovalRecordV21> out;
  for (const auto& [k, ap] : approvals_) {
    if (k.first == repository_id && ap.mr_id == mr_id) out.push_back(ap);
  }
  return out;
}

std::vector<MaterializedCheckRecordV21> HfevEventLogEngine::list_checks(
    const Uuid& repository_id) const {
  std::lock_guard<std::mutex> lock(mu_);
  std::vector<MaterializedCheckRecordV21> out;
  for (const auto& [k, ck] : checks_) {
    if (k.first == repository_id) out.push_back(ck);
  }
  return out;
}

std::vector<MaterializedTrainRecordV21> HfevEventLogEngine::list_train_records(
    const Uuid& repository_id, const Uuid& mr_id) const {
  std::lock_guard<std::mutex> lock(mu_);
  std::vector<MaterializedTrainRecordV21> out;
  for (const auto& [k, tr] : trains_) {
    if (k.first == repository_id && tr.mr_id == mr_id) out.push_back(tr);
  }
  return out;
}

std::map<Bytes, Bytes> HfevEventLogEngine::materialized_cf_kv() const {
  std::lock_guard<std::mutex> lock(mu_);
  return cf_kv_0x43_0x45_;
}

Digest256 HfevEventLogEngine::compute_projection_digest() const {
  std::lock_guard<std::mutex> lock(mu_);
  platform::crypto::Blake3Hasher h;
  h.update(kReviewProjDomain);
  h.update_le32(static_cast<std::uint32_t>(cf_kv_0x43_0x45_.size()));
  for (const auto& [k, v] : cf_kv_0x43_0x45_) {
    h.update_le16(static_cast<std::uint16_t>(k.size()));
    h.update(k);
    h.update_le32(static_cast<std::uint32_t>(v.size()));
    h.update(v);
  }
  return h.finalize();
}

}  // namespace harnessfs::git::review
