#include <harnessfs/git/receive/receive_pack_service.hpp>

#include <harnessfs/git/oid/sha1dc.hpp>
#include <harnessfs/platform/crypto/blake3.hpp>
#include <harnessfs/platform/crypto/sha256.hpp>

#include <zlib.h>

#include <algorithm>
#include <array>
#include <charconv>
#include <cstring>
#include <deque>
#include <limits>
#include <set>
#include <tuple>
#include <unordered_set>
#include <utility>

namespace harnessfs::git::receive {
namespace {

inline constexpr Byte kAnnotatedTagRefKvPrefix0x47 = 0x47U;
inline constexpr std::size_t kMaxReceivePktLineBytes = 65520U;
inline constexpr std::size_t kMaxReceiveSidebandChunk = 65515U;

template <std::size_t N>
[[nodiscard]] bool is_all_zero_arr(const std::array<Byte, N>& a) noexcept {
  return std::all_of(a.begin(), a.end(), [](Byte b) { return b == 0U; });
}

[[nodiscard]] Bytes to_bytes_vec(std::string_view sv) {
  return Bytes(reinterpret_cast<const Byte*>(sv.data()),
               reinterpret_cast<const Byte*>(sv.data()) + sv.size());
}

[[nodiscard]] std::string bytes_to_hex(std::span<const Byte> data) {
  static constexpr char kHex[] = "0123456789abcdef";
  std::string out;
  out.reserve(data.size() * 2U);
  for (const Byte b : data) {
    out.push_back(kHex[(b >> 4U) & 0x0FU]);
    out.push_back(kHex[b & 0x0FU]);
  }
  return out;
}

[[nodiscard]] std::optional<Bytes> hex_to_bytes(std::string_view hex) {
  if ((hex.size() % 2U) != 0U) return std::nullopt;
  const auto nib = [](char c) -> int {
    if (c >= '0' && c <= '9') return c - '0';
    if (c >= 'a' && c <= 'f') return 10 + (c - 'a');
    if (c >= 'A' && c <= 'F') return 10 + (c - 'A');
    return -1;
  };
  Bytes out(hex.size() / 2U);
  for (std::size_t i = 0U; i != out.size(); ++i) {
    const int hi = nib(hex[i * 2U]);
    const int lo = nib(hex[i * 2U + 1U]);
    if (hi < 0 || lo < 0) return std::nullopt;
    out[i] = static_cast<Byte>((hi << 4) | lo);
  }
  return out;
}

inline void write_hex4(std::size_t len, Byte out[4]) noexcept {
  static constexpr char kHex[] = "0123456789abcdef";
  out[0] = static_cast<Byte>(kHex[(len >> 12U) & 0x0FU]);
  out[1] = static_cast<Byte>(kHex[(len >> 8U) & 0x0FU]);
  out[2] = static_cast<Byte>(kHex[(len >> 4U) & 0x0FU]);
  out[3] = static_cast<Byte>(kHex[len & 0x0FU]);
}

void append_pkt_text(Bytes& dst, std::string_view text) {
  const std::size_t total = 4U + text.size();
  Byte hdr[4]{};
  write_hex4(total, hdr);
  dst.insert(dst.end(), hdr, hdr + 4U);
  dst.insert(dst.end(), reinterpret_cast<const Byte*>(text.data()),
             reinterpret_cast<const Byte*>(text.data()) + text.size());
}

void append_pkt_flush(Bytes& dst) {
  dst.insert(dst.end(), {'0', '0', '0', '0'});
}

void append_sideband_64k(Bytes& dst, std::uint8_t band,
                         std::span<const Byte> payload) {
  std::size_t off = 0U;
  while (off < payload.size()) {
    const std::size_t step =
        std::min<std::size_t>(kMaxReceiveSidebandChunk, payload.size() - off);
    Byte hdr[4]{};
    write_hex4(5U + step, hdr);
    dst.insert(dst.end(), hdr, hdr + 4U);
    dst.push_back(band);
    dst.insert(dst.end(),
               payload.begin() + static_cast<std::ptrdiff_t>(off),
               payload.begin() + static_cast<std::ptrdiff_t>(off + step));
    off += step;
  }
}

struct PktSlice {
  bool is_flush{false};
  std::span<const Byte> data{};
};

[[nodiscard]] std::optional<PktSlice> read_next_pkt(
    std::span<const Byte> wire, std::size_t& pos) noexcept {
  if (pos + 4U > wire.size()) return std::nullopt;
  const auto nib = [](Byte b) -> int {
    if (b >= static_cast<Byte>('0') && b <= static_cast<Byte>('9')) {
      return static_cast<int>(b - static_cast<Byte>('0'));
    }
    if (b >= static_cast<Byte>('a') && b <= static_cast<Byte>('f')) {
      return 10 + static_cast<int>(b - static_cast<Byte>('a'));
    }
    if (b >= static_cast<Byte>('A') && b <= static_cast<Byte>('F')) {
      return 10 + static_cast<int>(b - static_cast<Byte>('A'));
    }
    return -1;
  };
  const int n0 = nib(wire[pos]);
  const int n1 = nib(wire[pos + 1U]);
  const int n2 = nib(wire[pos + 2U]);
  const int n3 = nib(wire[pos + 3U]);
  if (n0 < 0 || n1 < 0 || n2 < 0 || n3 < 0) return std::nullopt;
  const std::size_t len =
      static_cast<std::size_t>((n0 << 12) | (n1 << 8) | (n2 << 4) | n3);
  if (len == 0U) {
    pos += 4U;
    return PktSlice{true, {}};
  }
  if (len < 4U || len > kMaxReceivePktLineBytes || pos + len > wire.size()) {
    return std::nullopt;
  }
  const auto body = wire.subspan(pos + 4U, len - 4U);
  pos += len;
  return PktSlice{false, body};
}

[[nodiscard]] bool is_zero_oid_hex(std::string_view hex,
                                   format::w6::GitOidAlg alg) noexcept {
  const std::size_t expected =
      (alg == format::w6::GitOidAlg::sha1) ? 40U : 64U;
  if (hex.size() != expected) return false;
  return std::all_of(hex.begin(), hex.end(), [](char c) { return c == '0'; });
}

[[nodiscard]] format::w6::GitOidV21 make_zero_git_oid(
    format::w6::GitOidAlg alg) {
  return {alg, Bytes(alg == format::w6::GitOidAlg::sha1 ? 20U : 32U, 0U)};
}

[[nodiscard]] std::optional<std::uint64_t> parse_u64_strict(
    std::string_view sv) noexcept {
  if (sv.empty()) return std::nullopt;
  std::uint64_t val = 0ULL;
  const auto [ptr, ec] =
      std::from_chars(sv.data(), sv.data() + sv.size(), val);
  if (ec != std::errc{} || ptr != sv.data() + sv.size()) return std::nullopt;
  return val;
}

[[nodiscard]] Bytes make_tag_ref_kv_key_0x47(const Uuid& repo_id,
                                             std::string_view ref_name) {
  Bytes k;
  k.reserve(1U + repo_id.size() + ref_name.size());
  k.push_back(kAnnotatedTagRefKvPrefix0x47);
  k.insert(k.end(), repo_id.begin(), repo_id.end());
  k.insert(k.end(), reinterpret_cast<const Byte*>(ref_name.data()),
           reinterpret_cast<const Byte*>(ref_name.data()) + ref_name.size());
  return k;
}

[[nodiscard]] bool wildcard_branch_match(std::string_view pattern,
                                         std::string_view ref_name) noexcept {
  if (pattern == ref_name) return true;
  if (!pattern.empty() && pattern.back() == '*') {
    const std::string_view pfx = pattern.substr(0U, pattern.size() - 1U);
    return ref_name.starts_with(pfx);
  }
  return false;
}

}  // namespace

// --- ReceivePolicyRegistry ---

ReceivePolicyRegistry::ReceivePolicyRegistry(
    std::array<Byte, 32> nonce_hmac_key)
    : hmac_key_(nonce_hmac_key) {
  if (is_all_zero_arr(hmac_key_)) {
    for (std::size_t i = 0U; i != hmac_key_.size(); ++i) {
      hmac_key_[i] = static_cast<Byte>(0x5AU ^ static_cast<Byte>(i * 7U + 3U));
    }
  }
}

void ReceivePolicyRegistry::set_protected_branch_rule(
    const Uuid& repository_id, const policy::ProtectedBranchRuleV21& rule) {
  std::lock_guard<std::mutex> lock(mu_);
  auto& vec = branch_rules_[repository_id];
  for (auto& existing : vec) {
    if (existing.branch_pattern == rule.branch_pattern) {
      existing = rule;
      return;
    }
  }
  vec.push_back(rule);
}

void ReceivePolicyRegistry::set_group_membership_snapshot(
    const Uuid& repository_id,
    const policy::FrozenGroupMembershipSnapshot& snapshot) {
  std::lock_guard<std::mutex> lock(mu_);
  groups_[repository_id] = snapshot;
}

void ReceivePolicyRegistry::restrict_ref_push_to_principals(
    const Uuid& repository_id,
    std::string_view ref_prefix,
    std::span<const Digest256> allowed_principals) {
  std::lock_guard<std::mutex> lock(mu_);
  ref_push_acls_[repository_id][std::string(ref_prefix)].assign(
      allowed_principals.begin(), allowed_principals.end());
}

bool ReceivePolicyRegistry::is_principal_allowed_for_ref(
    const Uuid& repository_id,
    std::string_view ref_name,
    const Digest256& principal_id) const {
  std::lock_guard<std::mutex> lock(mu_);
  const auto rit = ref_push_acls_.find(repository_id);
  if (rit == ref_push_acls_.end()) return true;

  std::size_t best_len = 0U;
  const std::vector<Digest256>* best_allow = nullptr;
  for (const auto& [pfx, allowed] : rit->second) {
    if (ref_name == pfx || ref_name.starts_with(pfx)) {
      if (best_allow == nullptr || pfx.size() >= best_len) {
        best_len = pfx.size();
        best_allow = &allowed;
      }
    }
  }
  if (best_allow == nullptr) return true;
  return std::find(best_allow->begin(), best_allow->end(), principal_id) !=
         best_allow->end();
}

std::optional<policy::ProtectedBranchRuleV21>
ReceivePolicyRegistry::match_protected_rule(const Uuid& repository_id,
                                            std::string_view ref_name) const {
  std::lock_guard<std::mutex> lock(mu_);
  const auto it = branch_rules_.find(repository_id);
  if (it == branch_rules_.end()) return std::nullopt;
  std::optional<policy::ProtectedBranchRuleV21> matched;
  for (const auto& r : it->second) {
    const std::string_view pat(
        reinterpret_cast<const char*>(r.branch_pattern.data()),
        r.branch_pattern.size());
    if (wildcard_branch_match(pat, ref_name)) {
      matched = r;
    }
  }
  return matched;
}

policy::FrozenGroupMembershipSnapshot ReceivePolicyRegistry::group_snapshot(
    const Uuid& repository_id) const {
  std::lock_guard<std::mutex> lock(mu_);
  const auto it = groups_.find(repository_id);
  return it == groups_.end() ? policy::FrozenGroupMembershipSnapshot{1ULL}
                             : it->second;
}

std::string ReceivePolicyRegistry::mint_advertisement_nonce(
    const Uuid& repository_id,
    const AuthorityScope& scope,
    const Digest256& policy_root,
    std::uint64_t issued_at_s,
    std::uint64_t ttl_s,
    const std::map<std::string, std::uint64_t>& ref_generations) const {
  format::Writer w(256U + ref_generations.size() * 48U);
  w.u8(1U);
  w.fixed(repository_id);
  w.fixed(scope.authority_scope_id);
  w.u64(scope.authority_epoch);
  w.fixed(policy_root);
  w.u64(issued_at_s);
  w.u64(issued_at_s + ttl_s);
  w.u32(static_cast<std::uint32_t>(ref_generations.size()));
  for (const auto& [rname, gen] : ref_generations) {
    w.var16(to_bytes_vec(rname));
    w.u64(gen);
  }
  const Bytes body = std::move(w).take();
  const auto mac = platform::crypto::hmac_sha256(hmac_key_, body);
  if (!mac) return {};

  Bytes full = body;
  full.insert(full.end(), mac.value().begin(), mac.value().end());
  return bytes_to_hex(full);
}

ReceivePackErrc ReceivePolicyRegistry::verify_advertisement_nonce(
    std::string_view token,
    const Uuid& expected_repository_id,
    const AuthorityScope& expected_scope,
    const Digest256& current_policy_root,
    std::uint64_t now_s,
    std::map<std::string, std::uint64_t>& out_expected_generations) const {
  auto decoded = hex_to_bytes(token);
  if (!decoded.has_value() || decoded->size() < 32U + 113U) {
    return ReceivePackErrc::invalid_or_expired_adv_nonce;
  }
  const std::size_t body_len = decoded->size() - 32U;
  const std::span<const Byte> body(decoded->data(), body_len);
  const std::span<const Byte> claimed_mac(decoded->data() + body_len, 32U);

  const auto expected_mac = platform::crypto::hmac_sha256(hmac_key_, body);
  if (!expected_mac) return ReceivePackErrc::invalid_or_expired_adv_nonce;
  Byte diff = 0U;
  for (std::size_t i = 0U; i != 32U; ++i) {
    diff |= static_cast<Byte>(expected_mac.value()[i] ^ claimed_mac[i]);
  }
  if (diff != 0U) return ReceivePackErrc::invalid_or_expired_adv_nonce;

  format::detail::Reader r(body);
  Byte ver = 0U;
  Uuid repo{};
  Digest256 scope_id{};
  std::uint64_t epoch = 0ULL;
  Digest256 pol_root{};
  std::uint64_t issued = 0ULL;
  std::uint64_t expires = 0ULL;
  std::uint32_t count = 0U;
  if (!r.u8(ver) || ver != 1U || !r.fixed(repo) || !r.fixed(scope_id) ||
      !r.u64(epoch) || !r.fixed(pol_root) || !r.u64(issued) ||
      !r.u64(expires) || !r.u32(count) || count > 65535U) {
    return ReceivePackErrc::invalid_or_expired_adv_nonce;
  }
  if (repo != expected_repository_id ||
      scope_id != expected_scope.authority_scope_id ||
      epoch != expected_scope.authority_epoch || now_s > expires) {
    return ReceivePackErrc::invalid_or_expired_adv_nonce;
  }
  if (pol_root != current_policy_root) {
    return ReceivePackErrc::stale_policy_root_in_nonce;
  }

  out_expected_generations.clear();
  for (std::uint32_t i = 0U; i != count; ++i) {
    Bytes rname;
    std::uint64_t gen = 0ULL;
    if (!r.var16(rname, 1024U) || !r.u64(gen)) {
      return ReceivePackErrc::invalid_or_expired_adv_nonce;
    }
    out_expected_generations.emplace(
        std::string(reinterpret_cast<const char*>(rname.data()), rname.size()),
        gen);
  }
  if (r.remaining() != 0U) {
    return ReceivePackErrc::invalid_or_expired_adv_nonce;
  }
  return ReceivePackErrc::none;
}

// --- ReceivePackService ---

ReceivePackService::ReceivePackService(
    ingest::QuarantineAdmissionTracker& quarantine_tracker,
    ingest::QuarantinedRepositoryCasStore& cas_store,
    publication::RepositoryTxnStateMachine& state_machine,
    publication::PublicationCoordinatorV2& publication_coordinator,
    const ReceivePolicyRegistry& policy_registry,
    const policy::ClusterSecurityTrustStore* trust_store) noexcept
    : quarantine_tracker_(quarantine_tracker),
      cas_store_(cas_store),
      state_machine_(state_machine),
      publication_coordinator_(publication_coordinator),
      policy_registry_(policy_registry),
      trust_store_(trust_store) {}

ReceiveAdvertisementBundle ReceivePackService::advertise_refs(
    const ReceivePackContext& ctx, std::uint64_t nonce_ttl_s) const {
  ReceiveAdvertisementBundle bundle;
  bundle.policy_root = ctx.expected_policy_root;

  const auto live_refs = state_machine_.list_refs(ctx.repository_id);
  for (const auto& lr : live_refs) {
    const std::string rname(reinterpret_cast<const char*>(lr.ref_name.data()),
                            lr.ref_name.size());
    bundle.advertised_ref_generations.emplace(rname, lr.ref_generation);
  }

  bundle.signed_adv_nonce = policy_registry_.mint_advertisement_nonce(
      ctx.repository_id, ctx.authority_scope, ctx.expected_policy_root,
      ctx.now_unix_s, nonce_ttl_s, bundle.advertised_ref_generations);

  const std::string fmt_cap = (ctx.oid_alg == format::w6::GitOidAlg::sha1)
                                  ? "object-format=sha1"
                                  : "object-format=sha256";
  const std::string caps =
      "report-status report-status-v2 delete-refs side-band-64k quiet atomic "
      "ofs-delta push-options agent=harnessfs/2.1 " +
      fmt_cap;

  bool emitted_first = false;
  for (const auto& lr : live_refs) {
    const std::string rname(reinterpret_cast<const char*>(lr.ref_name.data()),
                            lr.ref_name.size());
    if (rname.starts_with(kReservedInternalRefPrefix)) continue;

    std::optional<format::w6::GitOidV21> git_oid;
    if (const auto tag_kv = state_machine_.get_projected_kv(
            publication::kCfVersionRefsId,
            make_tag_ref_kv_key_0x47(ctx.repository_id, rname));
        tag_kv.has_value() && tag_kv->size() == 32U) {
      Digest256 env_id{};
      std::copy_n(tag_kv->begin(), 32U, env_id.begin());
      if (const auto tb =
              cas_store_.bindings().find_by_native(oid::GitObjectKind::tag,
                                                   env_id);
          tb.has_value()) {
        git_oid = tb->oid_for(ctx.oid_alg);
      }
    }
    if (!git_oid.has_value()) {
      if (const auto cb = cas_store_.bindings().find_by_native(
              oid::GitObjectKind::commit, lr.commit_id);
          cb.has_value()) {
        git_oid = cb->oid_for(ctx.oid_alg);
      }
    }
    if (!git_oid.has_value()) continue;

    std::string line = oid::format_git_oid_hex(*git_oid) + " " + rname;
    if (!emitted_first) {
      line.push_back('\0');
      line.append(caps);
      emitted_first = true;
    }
    line.push_back('\n');
    append_pkt_text(bundle.wire_advertisement, line);
  }

  if (!emitted_first) {
    const std::string zero_hex(
        ctx.oid_alg == format::w6::GitOidAlg::sha1 ? 40U : 64U, '0');
    std::string line = zero_hex + " capabilities^{}";
    line.push_back('\0');
    line.append(caps).push_back('\n');
    append_pkt_text(bundle.wire_advertisement, line);
  }
  append_pkt_flush(bundle.wire_advertisement);
  return bundle;
}

ReceivePackOutcome ReceivePackService::handle_receive_pack(
    const ReceivePackContext& ctx, std::span<const Byte> request_wire) {
  ReceivePackOutcome out;
  if (is_all_zero_arr(ctx.repository_id) || is_all_zero_arr(ctx.principal_id) ||
      is_all_zero_arr(ctx.expected_policy_root) ||
      is_all_zero_arr(ctx.expected_security_root)) {
    out.code = ReceivePackErrc::invalid_argument;
    return out;
  }

  struct RawPushCmd {
    std::string ref_name{};
    bool is_create{false};
    bool is_delete{false};
    format::w6::GitOidV21 old_oid{};
    format::w6::GitOidV21 new_oid{};
  };

  std::vector<RawPushCmd> cmds;
  bool report_status = false;
  bool report_status_v2 = false;
  bool sideband_64k = false;
  bool atomic_mode = false;
  bool push_options_enabled = false;
  bool quiet_mode = false;

  std::size_t cursor = 0U;
  bool saw_cmd_flush = false;
  bool parsed_caps = false;

  while (cursor < request_wire.size()) {
    const auto pkt = read_next_pkt(request_wire, cursor);
    if (!pkt.has_value()) {
      out.code = ReceivePackErrc::malformed_pkt_stream;
      return out;
    }
    if (pkt->is_flush) {
      saw_cmd_flush = true;
      break;
    }
    if (cmds.size() >= format::w6::kMaxApplyRefUpdates) {
      out.code = ReceivePackErrc::malformed_pkt_stream;
      return out;
    }

    std::string_view sv(reinterpret_cast<const char*>(pkt->data.data()),
                        pkt->data.size());
    if (!sv.empty() && sv.back() == '\n') sv.remove_suffix(1U);
    if (!sv.empty() && sv.back() == '\r') sv.remove_suffix(1U);

    if (!parsed_caps) {
      const std::size_t nul = sv.find('\0');
      if (nul != std::string_view::npos) {
        const std::string_view caps_sv = sv.substr(nul + 1U);
        sv = sv.substr(0U, nul);
        std::size_t cp = 0U;
        while (cp < caps_sv.size()) {
          while (cp < caps_sv.size() && caps_sv[cp] == ' ') ++cp;
          const std::size_t sp = caps_sv.find(' ', cp);
          const std::string_view tok =
              (sp == std::string_view::npos) ? caps_sv.substr(cp)
                                             : caps_sv.substr(cp, sp - cp);
          cp = (sp == std::string_view::npos) ? caps_sv.size() : sp + 1U;
          if (tok == "report-status") report_status = true;
          else if (tok == "report-status-v2") {
            report_status = true;
            report_status_v2 = true;
          } else if (tok == "side-band-64k") sideband_64k = true;
          else if (tok == "atomic") atomic_mode = true;
          else if (tok == "push-options") push_options_enabled = true;
          else if (tok == "quiet") quiet_mode = true;
        }
      }
      parsed_caps = true;
    } else if (sv.find('\0') != std::string_view::npos) {
      out.code = ReceivePackErrc::malformed_pkt_stream;
      return out;
    }

    const std::size_t sp1 = sv.find(' ');
    if (sp1 == std::string_view::npos) {
      out.code = ReceivePackErrc::malformed_pkt_stream;
      return out;
    }
    const std::size_t sp2 = sv.find(' ', sp1 + 1U);
    if (sp2 == std::string_view::npos) {
      out.code = ReceivePackErrc::malformed_pkt_stream;
      return out;
    }

    const std::string_view old_hex = sv.substr(0U, sp1);
    const std::string_view new_hex = sv.substr(sp1 + 1U, sp2 - (sp1 + 1U));
    const std::string_view ref_sv = sv.substr(sp2 + 1U);
    if (old_hex == new_hex) {
      out.code = ReceivePackErrc::malformed_pkt_stream;
      return out;
    }

    RawPushCmd cmd;
    cmd.ref_name = std::string(ref_sv);
    if (is_zero_oid_hex(old_hex, ctx.oid_alg)) {
      cmd.is_create = true;
      cmd.old_oid = make_zero_git_oid(ctx.oid_alg);
    } else {
      auto o = oid::parse_git_oid_hex(old_hex);
      if (!o || o.value().alg != ctx.oid_alg) {
        out.code = ReceivePackErrc::malformed_pkt_stream;
        return out;
      }
      cmd.old_oid = std::move(o.value());
    }

    if (is_zero_oid_hex(new_hex, ctx.oid_alg)) {
      cmd.is_delete = true;
      cmd.new_oid = make_zero_git_oid(ctx.oid_alg);
    } else {
      auto n = oid::parse_git_oid_hex(new_hex);
      if (!n || n.value().alg != ctx.oid_alg) {
        out.code = ReceivePackErrc::malformed_pkt_stream;
        return out;
      }
      cmd.new_oid = std::move(n.value());
    }
    cmds.push_back(std::move(cmd));
  }

  if (!saw_cmd_flush || cmds.empty()) {
    out.code = ReceivePackErrc::malformed_pkt_stream;
    return out;
  }

  out.atomic_requested = atomic_mode;
  out.report_status_v2 = report_status_v2;
  out.sideband_64k = sideband_64k;
  (void)quiet_mode;

  // Parse push-options section if negotiated.
  std::optional<std::uint64_t> global_expected_gen;
  std::map<std::string, std::uint64_t> per_ref_expected_gen;
  std::optional<std::string> adv_nonce_token;
  ReceivePackErrc push_opt_err = ReceivePackErrc::none;

  if (push_options_enabled) {
    bool saw_opt_flush = false;
    while (cursor < request_wire.size()) {
      const auto pkt = read_next_pkt(request_wire, cursor);
      if (!pkt.has_value()) {
        out.code = ReceivePackErrc::malformed_pkt_stream;
        return out;
      }
      if (pkt->is_flush) {
        saw_opt_flush = true;
        break;
      }
      if (out.push_options.size() >= 64U) {
        out.code = ReceivePackErrc::invalid_push_option;
        return out;
      }
      std::string_view opt_sv(reinterpret_cast<const char*>(pkt->data.data()),
                              pkt->data.size());
      if (!opt_sv.empty() && opt_sv.back() == '\n') opt_sv.remove_suffix(1U);
      if (!opt_sv.empty() && opt_sv.back() == '\r') opt_sv.remove_suffix(1U);
      if (opt_sv.find('\0') != std::string_view::npos) {
        out.code = ReceivePackErrc::invalid_push_option;
        return out;
      }
      out.push_options.emplace_back(opt_sv);

      if (opt_sv.starts_with("hfs-expected-gen=")) {
        const auto g = parse_u64_strict(opt_sv.substr(17U));
        if (!g.has_value()) {
          push_opt_err = ReceivePackErrc::invalid_push_option;
        } else {
          global_expected_gen = *g;
        }
      } else if (opt_sv.starts_with("hfs-expected-gen:")) {
        const std::string_view rest = opt_sv.substr(17U);
        const std::size_t eq = rest.find('=');
        if (eq == std::string_view::npos || eq == 0U) {
          push_opt_err = ReceivePackErrc::invalid_push_option;
        } else {
          const auto g = parse_u64_strict(rest.substr(eq + 1U));
          if (!g.has_value()) {
            push_opt_err = ReceivePackErrc::invalid_push_option;
          } else {
            per_ref_expected_gen[std::string(rest.substr(0U, eq))] = *g;
          }
        }
      } else if (opt_sv.starts_with("hfs-adv-nonce=")) {
        adv_nonce_token = std::string(opt_sv.substr(14U));
      }
    }
    if (!saw_opt_flush) {
      out.code = ReceivePackErrc::malformed_pkt_stream;
      return out;
    }
  }

  const std::span<const Byte> trailing_pack = request_wire.subspan(cursor);

  const auto build_wire_report = [&]() {
    out.wire_response.clear();
    if (!report_status && !sideband_64k) return;

    Bytes status_pkts;
    append_pkt_text(status_pkts, "unpack " + out.unpack_message + "\n");
    for (const auto& st : out.ref_statuses) {
      if (report_status_v2) {
        append_pkt_text(status_pkts, "option refname " + st.ref_name + "\n");
        append_pkt_text(status_pkts,
                        "option old-oid " +
                            oid::format_git_oid_hex(st.old_oid) + "\n");
        if (st.accepted) {
          append_pkt_text(status_pkts,
                          "option new-oid " +
                              oid::format_git_oid_hex(st.new_oid) + "\n");
          if (st.forced_update) {
            append_pkt_text(status_pkts, "option forced-update\n");
          }
        } else {
          append_pkt_text(status_pkts,
                          "option status " + st.rejection_reason + "\n");
        }
      } else {
        if (st.accepted) {
          append_pkt_text(status_pkts, "ok " + st.ref_name + "\n");
        } else {
          append_pkt_text(
              status_pkts,
              "ng " + st.ref_name + " " + st.rejection_reason + "\n");
        }
      }
    }
    append_pkt_flush(status_pkts);

    if (sideband_64k) {
      append_sideband_64k(out.wire_response, 1U, status_pkts);
      append_pkt_flush(out.wire_response);
    } else {
      out.wire_response = std::move(status_pkts);
    }
  };

  out.ref_statuses.reserve(cmds.size());
  for (const auto& c : cmds) {
    out.ref_statuses.push_back(
        {c.ref_name, c.old_oid, c.new_oid, false, false, 0ULL, {}});
  }

  if (!cas_store_.authorize_repository_ingest(
          ctx.principal_id, ctx.authority_scope, ctx.repository_id)) {
    out.code = ReceivePackErrc::unauthorized_principal;
    out.unpack_ok = false;
    out.unpack_message = "permission-denied";
    for (auto& st : out.ref_statuses) {
      st.rejection_reason = "unauthorized repository push";
    }
    build_wire_report();
    return out;
  }

  if (push_opt_err != ReceivePackErrc::none) {
    out.code = push_opt_err;
    out.unpack_ok = true;
    for (auto& st : out.ref_statuses) {
      st.rejection_reason = "invalid hfs-expected-gen push-option";
    }
    build_wire_report();
    return out;
  }

  std::map<std::string, std::uint64_t> nonce_generations;
  bool has_nonce_generations = false;
  if (adv_nonce_token.has_value()) {
    const auto nrc = policy_registry_.verify_advertisement_nonce(
        *adv_nonce_token, ctx.repository_id, ctx.authority_scope,
        ctx.expected_policy_root, ctx.now_unix_s, nonce_generations);
    if (nrc != ReceivePackErrc::none) {
      out.code = nrc;
      out.unpack_ok = true;
      for (auto& st : out.ref_statuses) {
        st.rejection_reason =
            (nrc == ReceivePackErrc::stale_policy_root_in_nonce)
                ? "stale policy_root since ref advertisement"
                : "invalid or expired advertisement nonce";
      }
      build_wire_report();
      return out;
    }
    has_nonce_generations = true;
  }

  if (global_expected_gen.has_value() && cmds.size() != 1U &&
      per_ref_expected_gen.empty()) {
    out.code = ReceivePackErrc::invalid_push_option;
    out.unpack_ok = true;
    for (auto& st : out.ref_statuses) {
      st.rejection_reason =
          "unqualified hfs-expected-gen requires single-ref push";
    }
    build_wire_report();
    return out;
  }

  // Step 1: Quarantined packfile verification via GIT-004 BEFORE evaluating
  // ref mutations (any pack error aborts cleanly with 0 refs mutated!).
  const bool any_non_delete = std::any_of(
      cmds.begin(), cmds.end(), [](const RawPushCmd& c) { return !c.is_delete; });

  std::optional<ingest::PackIngestReport> pack_report;
  if (!trailing_pack.empty()) {
    ingest::PackIngestRequest preq;
    preq.repository_id = ctx.repository_id;
    preq.authority_scope = ctx.authority_scope;
    preq.principal_id = ctx.principal_id;
    preq.oid_alg = ctx.oid_alg;
    preq.pack_bytes = trailing_pack;
    preq.allow_thin_pack = true;
    for (const auto& c : cmds) {
      if (!c.is_delete) {
        std::optional<oid::GitObjectKind> req_kind;
        if (c.ref_name.starts_with("refs/heads/")) {
          req_kind = oid::GitObjectKind::commit;
        }
        preq.expected_targets.push_back({c.ref_name, c.new_oid, req_kind});
      }
    }

    ingest::QuarantinePackIngestor ingestor(quarantine_tracker_);
    auto pres = ingestor.ingest_pack(preq, cas_store_);
    Bytes augmented_pack_buf;
    if (!pres &&
        pres.error().code == ingest::PackIngestErrc::malformed_tree_object) {
      // Incremental Git pushes omit unchanged ancestor subtrees already in the
      // repository. Because QuarantinePackIngestor verifies checksum, delta
      // limits, SHA1DC, and full closure BEFORE staging HFDT tries (which need
      // child directory subtree_entries), append authorized external repo trees
      // after the original entries (preserving all OFS_DELTA offsets) and retry.
      const std::size_t hash_len =
          (ctx.oid_alg == format::w6::GitOidAlg::sha1) ? 20U : 32U;
      if (trailing_pack.size() >= 12U + hash_len &&
          trailing_pack[0] == 'P' && trailing_pack[1] == 'A' &&
          trailing_pack[2] == 'C' && trailing_pack[3] == 'K') {
        std::vector<Bytes> ext_tree_bodies;
        std::set<Digest256> seen_commits;
        std::set<Digest256> seen_dirs;
        std::deque<Digest256> commit_q;
        std::deque<Digest256> dir_q;
        for (const auto& lr : state_machine_.list_refs(ctx.repository_id)) {
          if (seen_commits.insert(lr.commit_id).second) {
            commit_q.push_back(lr.commit_id);
          }
        }
        while (!commit_q.empty()) {
          const Digest256 cid = commit_q.front();
          commit_q.pop_front();
          const auto cr = cas_store_.commits().get_commit(cid);
          if (!cr) continue;
          if (seen_dirs.insert(cr.value().tree_root).second) {
            dir_q.push_back(cr.value().tree_root);
          }
          for (const auto& p : cr.value().parents) {
            if (seen_commits.insert(p).second) commit_q.push_back(p);
          }
        }
        while (!dir_q.empty()) {
          const Digest256 did = dir_q.front();
          dir_q.pop_front();
          if (const auto tb = cas_store_.bindings().find_by_native(
                  oid::GitObjectKind::tree, did);
              tb.has_value()) {
            const auto ext = cas_store_.resolve_authorized_external_object(
                ctx.principal_id, ctx.repository_id, tb->oid_for(ctx.oid_alg));
            if (ext.verdict == ingest::ExternalLookupVerdict::found_authorized &&
                ext.object.has_value()) {
              ext_tree_bodies.push_back(ext.object->raw_git_body);
            }
          }
          const auto ents = cas_store_.trees().list_entries(did);
          if (!ents) continue;
          for (const auto& ev : ents.value()) {
            if (ev.entry_kind == format::w6::HfdtEntryKind::dir &&
                seen_dirs.insert(ev.target_digest).second) {
              dir_q.push_back(ev.target_digest);
            }
          }
        }
        if (!ext_tree_bodies.empty()) {
          const std::uint32_t orig_n =
              (static_cast<std::uint32_t>(trailing_pack[8]) << 24U) |
              (static_cast<std::uint32_t>(trailing_pack[9]) << 16U) |
              (static_cast<std::uint32_t>(trailing_pack[10]) << 8U) |
              static_cast<std::uint32_t>(trailing_pack[11]);
          if (ext_tree_bodies.size() <= 250000U &&
              orig_n <= 250000U - static_cast<std::uint32_t>(ext_tree_bodies.size())) {
            augmented_pack_buf.assign(
                trailing_pack.begin(),
                trailing_pack.end() - static_cast<std::ptrdiff_t>(hash_len));
            const std::uint32_t new_n =
                orig_n + static_cast<std::uint32_t>(ext_tree_bodies.size());
            augmented_pack_buf[8] = static_cast<Byte>((new_n >> 24U) & 0xFFU);
            augmented_pack_buf[9] = static_cast<Byte>((new_n >> 16U) & 0xFFU);
            augmented_pack_buf[10] = static_cast<Byte>((new_n >> 8U) & 0xFFU);
            augmented_pack_buf[11] = static_cast<Byte>(new_n & 0xFFU);
            bool deflate_ok = true;
            for (const auto& tbody : ext_tree_bodies) {
              std::size_t rem = tbody.size();
              Byte b0 = static_cast<Byte>((2U << 4U) | (rem & 0x0FU));
              rem >>= 4U;
              if (rem != 0U) b0 |= 0x80U;
              augmented_pack_buf.push_back(b0);
              while (rem != 0U) {
                Byte bn = static_cast<Byte>(rem & 0x7FU);
                rem >>= 7U;
                if (rem != 0U) bn |= 0x80U;
                augmented_pack_buf.push_back(bn);
              }
              uLongf zlen = ::compressBound(static_cast<uLong>(tbody.size()));
              Bytes zbuf(static_cast<std::size_t>(zlen));
              if (::compress2(zbuf.data(), &zlen, tbody.data(),
                              static_cast<uLong>(tbody.size()),
                              Z_DEFAULT_COMPRESSION) != Z_OK) {
                deflate_ok = false;
                break;
              }
              augmented_pack_buf.insert(
                  augmented_pack_buf.end(), zbuf.begin(),
                  zbuf.begin() + static_cast<std::ptrdiff_t>(zlen));
            }
            if (deflate_ok) {
              if (ctx.oid_alg == format::w6::GitOidAlg::sha1) {
                oid::Sha1DcHasher h;
                h.update(augmented_pack_buf);
                const auto s1 = h.finalize();
                augmented_pack_buf.insert(augmented_pack_buf.end(),
                                          s1.standard_sha1.begin(),
                                          s1.standard_sha1.end());
              } else {
                const auto s2 = platform::crypto::sha256(augmented_pack_buf);
                if (s2) {
                  augmented_pack_buf.insert(augmented_pack_buf.end(),
                                            s2.value().begin(),
                                            s2.value().end());
                }
              }
              preq.pack_bytes = augmented_pack_buf;
              pres = ingestor.ingest_pack(preq, cas_store_);
            }
          }
        }
      }
    }
    if (!pres) {
      out.code = ReceivePackErrc::pack_quarantine_rejected;
      out.unpack_ok = false;
      out.unpack_message = "quarantine-integrity-failed";
      for (auto& st : out.ref_statuses) {
        st.rejection_reason = "unpacker error";
      }
      build_wire_report();
      return out;
    }
    pack_report = std::move(pres.value());
  } else if (any_non_delete) {
    if (!cas_store_.authorize_repository_ingest(
            ctx.principal_id, ctx.authority_scope, ctx.repository_id)) {
      out.code = ReceivePackErrc::pack_quarantine_rejected;
      out.unpack_ok = false;
      out.unpack_message = "unauthorized-ingest";
      for (auto& st : out.ref_statuses) st.rejection_reason = "unpacker error";
      build_wire_report();
      return out;
    }
    for (const auto& c : cmds) {
      if (c.is_delete) continue;
      const auto ext = cas_store_.resolve_authorized_external_object(
          ctx.principal_id, ctx.repository_id, c.new_oid);
      if (ext.verdict != ingest::ExternalLookupVerdict::found_authorized ||
          !ext.object.has_value() ||
          (c.ref_name.starts_with("refs/heads/") &&
           ext.object->kind != oid::GitObjectKind::commit)) {
        out.code = ReceivePackErrc::pack_quarantine_rejected;
        out.unpack_ok = false;
        out.unpack_message = "missing-target-object";
        for (auto& st : out.ref_statuses) st.rejection_reason = "unpacker error";
        build_wire_report();
        return out;
      }
    }
  }
  out.unpack_ok = true;
  out.unpack_message = "ok";

  // Step 2: Validate refnames, ACLs, frozen ABA generations, CAS old_oids,
  // post-txn prefix conflicts, and GIT-010 protected-branch/CODEOWNERS policies!
  const auto live_refs = state_machine_.list_refs(ctx.repository_id);
  std::map<std::string, publication::LiveRefRecordV21> live_by_name;
  for (const auto& lr : live_refs) {
    live_by_name.emplace(
        std::string(reinterpret_cast<const char*>(lr.ref_name.data()),
                    lr.ref_name.size()),
        lr);
  }

  const auto resolve_git_oid_to_hfcm_commit =
      [&](const format::w6::GitOidV21& oid,
          std::optional<Digest256>& out_tag_env) -> std::optional<Digest256> {
    out_tag_env.reset();
    auto bnd = cas_store_.bindings().find_by_git_oid(oid);
    if (!bnd.has_value()) return std::nullopt;
    if (bnd->object_kind == oid::GitObjectKind::commit) {
      return bnd->native_id;
    }
    if (bnd->object_kind == oid::GitObjectKind::tag) {
      out_tag_env = bnd->native_id;
      format::w6::GitOidV21 cur = oid;
      for (int depth = 0; depth < 16; ++depth) {
        auto cb = cas_store_.bindings().find_by_git_oid(cur);
        if (!cb.has_value()) return std::nullopt;
        if (cb->object_kind == oid::GitObjectKind::commit) {
          return cb->native_id;
        }
        if (cb->object_kind != oid::GitObjectKind::tag) return std::nullopt;
        auto env = cas_store_.envelopes().find(cb->native_id);
        if (!env.has_value()) return std::nullopt;
        auto pt = oid::parse_git_tag_body(env->original_alg, env->raw_body);
        if (!pt) return std::nullopt;
        cur = pt.value().target_oid;
      }
    }
    return std::nullopt;
  };

  const auto current_live_git_oid =
      [&](const std::string& rname,
          const publication::LiveRefRecordV21& lr)
      -> std::optional<format::w6::GitOidV21> {
    if (const auto tkv = state_machine_.get_projected_kv(
            publication::kCfVersionRefsId,
            make_tag_ref_kv_key_0x47(ctx.repository_id, rname));
        tkv.has_value() && tkv->size() == 32U) {
      Digest256 tid{};
      std::copy_n(tkv->begin(), 32U, tid.begin());
      if (const auto tb =
              cas_store_.bindings().find_by_native(oid::GitObjectKind::tag, tid);
          tb.has_value()) {
        return tb->oid_for(ctx.oid_alg);
      }
    }
    if (const auto cb = cas_store_.bindings().find_by_native(
            oid::GitObjectKind::commit, lr.commit_id);
        cb.has_value()) {
      return cb->oid_for(ctx.oid_alg);
    }
    return std::nullopt;
  };

  struct CandidateUpdate {
    std::size_t cmd_idx{0};
    format::w6::RefUpdateV2 ref_update{};
    std::optional<Digest256> tag_envelope_digest{};
    bool had_old_tag_kv{false};
    bool forced_non_ff{false};
  };

  std::vector<CandidateUpdate> candidates;
  candidates.reserve(cmds.size());
  bool saw_aba_mismatch = false;

  std::unordered_set<std::string> batch_seen_names;
  for (std::size_t i = 0U; i != cmds.size(); ++i) {
    const auto& cmd = cmds[i];
    auto& st = out.ref_statuses[i];

    if (!batch_seen_names.insert(cmd.ref_name).second) {
      st.rejection_reason = "duplicate ref in push batch";
      continue;
    }

    const auto rverr = validate_receive_ref_name(cmd.ref_name, false);
    if (rverr.code != RefValidationErrc::none) {
      st.rejection_reason =
          (rverr.code == RefValidationErrc::reserved_internal_namespace)
              ? "reserved refs/hfs-internal/ namespace"
              : "funny refname";
      continue;
    }

    if (!policy_registry_.is_principal_allowed_for_ref(
            ctx.repository_id, cmd.ref_name, ctx.principal_id)) {
      st.rejection_reason = "permission denied for ref";
      continue;
    }

    const auto live_it = live_by_name.find(cmd.ref_name);
    const std::uint64_t live_gen =
        (live_it == live_by_name.end()) ? 0ULL : live_it->second.ref_generation;

    // Check explicit ABA generation expectations (-o hfs-expected-gen or nonce).
    std::optional<std::uint64_t> expected_gen;
    if (const auto pit = per_ref_expected_gen.find(cmd.ref_name);
        pit != per_ref_expected_gen.end()) {
      expected_gen = pit->second;
    } else if (global_expected_gen.has_value()) {
      expected_gen = *global_expected_gen;
    } else if (has_nonce_generations) {
      const auto nit = nonce_generations.find(cmd.ref_name);
      expected_gen = (nit == nonce_generations.end()) ? 0ULL : nit->second;
    }

    if (expected_gen.has_value() && *expected_gen != live_gen) {
      st.rejection_reason = "stale ref_generation (ABA conflict)";
      saw_aba_mismatch = true;
      continue;
    }

    format::w6::RefUpdateV2 ru;
    ru.ref_name = to_bytes_vec(cmd.ref_name);
    ru.expected_policy_root = ctx.expected_policy_root;

    if (cmd.is_create) {
      if (live_it != live_by_name.end()) {
        st.rejection_reason = "ref already exists";
        continue;
      }
      ru.op = format::w6::RefUpdateOp::create;
      ru.expected_ref_gen = 0ULL;
    } else {
      if (live_it == live_by_name.end()) {
        st.rejection_reason = "lock fail (ref missing)";
        continue;
      }
      const auto live_goid = current_live_git_oid(cmd.ref_name, live_it->second);
      if (!live_goid.has_value() || *live_goid != cmd.old_oid) {
        st.rejection_reason = "stale info (old-oid mismatch)";
        continue;
      }
      ru.op = cmd.is_delete ? format::w6::RefUpdateOp::delete_ref
                            : format::w6::RefUpdateOp::cas;
      ru.expected_old_commit = live_it->second.commit_id;
      ru.expected_ref_gen = live_it->second.ref_generation;
    }

    std::optional<Digest256> tag_env;
    if (!cmd.is_delete) {
      if (cmd.ref_name.starts_with("refs/heads/")) {
        const auto nb = cas_store_.bindings().find_by_git_oid(cmd.new_oid);
        if (!nb.has_value() || nb->object_kind != oid::GitObjectKind::commit) {
          st.rejection_reason = "branch target must be a commit";
          continue;
        }
      }
      const auto new_hfcm = resolve_git_oid_to_hfcm_commit(cmd.new_oid, tag_env);
      if (!new_hfcm.has_value()) {
        st.rejection_reason = "missing target commit closure";
        continue;
      }
      ru.new_commit = *new_hfcm;
    }

    bool forced_non_ff = false;
    if (ru.op == format::w6::RefUpdateOp::cas) {
      const auto anc = cas_store_.commits().is_ancestor(
          *ru.expected_old_commit, *ru.new_commit);
      forced_non_ff = (!anc || !anc.value());
    }

    // Evaluate unified GIT-010 protected-branch & trusted-target CODEOWNERS policy!
    if (const auto rule_opt =
            policy_registry_.match_protected_rule(ctx.repository_id, cmd.ref_name);
        rule_opt.has_value()) {
      std::optional<policy::GitEnvelopeTrustVerdict> sig_verdict;
      if (!cmd.is_delete) {
        const std::string new_hex = oid::format_git_oid_hex(cmd.new_oid);
        const auto vit = ctx.commit_signature_verdicts_by_oid_hex.find(new_hex);
        if (vit != ctx.commit_signature_verdicts_by_oid_hex.end()) {
          sig_verdict = vit->second;
        }
      }

      const auto pol_err = policy::evaluate_direct_ref_push_policy_v21(
          *rule_opt, ru, cas_store_.commits(), sig_verdict);
      if (pol_err.code != policy::PolicyErrc::none) {
        if (pol_err.code == policy::PolicyErrc::force_push_prohibited) {
          st.rejection_reason = "non-fast-forward prohibited on protected ref";
        } else if (pol_err.code ==
                   policy::PolicyErrc::branch_deletion_prohibited) {
          st.rejection_reason = "deletion prohibited on protected ref";
        } else if (pol_err.code ==
                   policy::PolicyErrc::unverified_commit_signature) {
          st.rejection_reason = "unverified commit signature on protected ref";
        } else {
          st.rejection_reason = "protected branch hook declined";
        }
        continue;
      }

      // Trusted-target CODEOWNERS check when updating an existing protected branch
      // with require_codeowners_approval enabled!
      if (ru.op == format::w6::RefUpdateOp::cas &&
          rule_opt->require_codeowners_approval) {
        const auto old_c = cas_store_.commits().get_commit(*ru.expected_old_commit);
        const auto new_c = cas_store_.commits().get_commit(*ru.new_commit);
        if (!old_c || !new_c) {
          st.rejection_reason = "missing commit record for policy check";
          continue;
        }
        const auto blob_reader = [&](const Digest256& bcid)
            -> policy::PolicyResult<Bytes> {
          auto b = cas_store_.find_blob_payload(bcid);
          if (!b.has_value()) {
            return policy::PolicyResult<Bytes>::failure(
                policy::PolicyErrc::missing_codeowners_blob);
          }
          return policy::PolicyResult<Bytes>::success(std::move(*b));
        };
        const auto trusted_co = policy::load_trusted_target_codeowners(
            cas_store_.trees(), old_c.value().tree_root, blob_reader);
        if (!trusted_co) {
          st.rejection_reason = "trusted CODEOWNERS evaluation failed";
          continue;
        }
        if (trusted_co.value().has_value()) {
          const auto diff = cas_store_.trees().diff_trees(
              old_c.value().tree_root, new_c.value().tree_root);
          if (!diff) {
            st.rejection_reason = "tree diff failed";
            continue;
          }
          const auto groups = policy_registry_.group_snapshot(ctx.repository_id);
          std::set<Digest256> active_approvers;
          if (!rule_opt->prevent_author_self_approval) {
            active_approvers.insert(ctx.principal_id);
          }
          if (trust_store_ != nullptr && !ctx.attached_approvals.empty()) {
            const auto snap_pol = policy::build_trusted_policy_snapshot_v21(
                ru.ref_name, *ru.expected_old_commit, old_c.value().tree_root,
                *rule_opt, groups, cas_store_.trees(), blob_reader);
            if (snap_pol) {
              policy::MergeRequestPolicyInputV21 mrin;
              mrin.expected_scope = ctx.authority_scope;
              mrin.repository_id = ctx.repository_id;
              mrin.mr_id = ctx.client_uuid;
              mrin.current_mr_revision = 1ULL;
              mrin.mr_author_principal_id = ctx.principal_id;
              mrin.base_commit = *ru.expected_old_commit;
              mrin.head_commit = *ru.new_commit;
              mrin.candidate_tree = new_c.value().tree_root;
              mrin.approvals = ctx.attached_approvals;
              mrin.head_commit_signature_verdict = sig_verdict;
              const auto dec = policy::evaluate_merge_request_policy_v21(
                  snap_pol.value(), mrin, cas_store_.trees(), *trust_store_);
              if (dec && dec.value().allowed) {
                active_approvers.insert(dec.value().accepted_approvers.begin(),
                                        dec.value().accepted_approvers.end());
              }
            }
          }
          bool co_ok = true;
          for (const auto& chg : diff.value().changes) {
            const auto pe = policy::evaluate_codeowners_for_path(
                *trusted_co.value(), groups, chg.path);
            if (!pe) {
              co_ok = false;
              break;
            }
            for (const auto& req : pe.value().active_requirements) {
              if (req.optional_section || req.required_approvals == 0U) continue;
              std::uint32_t sat = 0U;
              for (const auto& ap : active_approvers) {
                if (req.eligible_principals.find(ap) !=
                    req.eligible_principals.end()) {
                  ++sat;
                }
              }
              if (sat < req.required_approvals) {
                co_ok = false;
                break;
              }
            }
            if (!co_ok) break;
          }
          if (!co_ok) {
            st.rejection_reason = "CODEOWNERS approval required";
            continue;
          }
        }
      }
    }

    const bool had_old_tag =
        state_machine_
            .get_projected_kv(
                publication::kCfVersionRefsId,
                make_tag_ref_kv_key_0x47(ctx.repository_id, cmd.ref_name))
            .has_value();
    candidates.push_back(
        {i, std::move(ru), tag_env, had_old_tag, forced_non_ff});
  }

  // Post-transaction ref file/directory hierarchy check across surviving candidates!
  if (!candidates.empty()) {
    std::vector<ProposedRefMutation> proposed;
    proposed.reserve(candidates.size());
    for (const auto& cand : candidates) {
      proposed.push_back(
          {cmds[cand.cmd_idx].ref_name, cmds[cand.cmd_idx].is_delete});
    }
    const auto herr = validate_post_txn_ref_hierarchy(live_refs, proposed);
    if (herr.code != RefValidationErrc::none) {
      if (atomic_mode) {
        for (const auto& cand : candidates) {
          out.ref_statuses[cand.cmd_idx].rejection_reason =
              "ref directory/file prefix conflict";
        }
        candidates.clear();
      } else {
        // Reject only the conflicting candidate(s) in non-atomic mode.
        std::vector<CandidateUpdate> filtered;
        std::vector<ProposedRefMutation> acc_muts;
        for (auto& cand : candidates) {
          auto trial = acc_muts;
          trial.push_back(
              {cmds[cand.cmd_idx].ref_name, cmds[cand.cmd_idx].is_delete});
          if (validate_post_txn_ref_hierarchy(live_refs, trial).code ==
              RefValidationErrc::none) {
            acc_muts = std::move(trial);
            filtered.push_back(std::move(cand));
          } else {
            out.ref_statuses[cand.cmd_idx].rejection_reason =
                "ref directory/file prefix conflict";
          }
        }
        candidates = std::move(filtered);
      }
    }
  }

  // Enforce atomic batch all-or-nothing rule (G-06)!
  if (atomic_mode && candidates.size() != cmds.size()) {
    for (const auto& cand : candidates) {
      out.ref_statuses[cand.cmd_idx].rejection_reason = "atomic push failed";
    }
    out.code = saw_aba_mismatch ? ReceivePackErrc::aba_generation_mismatch
                                : ReceivePackErrc::atomic_batch_aborted;
    build_wire_report();
    return out;
  }

  if (candidates.empty()) {
    out.code = saw_aba_mismatch ? ReceivePackErrc::aba_generation_mismatch
                                : ReceivePackErrc::all_refs_rejected;
    build_wire_report();
    return out;
  }

  // Step 3: Commit single linearizable CertifiedRootTxnV2 via GIT-002
  // PublicationCoordinatorV2!
  publication::PublicationRequestV2 pub_req;
  pub_req.repository_id = ctx.repository_id;
  pub_req.authority_scope = ctx.authority_scope;
  pub_req.principal_id = ctx.principal_id;
  pub_req.session_incarnation = ctx.session_incarnation;
  pub_req.client_uuid = ctx.client_uuid;
  if (is_all_zero_arr(pub_req.client_uuid)) {
    pub_req.client_uuid = ctx.repository_id;
  }
  pub_req.request_sequence = ctx.next_request_sequence;
  pub_req.capability_token = ctx.capability_token;
  pub_req.now_unix_s = ctx.now_unix_s;
  pub_req.expected_policy_root = ctx.expected_policy_root;
  pub_req.expected_security_root = ctx.expected_security_root;

  platform::ports::StorageShardTarget shard_tgt = ctx.default_shard_target;
  if (is_all_zero_arr(shard_tgt.node_uuid)) {
    shard_tgt.node_uuid = ctx.authority_scope.cluster_uuid;
  }
  if (is_all_zero_arr(shard_tgt.device_uuid)) {
    shard_tgt.device_uuid = ctx.repository_id;
  }

  if (pack_report.has_value()) {
    for (const auto& po : pack_report->published_objects) {
      if (po.kind == oid::GitObjectKind::blob) {
        auto payload = cas_store_.find_blob_payload(po.native_id);
        if (payload.has_value() && !payload->empty() &&
            payload->size() <= format::kMaximumLogicalRecord) {
          pub_req.blobs_to_stage.push_back(
              {po.native_id, 1ULL, std::move(*payload), shard_tgt});
        }
      } else if (po.kind == oid::GitObjectKind::tree) {
        auto nodes =
            cas_store_.trees().export_reachable_nodes(po.native_id, false);
        if (nodes) {
          for (const auto& n : nodes.value()) {
            pub_req.hfdt_nodes_to_stage.push_back(n);
          }
        }
      } else if (po.kind == oid::GitObjectKind::commit) {
        auto crec = cas_store_.commits().get_commit(po.native_id);
        if (crec) pub_req.commits_to_stage.push_back(std::move(crec.value()));
      }
    }
  }

  for (const auto& cand : candidates) {
    pub_req.ref_updates.push_back(cand.ref_update);
    const std::string& rname = cmds[cand.cmd_idx].ref_name;
    if (cand.tag_envelope_digest.has_value()) {
      Bytes val(cand.tag_envelope_digest->begin(),
                cand.tag_envelope_digest->end());
      pub_req.extra_kv_deltas.push_back(
          {publication::kCfVersionRefsId,
           make_tag_ref_kv_key_0x47(ctx.repository_id, rname),
           format::w6::ApplyKvOp::put, std::move(val)});
    } else if (cand.had_old_tag_kv) {
      pub_req.extra_kv_deltas.push_back(
          {publication::kCfVersionRefsId,
           make_tag_ref_kv_key_0x47(ctx.repository_id, rname),
           format::w6::ApplyKvOp::del, {}});
    }
  }

  auto pub_out = publication_coordinator_.publish(pub_req);
  if (!pub_out) {
    const std::string reason =
        (pub_out.error().code == publication::PublicationErrc::cas_conflict)
            ? "failed to update ref (CAS conflict)"
            : "publication transaction rejected";
    for (const auto& cand : candidates) {
      out.ref_statuses[cand.cmd_idx].rejection_reason = reason;
    }
    out.code = ReceivePackErrc::publication_txn_failed;
    build_wire_report();
    return out;
  }

  out.committed_raft_index = pub_out.value().commit_result.committed_index;
  for (const auto& cand : candidates) {
    auto& st = out.ref_statuses[cand.cmd_idx];
    st.accepted = true;
    st.forced_update = cand.forced_non_ff;
    if (!cmds[cand.cmd_idx].is_delete) {
      if (const auto lr =
              state_machine_.get_ref(ctx.repository_id, cand.ref_update.ref_name);
          lr.has_value()) {
        st.new_ref_generation = lr->ref_generation;
      }
    }
  }

  out.code = (candidates.size() == cmds.size())
                 ? ReceivePackErrc::none
                 : ReceivePackErrc::all_refs_rejected;
  if (candidates.size() < cmds.size()) out.code = ReceivePackErrc::none;
  build_wire_report();
  return out;
}

std::optional<DecodedReceiveStatusReport> decode_receive_pack_status_response(
    std::span<const Byte> wire_response,
    bool sideband_64k,
    bool report_status_v2) {
  Bytes inner;
  if (sideband_64k) {
    std::size_t pos = 0U;
    while (pos < wire_response.size()) {
      const auto pkt = read_next_pkt(wire_response, pos);
      if (!pkt.has_value()) return std::nullopt;
      if (pkt->is_flush) break;
      if (pkt->data.empty()) return std::nullopt;
      if (pkt->data[0] == 1U) {
        inner.insert(inner.end(), pkt->data.begin() + 1, pkt->data.end());
      } else if (pkt->data[0] == 3U) {
        return std::nullopt;
      }
    }
  } else {
    inner.assign(wire_response.begin(), wire_response.end());
  }

  DecodedReceiveStatusReport rep;
  std::size_t pos = 0U;
  std::optional<PerRefPushStatus> cur_v2;
  while (pos < inner.size()) {
    const auto pkt = read_next_pkt(inner, pos);
    if (!pkt.has_value()) return std::nullopt;
    if (pkt->is_flush) break;

    std::string_view ln(reinterpret_cast<const char*>(pkt->data.data()),
                        pkt->data.size());
    if (!ln.empty() && ln.back() == '\n') ln.remove_suffix(1U);
    if (!ln.empty() && ln.back() == '\r') ln.remove_suffix(1U);

    if (ln.starts_with("unpack ")) {
      rep.unpack_line = std::string(ln.substr(7U));
      continue;
    }

    if (!report_status_v2) {
      if (ln.starts_with("ok ")) {
        PerRefPushStatus st;
        st.ref_name = std::string(ln.substr(3U));
        st.accepted = true;
        rep.ref_results.push_back(std::move(st));
      } else if (ln.starts_with("ng ")) {
        const std::string_view rest = ln.substr(3U);
        const std::size_t sp = rest.find(' ');
        if (sp == std::string_view::npos) return std::nullopt;
        PerRefPushStatus st;
        st.ref_name = std::string(rest.substr(0U, sp));
        st.accepted = false;
        st.rejection_reason = std::string(rest.substr(sp + 1U));
        rep.ref_results.push_back(std::move(st));
      }
    } else {
      if (ln.starts_with("option refname ")) {
        if (cur_v2.has_value()) rep.ref_results.push_back(std::move(*cur_v2));
        cur_v2.emplace();
        cur_v2->ref_name = std::string(ln.substr(15U));
        cur_v2->accepted = true;
      } else if (cur_v2.has_value() && ln.starts_with("option old-oid ")) {
        if (auto o = oid::parse_git_oid_hex(ln.substr(15U))) {
          cur_v2->old_oid = std::move(o.value());
        }
      } else if (cur_v2.has_value() && ln.starts_with("option new-oid ")) {
        if (auto n = oid::parse_git_oid_hex(ln.substr(15U))) {
          cur_v2->new_oid = std::move(n.value());
        }
      } else if (cur_v2.has_value() && ln == "option forced-update") {
        cur_v2->forced_update = true;
      } else if (cur_v2.has_value() && ln.starts_with("option status ")) {
        cur_v2->accepted = false;
        cur_v2->rejection_reason = std::string(ln.substr(14U));
      }
    }
  }
  if (cur_v2.has_value()) rep.ref_results.push_back(std::move(*cur_v2));
  return rep;
}

}  // namespace harnessfs::git::receive
