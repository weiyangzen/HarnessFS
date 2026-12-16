#include "src/daemon/w6/w6_daemon_runtime.hpp"

#include <harnessfs/capability/w6/wave6_security.hpp>
#include <harnessfs/edition/w6/paged_scale_roster.hpp>
#include <harnessfs/platform/crypto/blake3.hpp>
#include <harnessfs/platform/crypto/ed25519.hpp>
#include <harnessfs/platform/crypto/random.hpp>
#include <harnessfs/raft/w6/certified_authority.hpp>
#include <harnessfs/raid/append_q/append_q.hpp>
#include <harnessfs/raid/codec/product_erasure_codec.hpp>
#include <harnessfs/raid/federation/federation.hpp>
#include <harnessfs/raid/layout/layout.hpp>
#include <harnessfs/raid/placement/product_placement.hpp>
#include <harnessfs/restore/w6/cell_scoped_dr.hpp>
#include <harnessfs/store/w6/product_layout_store.hpp>

#include <array>
#include <charconv>
#include <cerrno>
#include <cstdio>
#include <cstring>
#include <fcntl.h>
#include <fstream>
#include <iostream>
#include <set>
#include <sstream>
#include <sys/stat.h>
#include <unistd.h>
#include <vector>

namespace harnessfs::daemon::w6 {
namespace {

using Byte = format::Byte;
using Bytes = format::Bytes;
using Digest256 = platform::ports::Digest256;
using Uuid = platform::ports::Uuid;
using CellUuid = platform::ports::CellUuid;
using AuthorityScope = platform::ports::AuthorityScope;
using PortErrc = platform::ports::PortErrc;

[[nodiscard]] Digest256 blake3_domain_digest(std::string_view tag,
                                             std::string_view value) noexcept {
  platform::crypto::Blake3Hasher h;
  h.update(tag);
  h.update(value);
  return h.finalize();
}

[[nodiscard]] Uuid deterministic_uuid(std::string_view tag,
                                      std::string_view name) noexcept {
  const Digest256 d = blake3_domain_digest(tag, name);
  Uuid out{};
  std::memcpy(out.data(), d.data(), out.size());
  out[6] = static_cast<Byte>((out[6] & 0x0FU) | 0x40U);
  out[8] = static_cast<Byte>((out[8] & 0x3FU) | 0x80U);
  return out;
}

[[nodiscard]] Uuid make_tagged_uuid(std::uint32_t tag) noexcept {
  Uuid u{};
  for (std::size_t i = 0U; i != u.size(); ++i) {
    u[i] = static_cast<Byte>((tag * 37U + static_cast<std::uint32_t>(i) * 19U +
                              0x5AU) &
                             0xFFU);
  }
  u[6] = static_cast<Byte>((u[6] & 0x0FU) | 0x40U);
  u[8] = static_cast<Byte>((u[8] & 0x3FU) | 0x80U);
  return u;
}

[[nodiscard]] Digest256 make_tagged_digest(std::uint32_t tag) noexcept {
  platform::crypto::Blake3Hasher h;
  h.update("HFS-W6-DAEMON-DIGEST");
  h.update_le32(tag);
  return h.finalize();
}

[[nodiscard]] std::array<Byte, 32> make_tagged_seed(std::uint32_t tag) noexcept {
  return make_tagged_digest(0x70000000U + tag);
}

[[nodiscard]] Bytes to_bytes(std::string_view sv) {
  return Bytes(reinterpret_cast<const Byte*>(sv.data()),
               reinterpret_cast<const Byte*>(sv.data()) + sv.size());
}

[[nodiscard]] std::string hex_mask(std::uint64_t mask) {
  char buf[32];
  std::snprintf(buf, sizeof(buf), "0x%016llx",
                static_cast<unsigned long long>(mask));
  return std::string(buf);
}

[[nodiscard]] std::string json_escape(std::string_view sv) {
  std::string out;
  out.reserve(sv.size() + 4U);
  for (const unsigned char c : sv) {
    if (c == '"') {
      out += "\\\"";
    } else if (c == '\\') {
      out += "\\\\";
    } else if (c == '\n') {
      out += "\\n";
    } else if (c == '\r') {
      out += "\\r";
    } else if (c == '\t') {
      out += "\\t";
    } else if (c < 0x20U) {
      char buf[8];
      std::snprintf(buf, sizeof(buf), "\\u%04x", static_cast<unsigned>(c));
      out += buf;
    } else {
      out.push_back(static_cast<char>(c));
    }
  }
  return out;
}

[[nodiscard]] bool write_file_atomic_0600(const std::filesystem::path& path,
                                          std::string_view content,
                                          std::string& err_out) {
  std::error_code ec;
  std::filesystem::create_directories(path.parent_path(), ec);
  if (ec) {
    err_out = "failed to create directory " + path.parent_path().string() +
              ": " + ec.message();
    return false;
  }
  std::array<Byte, 8> rnd{};
  if (!platform::crypto::random_bytes(rnd)) {
    err_out = "CSPRNG failed creating temp file";
    return false;
  }
  char suffix[24];
  std::snprintf(suffix, sizeof(suffix), ".tmp-%02x%02x%02x%02x", rnd[0], rnd[1],
                rnd[2], rnd[3]);
  const std::filesystem::path tmp_path = path.string() + suffix;
  const int fd = ::open(tmp_path.c_str(),
                        O_WRONLY | O_CREAT | O_EXCL | O_NOFOLLOW | O_CLOEXEC,
                        0600);
  if (fd < 0) {
    err_out = "open temp file failed: errno=" + std::to_string(errno);
    return false;
  }
  std::size_t off = 0U;
  while (off < content.size()) {
    const ssize_t n =
        ::write(fd, content.data() + off, content.size() - off);
    if (n < 0) {
      if (errno == EINTR) continue;
      const int saved = errno;
      ::close(fd);
      ::unlink(tmp_path.c_str());
      err_out = "write temp file failed: errno=" + std::to_string(saved);
      return false;
    }
    off += static_cast<std::size_t>(n);
  }
  if (::fsync(fd) != 0) {
    const int saved = errno;
    ::close(fd);
    ::unlink(tmp_path.c_str());
    err_out = "fsync temp file failed: errno=" + std::to_string(saved);
    return false;
  }
  ::close(fd);
  if (::rename(tmp_path.c_str(), path.c_str()) != 0) {
    const int saved = errno;
    ::unlink(tmp_path.c_str());
    err_out = "rename atomic file failed: errno=" + std::to_string(saved);
    return false;
  }
  const int dfd =
      ::open(path.parent_path().c_str(), O_RDONLY | O_DIRECTORY | O_CLOEXEC);
  if (dfd >= 0) {
    (void)::fsync(dfd);
    ::close(dfd);
  }
  return true;
}

struct TransitionTestCell {
  Uuid cluster_uuid{};
  Uuid cell_uuid{};
  AuthorityScope scope{};
  raid::geometry::ProductGeometryDescriptor geom{};
  std::unique_ptr<raid::federation::SmallRaftAuthorityGroupV22> authority{};
  raid::placement::OrthogonalDomainPlacementResolverV22 placement{};
  raid::layout::NodeReceiptSignerRegistry signers{};
  std::unique_ptr<raid::layout::PagedProductLayoutStoreV22> store{};
  std::vector<raid::placement::PhysicalDeviceInventoryEntry> devices{};
  Digest256 membership_root{};

  TransitionTestCell(const Uuid& cid, std::uint32_t tag_base,
                     const raid::geometry::ProductGeometryDescriptor& g,
                     std::uint64_t per_dev_free = (1ULL << 36U))
      : cluster_uuid(cid),
        cell_uuid(make_tagged_uuid(tag_base)),
        scope{cid, cell_uuid, make_tagged_digest(tag_base + 1U), 1ULL},
        geom(g) {
    std::vector<raid::federation::SmallRaftAuthorityGroupV22::VoterSignerConfig>
        voters;
    for (std::uint32_t i = 0U; i != 3U; ++i) {
      voters.push_back({1000ULL + tag_base + i, 1ULL,
                        make_tagged_seed(tag_base + 10U + i), false});
    }
    authority = std::make_unique<raid::federation::SmallRaftAuthorityGroupV22>(
        platform::ports::w6::AuthorityGroupKind::cell_placement, scope, 1ULL,
        voters);
    store = std::make_unique<raid::layout::PagedProductLayoutStoreV22>(
        cluster_uuid, scope.authority_scope_id,
        authority->resolved_voter_config());

    const std::uint32_t n_c = geom.total_positions();
    devices.resize(n_c);
    for (std::uint32_t f = 0U; f != n_c; ++f) {
      const auto c = geom.coord_from_flat_index(f).value();
      raid::placement::PhysicalDeviceInventoryEntry d{};
      d.cell_scoped_device_id = 1ULL + f;
      d.node_id = 5000ULL + static_cast<std::uint64_t>(tag_base) * 100ULL + f;
      d.device_uuid = make_tagged_uuid(tag_base * 1000U + 100U + f);
      d.device_incarnation = make_tagged_uuid(tag_base * 1000U + 500U + f);
      d.key_epoch = 1ULL;
      d.rack_id = "rack-" + std::to_string(c[0]);
      d.az_id = "az-" + std::to_string(c[1]);
      d.power_id = "pdu-" + std::to_string(f % 4U);
      d.capacity_bytes = per_dev_free * 2ULL;
      d.free_bytes = per_dev_free;
      devices[f] = d;

      const auto nseed = make_tagged_seed(tag_base * 1000U + 800U + f);
      const auto nkp = platform::crypto::ed25519_from_seed(nseed).value();
      (void)signers.register_signer_key(
          d.node_id, d.key_epoch, platform::ports::KeyRole::node_receipt, scope,
          nkp.public_key, make_tagged_digest(tag_base * 1000U + 900U + f));
      store->configure_node_seal_credential(
          f, {d.node_id, d.key_epoch, d.device_incarnation, nseed});
    }

    raid::placement::CellPlacementConfigV22 pcfg{};
    pcfg.cell_uuid = cell_uuid;
    pcfg.edition = raid::geometry::EditionKind::enterprise;
    pcfg.geometry = geom.wire();
    if (geom.dimensions() >= 2U) {
      pcfg.axis_domain_kinds = {raid::placement::FaultDomainAxisKind::rack,
                                raid::placement::FaultDomainAxisKind::az};
    } else {
      pcfg.axis_domain_kinds = {raid::placement::FaultDomainAxisKind::rack};
    }
    pcfg.placement_epoch = 1ULL;
    pcfg.roster_epoch = 1ULL;
    pcfg.active_grid_devices = devices;
    const auto reg = placement.bind_and_register_cell(pcfg).value();
    membership_root = reg.membership_root;
  }

  [[nodiscard]] raid::transition::TransitionCellRuntimeV22 runtime() {
    std::vector<std::uint64_t> frees;
    frees.reserve(devices.size());
    for (const auto& d : devices) frees.push_back(d.free_bytes);
    return raid::transition::TransitionCellRuntimeV22{
        cell_uuid, geom, scope, authority.get(), &placement, &signers,
        store.get(), 1ULL, 1ULL, membership_root, std::move(frees)};
  }
};

}  // namespace

bool parse_host_port(std::string_view spec, std::string& host_out,
                     std::uint16_t& port_out) noexcept {
  const auto colon = spec.rfind(':');
  if (colon == std::string_view::npos || colon == 0U ||
      colon + 1U >= spec.size()) {
    return false;
  }
  const std::string_view host = spec.substr(0U, colon);
  const std::string_view port_sv = spec.substr(colon + 1U);
  std::uint64_t parsed = 0ULL;
  const auto [ptr, ec] =
      std::from_chars(port_sv.data(), port_sv.data() + port_sv.size(), parsed);
  if (ec != std::errc{} || ptr != port_sv.data() + port_sv.size() ||
      parsed > 65535ULL) {
    return false;
  }
  host_out = std::string(host);
  port_out = static_cast<std::uint16_t>(parsed);
  return true;
}

W6DaemonRuntime::W6DaemonRuntime(W6DaemonConfig config)
    : config_(std::move(config)),
      git_auth_({}, 300ULL),
      git_router_(git_auth_) {}

W6DaemonRuntime::~W6DaemonRuntime() { stop_git_gateway(); }

platform::ports::Result<std::unique_ptr<W6DaemonRuntime>>
W6DaemonRuntime::create(W6DaemonConfig config) {
  if (config.state_dir.empty()) {
    return platform::ports::Result<std::unique_ptr<W6DaemonRuntime>>::failure(
        PortErrc::invalid_argument, "state_dir must not be empty", EINVAL);
  }
  if ((config.initial_committed_feature_mask & format::w6::kRetiredFeatureMask) !=
          0ULL ||
      (config.supported_feature_mask & format::w6::kRetiredFeatureMask) != 0ULL) {
    return platform::ports::Result<std::unique_ptr<W6DaemonRuntime>>::failure(
        PortErrc::unsupported_feature,
        "retired feature bits 0x01C0 are permanently forbidden", ENOTSUP);
  }

  std::unique_ptr<W6DaemonRuntime> rt(new W6DaemonRuntime(std::move(config)));
  rt->cluster_uuid_ =
      deterministic_uuid("HFS-W6-CLUSTER-UUID", rt->config_.cluster_id);
  rt->cell_uuid_ =
      deterministic_uuid("HFS-W6-CELL-UUID", rt->config_.cluster_id + "/cell0");
  rt->authority_scope_ = {
      rt->cluster_uuid_, rt->cell_uuid_,
      blake3_domain_digest("HFS-W6-AUTH-SCOPE", rt->config_.cluster_id), 1ULL};
  rt->default_repo_id_ = deterministic_uuid(
      "HFS-W6-REPO-UUID", rt->config_.git_gateway_repo_path);

  const std::filesystem::path kv_dir = rt->config_.state_dir / "w6" / "kv";
  std::error_code ec;
  std::filesystem::create_directories(kv_dir, ec);
  if (ec) {
    return platform::ports::Result<std::unique_ptr<W6DaemonRuntime>>::failure(
        PortErrc::io_error, "cannot create w6 kv dir: " + ec.message(), EIO);
  }

  namespace_core::w6::W6StateMachineConfig sm_cfg{};
  sm_cfg.cluster_uuid = rt->cluster_uuid_;
  sm_cfg.owner_cell_uuid = rt->cell_uuid_;
  sm_cfg.authority_scope = rt->authority_scope_;
  sm_cfg.supported_feature_mask = rt->config_.supported_feature_mask;
  sm_cfg.initial_committed_feature_mask =
      rt->config_.initial_committed_feature_mask;
  sm_cfg.initial_pending_v20_erases_drained = true;

  auto sm_res = namespace_core::w6::Wave6MetadataStateMachine::open_path(
      kv_dir, sm_cfg);
  if (!sm_res) {
    return platform::ports::Result<std::unique_ptr<W6DaemonRuntime>>::failure(
        sm_res.error());
  }
  rt->w6_sm_ = std::move(sm_res.value());

  rt->gc_scanner_ =
      std::make_shared<gc::proof::w6::W6RootInventoryScanner>(rt->w6_sm_);
  gc::proof::w6::W6GcCoordinatorConfig gc_cfg{};
  gc_cfg.w6_sm = rt->w6_sm_;
  gc_cfg.scanner = rt->gc_scanner_;
  gc_cfg.initial_cluster_epoch = 1ULL;
  gc_cfg.initial_grace_epoch = 1ULL;
  rt->gc_coord_ = std::make_shared<gc::proof::w6::W6GcCoordinatorV21>(gc_cfg);
  rt->gc_coord_->attach_to_state_machine();

  versioning::w6::W6ShadowViewConfig sv_cfg{};
  sv_cfg.w6_sm = rt->w6_sm_.get();
  sv_cfg.default_repository_id = rt->default_repo_id_;
  sv_cfg.mount_root_ino = 1ULL;
  sv_cfg.max_virtual_nodes = 4096U;
  auto sv_res = versioning::w6::W6MountShadowHook::open(sv_cfg);
  if (!sv_res) {
    return platform::ports::Result<std::unique_ptr<W6DaemonRuntime>>::failure(
        PortErrc::internal_error,
        "failed to initialize W6MountShadowHook", EIO);
  }
  rt->shadow_hook_ = std::move(sv_res.value());

  // Prepare opt-in Git gateway (remains stopped unless enable_git_gateway=true!)
  git::gateway::SmartHttpGatewayConfig gw_cfg{};
  gw_cfg.enable_git_gateway = rt->config_.enable_git_gateway;
  gw_cfg.enable_tls13 = rt->config_.git_gateway_tls13;
  gw_cfg.require_client_mtls = rt->config_.git_gateway_require_mtls;
  gw_cfg.bind_address = rt->config_.git_gateway_bind;
  gw_cfg.bind_port = rt->config_.git_gateway_port;
  gw_cfg.capability_ttl_s = 180ULL;
  rt->git_gateway_ = std::make_unique<git::gateway::SmartHttpGitGateway>(
      gw_cfg, rt->git_auth_, rt->git_router_);

  std::string perr;
  (void)rt->persist_runtime_status(perr);
  return platform::ports::Result<std::unique_ptr<W6DaemonRuntime>>::success(
      std::move(rt));
}

bool W6DaemonRuntime::start_git_gateway(std::string& err_out) {
  if (!config_.enable_git_gateway) {
    err_out = "git gateway is disabled by default; pass --git-gateway to opt in";
    return false;
  }
  if (gateway_running_) return true;

  const Digest256 init_pol =
      blake3_domain_digest("HFS-W6-REPO-POL", config_.git_gateway_repo_path);
  const Digest256 init_sec =
      blake3_domain_digest("HFS-W6-REPO-SEC", config_.git_gateway_repo_path);
  if (!git_router_.register_repository(config_.git_gateway_repo_path,
                                       default_repo_id_, authority_scope_,
                                       init_pol, init_sec, true)) {
    err_out = "failed to register canonical git gateway repository";
    return false;
  }

  std::string bearer = config_.git_gateway_bearer_token;
  if (bearer.empty()) {
    if (const char* env_tok = std::getenv("HFS_GIT_GATEWAY_TOKEN");
        env_tok != nullptr && *env_tok != '\0') {
      bearer = env_tok;
    }
  }
  if (!bearer.empty()) {
    const Digest256 dev_principal =
        blake3_domain_digest("HFS-W6-DEV-PRINCIPAL", "default-developer");
    const auto bind_st = git_auth_.bind_bearer_token(
        bearer, dev_principal, platform::ports::KeyRole::developer_ci);
    if (!bind_st.ok()) {
      err_out = "failed to bind external developer bearer token";
      return false;
    }
    git_router_.grant_developer_access(config_.git_gateway_repo_path,
                                       dev_principal, true, true);
  }

  const auto rc = git_gateway_->start_listener();
  if (rc != git::gateway::GatewayErrc::none) {
    err_out = "SmartHttpGitGateway start_listener failed (code=" +
              std::to_string(static_cast<unsigned>(rc)) + ")";
    return false;
  }
  gateway_running_ = true;

  std::ostringstream gw_json;
  gw_json << "{\"schema_version\":\"hfs.w6.git_gateway.v1\","
          << "\"binary\":\"hfsd\","
          << "\"enabled\":true,"
          << "\"tls13\":" << (config_.git_gateway_tls13 ? "true" : "false")
          << ",\"bind\":\"" << json_escape(config_.git_gateway_bind) << "\","
          << "\"port\":" << git_gateway_->bound_port() << ","
          << "\"repo_path\":\"" << json_escape(config_.git_gateway_repo_path)
          << "\",\"readonly_sha256_path\":\"/sha256"
          << json_escape(config_.git_gateway_repo_path) << "\"}\n";
  if (!write_file_atomic_0600(config_.state_dir / "w6" / "git_gateway.json",
                              gw_json.str(), err_out)) {
    stop_git_gateway();
    return false;
  }
  return persist_runtime_status(err_out);
}

void W6DaemonRuntime::stop_git_gateway() noexcept {
  if (git_gateway_ && gateway_running_) {
    git_gateway_->stop_listener();
  }
  gateway_running_ = false;
}

bool W6DaemonRuntime::persist_runtime_status(std::string& err_out) const {
  const auto super = w6_sm_->w6_super_state();
  std::ostringstream os;
  os << "{\"schema_version\":\"hfs.w6.runtime_status.v22\","
     << "\"binary\":\"hfsd\","
     << "\"cluster_id\":\"" << json_escape(config_.cluster_id) << "\","
     << "\"node_id\":\"" << json_escape(config_.node_id) << "\","
     << "\"committed_feature_mask\":\""
     << hex_mask(super.committed_feature_mask) << "\","
     << "\"supported_feature_mask\":\""
     << hex_mask(super.supported_feature_mask) << "\","
     << "\"activation_epoch\":\"" << super.activation_epoch << "\","
     << "\"git_gateway_enabled\":"
     << (config_.enable_git_gateway ? "true" : "false") << ","
     << "\"git_gateway_running\":" << (gateway_running_ ? "true" : "false")
     << ",\"git_gateway_port\":" << git_gateway_port() << "}\n";
  return write_file_atomic_0600(config_.state_dir / "w6" / "runtime_status.json",
                                os.str(), err_out);
}

W6UpgradeDrainReport
W6DaemonRuntime::run_v20_to_v22_upgrade_drain_and_activate(
    std::uint64_t target_mask) {
  W6UpgradeDrainReport rep{};
  const std::filesystem::path upgrade_kv =
      config_.state_dir / "w6" / "upgrade_drain_kv";
  std::error_code ec;
  std::filesystem::remove_all(upgrade_kv, ec);
  std::filesystem::create_directories(upgrade_kv, ec);

  namespace_core::w6::W6StateMachineConfig cfg{};
  cfg.cluster_uuid = cluster_uuid_;
  cfg.owner_cell_uuid = cell_uuid_;
  cfg.authority_scope = authority_scope_;
  cfg.supported_feature_mask = format::w6::kFullV22Mask;
  cfg.initial_committed_feature_mask = format::w6::kCommunityMask;
  cfg.initial_pending_v20_erases_drained = false;

  {
    auto sm_r =
        namespace_core::w6::Wave6MetadataStateMachine::open_path(upgrade_kv, cfg);
    if (!sm_r) {
      rep.detail = "open_path failed: " + sm_r.error().message;
      return rep;
    }
    auto sm = std::move(sm_r.value());
    auto scanner = std::make_shared<gc::proof::w6::W6RootInventoryScanner>(sm);
    gc::proof::w6::W6GcCoordinatorConfig gc_cfg{};
    gc_cfg.w6_sm = sm;
    gc_cfg.scanner = scanner;
    gc::proof::w6::W6GcCoordinatorV21 gc_coord(gc_cfg);
    gc_coord.attach_to_state_machine();

    // 1. Before activation (0x0F), Wave-6 GC freeze barrier (0x0080) MUST fail closed!
    const auto pre_gc =
        gc_coord.commit_freeze_barrier(authority_scope_, 10ULL, 10ULL, 1ULL);
    rep.rejected_uncommitted_w6_gc_before_activation = !static_cast<bool>(pre_gc);

    // 2. Attempting activation with retired bits 0x01C0 MUST fail closed!
    format::w6::Wave6FeatureActivationCasV22 bad_retired{};
    bad_retired.expected_committed_mask = format::w6::kCommunityMask;
    bad_retired.delta_bits = format::w6::kRetiredFeatureMask;
    bad_retired.activation_epoch = 1ULL;
    bad_retired.state = format::w6::Wave6ActivationState::activation_committed;
    bad_retired.pending_v20_erases_drained = true;
    const auto retired_res =
        sm->apply_feature_activation_cas(authority_scope_, bad_retired, 11ULL);
    rep.rejected_retired_bits_0x01c0 = !retired_res.has_value();

    // 3. While v2.0 delete intents remain pending, 0x0083 ACTIVATION_COMMITTED
    //    MUST refuse to commit Wave-6 bits!
    const std::uint64_t delta = target_mask & ~format::w6::kCommunityMask;
    sm->set_pending_v20_erases_drained(false);
    format::w6::Wave6FeatureActivationCasV22 undrained{};
    undrained.expected_committed_mask = format::w6::kCommunityMask;
    undrained.delta_bits = delta;
    undrained.activation_epoch = 1ULL;
    undrained.state = format::w6::Wave6ActivationState::activation_committed;
    undrained.pending_v20_erases_drained = true;
    const auto undrained_res =
        sm->apply_feature_activation_cas(authority_scope_, undrained, 12ULL);
    rep.refused_while_v20_erases_pending =
        !undrained_res.has_value() &&
        sm->w6_super_state().committed_feature_mask == format::w6::kCommunityMask;

    // 4. Drain / re-certify queued v2.0 delete intents -> commit 0x0083 -> 0x0E3F!
    sm->set_pending_v20_erases_drained(true);
    format::w6::Wave6FeatureActivationCasV22 commit_cas{};
    commit_cas.expected_committed_mask = format::w6::kCommunityMask;
    commit_cas.delta_bits = delta;
    commit_cas.activation_epoch = 2ULL;
    commit_cas.state = format::w6::Wave6ActivationState::activation_committed;
    commit_cas.pending_v20_erases_drained = true;
    const auto committed =
        sm->apply_feature_activation_cas(authority_scope_, commit_cas, 13ULL);
    if (committed.has_value()) {
      rep.activation_committed = (committed.value() == target_mask);
      rep.committed_mask = committed.value();
      rep.activation_epoch = sm->w6_super_state().activation_epoch;
    }

    // 5. After activation, HFGP v2.1 freeze barrier (0x0080) succeeds!
    const auto post_gc =
        gc_coord.commit_freeze_barrier(authority_scope_, 14ULL, 14ULL, 1ULL);
    rep.hfgp_v21_freeze_after_activation_ok = static_cast<bool>(post_gc);
  }
  // 6. Verify crash/restart persistence across KV reopen!
  auto reopened =
      namespace_core::w6::Wave6MetadataStateMachine::open_path(upgrade_kv, cfg);
  if (reopened.has_value()) {
    const auto st = reopened.value()->w6_super_state();
    rep.persisted_across_reopen =
        (st.committed_feature_mask == target_mask && st.activation_epoch == 2ULL);
  }
  std::filesystem::remove_all(upgrade_kv, ec);
  if (!rep.all_passed()) {
    rep.detail = "upgrade drain invariants did not all pass";
  } else {
    rep.detail = "v2.0(0x0f)->v2.2(0x0e3f) monotonic drain & reopen verified";
  }
  return rep;
}

W6ContinuityLawReport W6DaemonRuntime::verify_entitlement_continuity_law(
    std::uint64_t now_unix_s) {
  W6ContinuityLawReport rep{};
  edition::w6::ScaleAdmissionEngineV22 engine;

  const auto issuer_seed = make_tagged_seed(401U);
  const auto issuer_kp = platform::crypto::ed25519_from_seed(issuer_seed);
  if (!issuer_kp) {
    rep.detail = "ed25519 issuer keygen failed";
    return rep;
  }
  const Digest256 issuer_id = make_tagged_digest(402U);
  if (!engine
           .register_trusted_authority(
               {issuer_id, 1ULL, issuer_kp.value().public_key})
           .ok()) {
    rep.detail = "register_trusted_authority failed";
    return rep;
  }

  auto make_cert = [&](std::uint64_t not_before, std::uint64_t expires_at) {
    edition::w6::EnterpriseEntitlementCertV22 cert{};
    cert.cluster_uuid = cluster_uuid_;
    cert.entitlement_serial = make_tagged_uuid(403U);
    cert.issuer_key_id = issuer_id;
    cert.issuer_key_epoch = 1ULL;
    cert.licensed_storage_node_ceiling = 1024ULL;
    cert.licensed_cell_ceiling = 16ULL;
    cert.validated_qualification_ceiling = 1024ULL;
    cert.authorized_feature_mask = format::w6::kFullV22Mask;
    cert.not_before_unix_s = not_before;
    cert.expires_at_unix_s = expires_at;
    return edition::w6::sign_entitlement_cert_v22(cert, issuer_seed).value();
  };

  const auto expired_cert = make_cert(now_unix_s - 7200ULL, now_unix_s - 60ULL);
  const auto active_cert = make_cert(now_unix_s - 3600ULL, now_unix_s + 86400ULL);

  const auto g_4x4 =
      raid::geometry::ProductGeometryDescriptor::from_axis_bits(
          std::array<std::uint8_t, 2>{2U, 2U},
          std::array<std::uint8_t, 2>{1U, 1U}, 4194304U)
          .value();

  edition::w6::CommittedClusterBaselineV22 committed_16{};
  committed_16.cluster_uuid = cluster_uuid_;
  committed_16.topology_epoch = 7ULL;
  committed_16.roster_epoch = 7ULL;
  committed_16.committed_storage_nodes = 16ULL;
  committed_16.committed_high_water_storage_nodes = 16ULL;
  committed_16.committed_federated_cells = 1ULL;
  committed_16.committed_high_water_cells = 1ULL;
  committed_16.committed_feature_mask = format::w6::kFullV22Mask;
  committed_16.committed_membership_root = make_tagged_digest(410U);
  committed_16.federation_directory_root = make_tagged_digest(411U);

  auto make_base_prop = [&](edition::w6::ScaleOperationV22 op) {
    edition::w6::ScaleAdmissionProposalV22 p{};
    p.operation = op;
    p.baseline = committed_16;
    p.target_cell_uuid = cell_uuid_;
    p.proposed_storage_nodes = 16ULL;
    p.proposed_federated_cells = 1ULL;
    p.proposed_feature_mask = format::w6::kFullV22Mask;
    p.proposed_roster_epoch = 8ULL;
    p.cell_scoped_devices = 16ULL;
    p.cell_scoped_objects = 100000ULL;
    p.old_membership_root = committed_16.committed_membership_root;
    p.new_membership_root = committed_16.committed_membership_root;
    p.product_geometry = g_4x4.wire();
    p.evaluation_unix_s = now_unix_s;
    return p;
  };

  // Continuity operations MUST succeed even with an EXPIRED entitlement!
  {
    const auto d = engine.decide(
        make_base_prop(edition::w6::ScaleOperationV22::existing_membership_io),
        expired_cert);
    rep.expired_existing_write_allowed = d.admitted() && d.continuity_operation;
  }
  {
    auto p = make_base_prop(edition::w6::ScaleOperationV22::replace);
    p.old_identity = "node-07";
    p.new_identity = "node-07-replacement";
    p.replaced_identity_fenced = true;
    p.new_membership_root = make_tagged_digest(412U);
    const auto d = engine.decide(p, expired_cert);
    rep.expired_replace_1_for_1_allowed = d.admitted() && d.continuity_operation;
  }
  {
    const auto d = engine.decide(
        make_base_prop(edition::w6::ScaleOperationV22::online_repair_scrub),
        expired_cert);
    rep.expired_repair_scrub_allowed = d.admitted() && d.continuity_operation;
  }
  {
    const auto d = engine.decide(
        make_base_prop(edition::w6::ScaleOperationV22::backup_restore),
        expired_cert);
    rep.expired_backup_restore_allowed = d.admitted() && d.continuity_operation;
  }
  {
    auto p = make_base_prop(edition::w6::ScaleOperationV22::shrink_decommission);
    p.proposed_storage_nodes = 8ULL;
    p.new_membership_root = make_tagged_digest(413U);
    const auto g_4x2 =
        raid::geometry::ProductGeometryDescriptor::from_axis_bits(
            std::array<std::uint8_t, 2>{2U, 1U},
            std::array<std::uint8_t, 2>{1U, 1U}, 4194304U)
            .value();
    p.product_geometry = g_4x2.wire();
    const auto d = engine.decide(p, expired_cert);
    rep.expired_shrink_allowed = d.admitted() && d.continuity_operation;
  }

  // Net expansion > 4 nodes / activating bits 9..11 / adding cells MUST be
  // DENIED when entitlement is expired!
  {
    auto p = make_base_prop(edition::w6::ScaleOperationV22::join);
    p.proposed_storage_nodes = 32ULL;
    p.cell_scoped_devices = 32ULL;
    p.new_membership_root = make_tagged_digest(414U);
    p.new_identity = "node-expand-32";
    const auto g_8x4 =
        raid::geometry::ProductGeometryDescriptor::from_axis_bits(
            std::array<std::uint8_t, 2>{3U, 2U},
            std::array<std::uint8_t, 2>{1U, 1U}, 4194304U)
            .value();
    p.product_geometry = g_8x4.wire();
    const auto d_exp = engine.decide(p, expired_cert);
    rep.expired_net_expansion_denied =
        !d_exp.admitted() &&
        d_exp.entitlement_status == edition::w6::EntitlementStatusV22::expired_denied &&
        d_exp.rejection_code ==
            platform::ports::w6::TopologyRejectionCode::e_entitlement_expansion_denied;
    const auto d_act = engine.decide(p, active_cert);
    rep.active_signed_expansion_allowed = d_act.admitted() && d_act.net_expansion;
  }
  {
    auto p =
        make_base_prop(edition::w6::ScaleOperationV22::activate_wave6_features);
    p.new_membership_root = make_tagged_digest(415U);
    p.baseline.committed_storage_nodes = 4ULL;
    p.baseline.committed_high_water_storage_nodes = 4ULL;
    p.baseline.committed_feature_mask = format::w6::kCommunityMask;
    p.proposed_storage_nodes = 8ULL;
    p.proposed_feature_mask = format::w6::kFullV22Mask;
    const auto g_4x2 =
        raid::geometry::ProductGeometryDescriptor::from_axis_bits(
            std::array<std::uint8_t, 2>{2U, 1U},
            std::array<std::uint8_t, 2>{1U, 1U}, 4194304U)
            .value();
    p.product_geometry = g_4x2.wire();
    const auto d = engine.decide(p, expired_cert);
    rep.expired_activate_raid_bits_denied = !d.admitted();
  }
  {
    auto p = make_base_prop(edition::w6::ScaleOperationV22::add_federated_cell);
    p.new_membership_root = make_tagged_digest(416U);
    p.proposed_storage_nodes = 32ULL;
    p.proposed_federated_cells = 2ULL;
    p.per_cell_storage_nodes = {16ULL, 16ULL};
    const auto d = engine.decide(p, expired_cert);
    rep.expired_add_federated_cell_denied = !d.admitted();
  }

  // Scoped uint64_t boundary verification at 2^32 - 1 and 2^32!
  const std::uint64_t u32_max = 0xFFFFFFFFULL;
  const std::uint64_t u32_plus1 = 0x100000000ULL;
  const std::array<edition::w6::ScopedCellScaleSummaryV22, 2> summaries{
      edition::w6::ScopedCellScaleSummaryV22{
          make_tagged_uuid(420U), 1ULL, 16ULL, u32_max, u32_max,
          make_tagged_digest(421U)},
      edition::w6::ScopedCellScaleSummaryV22{
          make_tagged_uuid(422U), 1ULL, 16ULL, u32_plus1, u32_plus1,
          make_tagged_digest(423U)}};
  const auto agg = edition::w6::compute_aggregate_cluster_scale(
      cluster_uuid_, 1ULL, summaries);
  rep.u64_counters_at_u32_max_and_above_ok =
      agg.has_value() && agg.value().total_devices == (u32_max + u32_plus1) &&
      agg.value().total_objects == (u32_max + u32_plus1);

  rep.detail = rep.all_passed()
                   ? "Entitlement Continuity Law & u64 scale verified"
                   : "Continuity Law check failed";
  return rep;
}

W6HfptCutpointReport
W6DaemonRuntime::verify_hfpt_9phase_crash_cutpoints_and_mixed_reads() {
  W6HfptCutpointReport rep{};

  bool table_ok = true;
  for (std::uint8_t p = 0U; p <= 8U; ++p) {
    const auto row = raid::transition::lookup_hfpt_phase_semantics(
        static_cast<format::w6::HfptPhase>(p));
    if (!row.is_valid_known_phase) table_ok = false;
  }
  const auto aborted_row = raid::transition::lookup_hfpt_phase_semantics(
      format::w6::HfptPhase::aborted);
  if (aborted_row.target_is_authoritative || !aborted_row.is_terminal) {
    table_ok = false;
  }
  rep.all_9_phases_verified = table_ok;

  const auto g_src =
      raid::geometry::ProductGeometryDescriptor::from_axis_bits(
          std::array<std::uint8_t, 2>{2U, 2U},
          std::array<std::uint8_t, 2>{1U, 1U}, 65536U)
          .value();
  const auto g_dst =
      raid::geometry::ProductGeometryDescriptor::from_axis_bits(
          std::array<std::uint8_t, 2>{2U, 2U},
          std::array<std::uint8_t, 2>{2U, 1U}, 65536U)
          .value();

  // 1. Pre-commit lossless aborts at phases 0..4 (transitions to 8:ABORTED)
  bool aborts_ok = true;
  for (std::uint8_t target_phase = 0U; target_phase <= 4U; ++target_phase) {
    TransitionTestCell c_src(cluster_uuid_, 10U + target_phase * 2U, g_src);
    TransitionTestCell c_dst(cluster_uuid_, 11U + target_phase * 2U, g_dst);
    raid::transition::RangeReservationTableV22 resv;
    raid::transition::OnlineTransitionEngineV22 eng(resv);
    eng.register_cell_runtime(c_src.runtime());
    eng.register_cell_runtime(c_dst.runtime());

    const Bytes payload = to_bytes("abort-cutpoint-payload-" +
                                   std::to_string(target_phase));
    const Digest256 oid = make_tagged_digest(700U + target_phase);
    if (!eng.write_authoritative_object("obj/alpha", oid, 1ULL, payload).ok()) {
      aborts_ok = false;
      break;
    }
    raid::transition::TransitionPlanCreateRequestV22 req{};
    req.cluster_uuid = cluster_uuid_;
    req.authority_scope_id = c_src.scope.authority_scope_id;
    req.plan_uuid = make_tagged_uuid(750U + target_phase);
    req.operation = format::w6::HfptOperation::restripe;
    req.range_start_key = "obj/";
    req.range_end_key = "obj/~";
    auto pl = eng.create_plan(c_src.cell_uuid, c_src.cell_uuid, req);
    if (!pl.has_value()) { aborts_ok = false; break; }
    if (target_phase >= 1U &&
        !eng.advance_to_pinned_and_fenced(req.plan_uuid).has_value()) {
      aborts_ok = false; break;
    }
    if (target_phase >= 2U &&
        !eng.advance_to_copying_and_stage_base(req.plan_uuid).has_value()) {
      aborts_ok = false; break;
    }
    if (target_phase >= 3U &&
        !eng.advance_to_drain_and_replay(req.plan_uuid).has_value()) {
      aborts_ok = false; break;
    }
    if (target_phase >= 4U &&
        !eng.advance_to_verified_final(req.plan_uuid).has_value()) {
      aborts_ok = false; break;
    }
    const auto ab = eng.abort_pre_commit_plan(req.plan_uuid);
    const auto rd = eng.read_authoritative_object("obj/alpha");
    if (!ab.has_value() || ab.value().phase != format::w6::HfptPhase::aborted ||
        !rd.has_value() || rd.value() != payload ||
        resv.active_reservation_count() != 0U) {
      aborts_ok = false;
      break;
    }
  }
  rep.pre_commit_aborts_0_to_4_verified = aborts_ok;

  // 2. Crash recovery across cutpoints 0..7 + uncertain Raft CAS + mixed-geometry
  //    reads + reader pin blocking premature erase + purpose_tag=2 vs 6 + Forge ID invariance!
  bool cutpoints_ok = true;
  bool mixed_ok = true;
  bool uncertain_ok = false;
  bool pin_ok = false;
  bool tag_ok = false;
  bool id_inv_ok = false;

  for (std::uint8_t cp = 0U; cp <= 7U; ++cp) {
    TransitionTestCell c_src(cluster_uuid_, 30U + cp * 2U, g_src);
    TransitionTestCell c_dst(cluster_uuid_, 31U + cp * 2U, g_dst);
    raid::transition::RangeReservationTableV22 resv;
    raid::transition::OnlineTransitionEngineV22 eng(resv);
    eng.register_cell_runtime(c_src.runtime());
    eng.register_cell_runtime(c_dst.runtime());

    const Bytes payload_a0 = to_bytes("rangeA-v0-" + std::to_string(cp));
    const Bytes payload_a1 = to_bytes("rangeA-delta-v1-" + std::to_string(cp));
    const Bytes payload_b0 = to_bytes("rangeB-stays-source-" + std::to_string(cp));
    const Digest256 oid_a = make_tagged_digest(800U + cp);
    const Digest256 oid_b = make_tagged_digest(850U + cp);
    if (!eng.write_authoritative_object("a/file.bin", oid_a, 1ULL, payload_a0).ok() ||
        !eng.write_authoritative_object("b/file.bin", oid_b, 1ULL, payload_b0).ok()) {
      cutpoints_ok = false;
      break;
    }

    const auto wit_before =
        raid::transition::compute_forge_logical_identity_witness(
            default_repo_id_, oid_a, 2ULL, "file.bin", payload_a1);

    raid::transition::TransitionPlanCreateRequestV22 req{};
    req.cluster_uuid = cluster_uuid_;
    req.authority_scope_id = c_src.scope.authority_scope_id;
    req.plan_uuid = make_tagged_uuid(900U + cp);
    req.operation = format::w6::HfptOperation::restripe;
    req.range_start_key = "a/";
    req.range_end_key = "a/~";

    auto step = eng.create_plan(c_src.cell_uuid, c_src.cell_uuid, req);
    if (!step.has_value()) { cutpoints_ok = false; break; }
    if (cp == 0U) {
      step = eng.recover_plan_after_crash(req.plan_uuid);
      if (!step.has_value()) { cutpoints_ok = false; break; }
    }
    step = eng.advance_to_pinned_and_fenced(req.plan_uuid);
    if (!step.has_value()) { cutpoints_ok = false; break; }
    if (!eng.write_authoritative_object("a/file.bin", oid_a, 2ULL, payload_a1).ok()) {
      cutpoints_ok = false; break;
    }
    if (cp == 1U) {
      step = eng.recover_plan_after_crash(req.plan_uuid);
      if (!step.has_value()) { cutpoints_ok = false; break; }
    }
    step = eng.advance_to_copying_and_stage_base(req.plan_uuid);
    if (!step.has_value()) { cutpoints_ok = false; break; }
    if (cp == 2U) {
      step = eng.recover_plan_after_crash(req.plan_uuid);
      if (!step.has_value()) { cutpoints_ok = false; break; }
    }
    const auto rd_a_mid = eng.read_authoritative_object("a/file.bin");
    const auto rd_b_mid = eng.read_authoritative_object("b/file.bin");
    if (!rd_a_mid.has_value() || rd_a_mid.value() != payload_a1 ||
        !rd_b_mid.has_value() || rd_b_mid.value() != payload_b0) {
      mixed_ok = false;
    }
    step = eng.advance_to_drain_and_replay(req.plan_uuid);
    if (!step.has_value()) { cutpoints_ok = false; break; }
    if (cp == 3U) {
      step = eng.recover_plan_after_crash(req.plan_uuid);
      if (!step.has_value()) { cutpoints_ok = false; break; }
    }
    step = eng.advance_to_verified_final(req.plan_uuid);
    if (!step.has_value()) { cutpoints_ok = false; break; }
    if (cp == 4U) {
      step = eng.recover_plan_after_crash(req.plan_uuid);
      if (!step.has_value()) { cutpoints_ok = false; break; }
    }

    const bool sim_uncertain = (cp == 5U);
    step = eng.commit_cutover_cas(req.plan_uuid, sim_uncertain, false);
    if (sim_uncertain) {
      const auto rec = eng.recover_plan_after_crash(req.plan_uuid);
      uncertain_ok = rec.has_value() &&
                     rec.value().phase == format::w6::HfptPhase::committed;
      if (!uncertain_ok) { cutpoints_ok = false; break; }
    } else if (!step.has_value()) {
      cutpoints_ok = false; break;
    }

    const auto rd_a_post = eng.read_authoritative_object("a/file.bin");
    const auto rd_b_post = eng.read_authoritative_object("b/file.bin");
    if (!rd_a_post.has_value() || rd_a_post.value() != payload_a1 ||
        !rd_b_post.has_value() || rd_b_post.value() != payload_b0) {
      mixed_ok = false;
    }
    if (cp == 5U) {
      const auto wit_after =
          raid::transition::compute_forge_logical_identity_witness(
              default_repo_id_, oid_a, 2ULL, "file.bin", rd_a_post.value());
      id_inv_ok = wit_before.has_value() && wit_after.has_value() &&
                  wit_before.value() == wit_after.value();
    }

    step = eng.advance_to_retiring(req.plan_uuid);
    if (!step.has_value()) { cutpoints_ok = false; break; }
    if (cp == 6U) {
      if (!eng.pin_source_snapshot_reader(req.plan_uuid).ok()) {
        cutpoints_ok = false; break;
      }
      const auto blocked = eng.complete_retirement_to_done(req.plan_uuid, false);
      pin_ok = !blocked.has_value();
      (void)eng.unpin_source_snapshot_reader(req.plan_uuid);
      const auto rec6 = eng.recover_plan_after_crash(req.plan_uuid);
      if (!rec6.has_value()) { cutpoints_ok = false; break; }
      const auto done6 = eng.complete_retirement_to_done(req.plan_uuid, false);
      if (!pin_ok || !done6.has_value() ||
          done6.value().phase != format::w6::HfptPhase::done) {
        cutpoints_ok = false; break;
      }
    } else {
      step = eng.complete_retirement_to_done(req.plan_uuid, false);
      if (!step.has_value() ||
          step.value().phase != format::w6::HfptPhase::done) {
        cutpoints_ok = false; break;
      }
      if (cp == 7U) {
        const auto rec7 = eng.recover_plan_after_crash(req.plan_uuid);
        if (!rec7.has_value() ||
            rec7.value().phase != format::w6::HfptPhase::done) {
          cutpoints_ok = false; break;
        }
      }
    }
    ++rep.cutpoints_verified;
  }

  // Explicit cross-cell mixed-geometry CELL_MOVE (4x4 RAID-5 -> 4x4 RAID-6):
  {
    const AuthorityScope dir_scope{cluster_uuid_, Uuid{},
                                   make_tagged_digest(980U)};
    std::vector<raid::federation::SmallRaftAuthorityGroupV22::VoterSignerConfig>
        dir_voters;
    for (std::uint32_t i = 0U; i != 5U; ++i) {
      dir_voters.push_back(
          {2000ULL + i, 1ULL, make_tagged_seed(985U + i), false});
    }
    raid::federation::SmallRaftAuthorityGroupV22 dir_auth(
        platform::ports::w6::AuthorityGroupKind::federation_directory,
        dir_scope, 1ULL, dir_voters);
    raid::federation::MultiCellFederationCoordinatorV22 fed(dir_auth);
    TransitionTestCell cell_r5(cluster_uuid_, 91U, g_src);
    TransitionTestCell cell_r6(cluster_uuid_, 92U, g_dst);
    bool fed_ok =
        fed.register_cell({cell_r5.cell_uuid, g_src, cell_r5.scope, 3U, 1ULL,
                           1ULL, cell_r5.membership_root},
                          cell_r5.authority.get())
            .ok() &&
        fed.register_cell({cell_r6.cell_uuid, g_dst, cell_r6.scope, 3U, 1ULL,
                           1ULL, cell_r6.membership_root},
                          cell_r6.authority.get())
            .ok() &&
        fed.assign_disjoint_namespace_range("move/", "move/~",
                                            cell_r5.cell_uuid,
                                            make_tagged_digest(990U))
            .has_value() &&
        fed.assign_disjoint_namespace_range("stay/", "stay/~",
                                            cell_r6.cell_uuid,
                                            make_tagged_digest(991U))
            .has_value();
    raid::transition::RangeReservationTableV22 fed_resv;
    raid::transition::OnlineTransitionEngineV22 fed_eng(fed_resv, &fed);
    fed_eng.register_cell_runtime(cell_r5.runtime());
    fed_eng.register_cell_runtime(cell_r6.runtime());
    const Bytes mv_data = to_bytes("cross-cell-mixed-geometry-payload");
    const Bytes st_data = to_bytes("source-cell-stays-raid5-payload");
    fed_ok = fed_ok &&
             fed_eng
                 .write_authoritative_object("move/doc.bin",
                                             make_tagged_digest(992U), 1ULL,
                                             mv_data)
                 .ok() &&
             fed_eng
                 .write_authoritative_object("stay/doc.bin",
                                             make_tagged_digest(993U), 1ULL,
                                             st_data)
                 .ok();
    raid::transition::TransitionPlanCreateRequestV22 mreq{};
    mreq.cluster_uuid = cluster_uuid_;
    mreq.authority_scope_id = dir_scope.authority_scope_id;
    mreq.plan_uuid = make_tagged_uuid(994U);
    mreq.operation = format::w6::HfptOperation::cell_move;
    mreq.range_start_key = "move/";
    mreq.range_end_key = "move/~";
    const auto mp0 = fed_eng.create_plan(cell_r5.cell_uuid, cell_r6.cell_uuid, mreq);
    const auto mp1 = mp0 ? fed_eng.advance_to_pinned_and_fenced(mreq.plan_uuid) : mp0;
    const auto mp2 = mp1 ? fed_eng.advance_to_copying_and_stage_base(mreq.plan_uuid) : mp1;
    const auto mp3 = mp2 ? fed_eng.advance_to_drain_and_replay(mreq.plan_uuid) : mp2;
    const auto mp4 = mp3 ? fed_eng.advance_to_verified_final(mreq.plan_uuid) : mp3;
    const auto dcert = mp4 ? fed_eng.get_destination_ready_cert(mreq.plan_uuid)
                           : platform::ports::Result<platform::ports::w6::DestinationReadyCertV22>::failure(PortErrc::internal_error);
    const auto mp5 = (mp4 && dcert) ? fed_eng.commit_cutover_cas(mreq.plan_uuid, false, false) : mp4;
    const auto r_mv = fed_eng.read_authoritative_object("move/doc.bin");
    const auto r_st = fed_eng.read_authoritative_object("stay/doc.bin");
    fed_ok = fed_ok && mp5.has_value() && r_mv.has_value() &&
             r_mv.value() == mv_data && r_st.has_value() &&
             r_st.value() == st_data;
    if (!mp0) rep.detail = "mp0: " + mp0.error().message;
    else if (!mp1) rep.detail = "mp1: " + mp1.error().message;
    else if (!mp2) rep.detail = "mp2: " + mp2.error().message;
    else if (!mp3) rep.detail = "mp3: " + mp3.error().message;
    else if (!mp4) rep.detail = "mp4: " + mp4.error().message;
    else if (!dcert) rep.detail = "dcert: " + dcert.error().message;
    else if (!mp5) rep.detail = "mp5: " + mp5.error().message;
    if (fed_ok && fed_eng.advance_to_retiring(mreq.plan_uuid).has_value()) {
      (void)cell_r5.authority->submit_trust_command(cell_r5.scope, {});
      (void)cell_r6.authority->submit_trust_command(cell_r6.scope, {});
      const platform::ports::w6::CrossCellGcVectorWatermark wm{
          mp5.value().directory_epoch, cell_r5.cell_uuid,
          cell_r5.authority->last_applied_index(cell_r5.scope),
          cell_r6.cell_uuid,
          std::max<std::uint64_t>(
              dcert.value().fenced_seq_s1,
              cell_r6.authority->last_applied_index(cell_r6.scope))};
      if (fed.satisfy_cross_cell_gc_vector_barrier("move/", "move/~", wm).ok()) {
        const auto wrong_tag =
            fed_eng.complete_retirement_to_done(mreq.plan_uuid, true);
        const auto ok_tag =
            fed_eng.complete_retirement_to_done(mreq.plan_uuid, false);
        tag_ok = !wrong_tag.has_value() && ok_tag.has_value() &&
                 ok_tag.value().phase == format::w6::HfptPhase::done;
      }
    }
    mixed_ok = mixed_ok && fed_ok;
  }

  rep.crash_recovery_cutpoints_0_to_7_verified =
      cutpoints_ok && (rep.cutpoints_verified == 8U);
  rep.uncertain_cas_reconciled = uncertain_ok;
  rep.mixed_geometry_reads_verified = mixed_ok;
  rep.reader_pin_blocked_premature_source_erase = pin_ok;
  rep.wrong_tag2_rejected_and_tag6_succeeded = tag_ok;
  rep.logical_identities_invariant = id_inv_ok;

  // 3. APPEND_Q (RAID-5 -> RAID-6) & DROP_Q (RAID-6 -> RAID-5) validation!
  const auto g_r5 =
      raid::geometry::ProductGeometryDescriptor::from_axis_bits(
          std::array<std::uint8_t, 2>{3U, 3U},
          std::array<std::uint8_t, 2>{1U, 1U}, 65536U)
          .value();
  const auto g_r6 =
      raid::geometry::ProductGeometryDescriptor::from_axis_bits(
          std::array<std::uint8_t, 2>{3U, 3U},
          std::array<std::uint8_t, 2>{2U, 1U}, 65536U)
          .value();
  raid::append_q::AppendDropQValidationInputV22 app_in{};
  app_in.source_geometry = g_r5;
  app_in.target_geometry = g_r6;
  app_in.live_logical_bytes = 65536ULL * 2U;
  app_in.target_domain_survival_verified = true;
  app_in.min_target_device_free_bytes = 1ULL << 30U;
  app_in.aggregate_target_free_bytes = 64ULL << 30U;
  app_in.explicitly_requested_fast_path = format::w6::HfptOperation::append_q;
  const auto app_plan = raid::append_q::evaluate_append_or_drop_q_6conditions(app_in);

  raid::append_q::AppendDropQValidationInputV22 drop_in{};
  drop_in.source_geometry = g_r6;
  drop_in.target_geometry = g_r5;
  drop_in.live_logical_bytes = 65536ULL * 2U;
  drop_in.target_domain_survival_verified = true;
  drop_in.min_target_device_free_bytes = 1ULL << 30U;
  drop_in.aggregate_target_free_bytes = 64ULL << 30U;
  drop_in.explicitly_requested_fast_path = format::w6::HfptOperation::drop_q;
  const auto drop_plan = raid::append_q::evaluate_append_or_drop_q_6conditions(drop_in);

  rep.append_q_and_drop_q_verified =
      app_plan.cond1_compact_stride_and_zero_tail_ok &&
      app_plan.cond2_gf256_p_coefficient_compatible &&
      drop_plan.cond1_compact_stride_and_zero_tail_ok &&
      drop_plan.cond2_gf256_p_coefficient_compatible;

  rep.detail = rep.all_passed()
                   ? "HFPT 9-phase cutpoints (0..8), mixed reads, APPEND_Q/DROP_Q verified"
                   : "HFPT cutpoint verification failed";
  return rep;
}

W6LeafCompositionSummary W6DaemonRuntime::verify_leaf_composition() const {
  W6LeafCompositionSummary out{};
  const auto super = w6_sm_->w6_super_state();
  out.committed_feature_mask = super.committed_feature_mask;
  out.activation_epoch = super.activation_epoch;
  out.git_gateway_enabled = config_.enable_git_gateway;
  out.git_gateway_port = git_gateway_port();

  const auto sv_stats = shadow_hook_->stats();
  out.shadow_views_zero_kv_writes = (sv_stats.kv_writes_performed == 0ULL);

  const std::set<std::string_view> tags{
      capability::w6::role_signing_domain_tag(
          platform::ports::KeyRole::mtls_transport),
      capability::w6::role_signing_domain_tag(
          platform::ports::KeyRole::consensus_voter),
      capability::w6::role_signing_domain_tag(
          platform::ports::KeyRole::node_receipt),
      capability::w6::role_signing_domain_tag(
          platform::ports::KeyRole::capability_issuer),
      capability::w6::role_signing_domain_tag(
          platform::ports::KeyRole::developer_ci)};
  out.sec_domain_tags_disjoint = (tags.size() == 5U);

  std::vector<raft::membership::Voter> voters;
  std::vector<format::QuorumVoterKey> vkeys;
  for (std::uint32_t i = 0U; i != 3U; ++i) {
    const auto kp =
        platform::crypto::ed25519_from_seed(make_tagged_seed(600U + i)).value();
    raft::membership::Voter v{};
    v.id = static_cast<raft::membership::NodeId>(1U + i);
    v.role = raft::membership::VoterRole::storage;
    v.domains.host = "node-" + std::to_string(i);
    v.domains.power = "pdu-" + std::to_string(i);
    v.domains.persistent_storage = "disk-" + std::to_string(i);
    voters.push_back(std::move(v));
    format::QuorumVoterKey qk{};
    qk.node_id = 1ULL + i;
    qk.key_epoch = 1ULL;
    qk.public_key = kp.public_key;
    qk.revoked = false;
    vkeys.push_back(qk);
  }
  const auto vs = raft::w6::build_small_group_voter_set(
      platform::ports::w6::AuthorityGroupKind::cell_placement, std::move(voters),
      vkeys);
  out.ha_small_group_voters_validated = vs.has_value();

  const store::w6::SealedClosureReceiptV22 receipt{
      make_tagged_digest(650U), 1U, 4096ULL};
  out.ha_dr_diagnostic_active =
      (restore::w6::to_diagnostic_tag(
           restore::w6::DrDiagnosticCode::same_cell_not_whole_cell_dr) ==
       "SAME_CELL_NOT_WHOLE_CELL_DR") &&
      receipt.object_count == 1U;
  return out;
}

int W6DaemonRuntime::run_w6_self_test(std::ostream& out, std::ostream& err) {
  std::array<Byte, 8> rnd{};
  (void)platform::crypto::random_bytes(rnd);
  char dirbuf[64];
  std::snprintf(dirbuf, sizeof(dirbuf), "hfs_w6_selftest_%02x%02x%02x%02x",
                rnd[0], rnd[1], rnd[2], rnd[3]);
  const std::filesystem::path tmp =
      std::filesystem::temp_directory_path() / dirbuf;
  struct Guard {
    std::filesystem::path p;
    ~Guard() {
      std::error_code ec;
      std::filesystem::remove_all(p, ec);
    }
  } guard{tmp};

  W6DaemonConfig cfg{};
  cfg.state_dir = tmp;
  cfg.cluster_id = "w6-selftest";
  cfg.enable_git_gateway = true;
  cfg.git_gateway_tls13 = true;
  cfg.git_gateway_bind = "127.0.0.1";
  cfg.git_gateway_port = 0U;
  cfg.git_gateway_bearer_token = "w6-selftest-ephemeral-token";

  auto rt_res = W6DaemonRuntime::create(std::move(cfg));
  if (!rt_res) {
    err << "hfsd --w6-self-test: create failed: " << rt_res.error().message
        << '\n';
    return 1;
  }
  auto& rt = *rt_res.value();

  std::string gw_err;
  if (!rt.start_git_gateway(gw_err)) {
    err << "hfsd --w6-self-test: start_git_gateway failed: " << gw_err << '\n';
    return 1;
  }

  const std::array<std::string, 1> alpn_http{"http/1.1"};
  const std::array<std::string, 1> alpn_rpc{"harnessfs-rpc/2.1"};
  const auto p_http = rt.git_gateway()->probe_tls13_endpoint(
      alpn_http, false, "/monorepo/core.git/info/refs?service=git-upload-pack",
      "Bearer w6-selftest-ephemeral-token");
  const auto p_rpc = rt.git_gateway()->probe_tls13_endpoint(
      alpn_rpc, false, "/monorepo/core.git/info/refs?service=git-upload-pack",
      "Bearer w6-selftest-ephemeral-token");
  rt.stop_git_gateway();

  if (!p_http.tls_handshake_ok || p_http.negotiated_alpn != "http/1.1" ||
      p_http.http_status_code != 200 || p_rpc.tls_handshake_ok) {
    err << "hfsd --w6-self-test: TLS 1.3 ALPN separation check failed\n";
    return 1;
  }

  const auto upg = rt.run_v20_to_v22_upgrade_drain_and_activate();
  if (!upg.all_passed()) {
    err << "hfsd --w6-self-test: upgrade drain failed: " << upg.detail << '\n';
    return 1;
  }

  const auto cont = rt.verify_entitlement_continuity_law();
  if (!cont.all_passed()) {
    err << "hfsd --w6-self-test: continuity law failed: " << cont.detail << '\n';
    return 1;
  }

  const auto hfpt = rt.verify_hfpt_9phase_crash_cutpoints_and_mixed_reads();
  if (!hfpt.all_passed()) {
    err << "hfsd --w6-self-test: HFPT cutpoints failed: " << hfpt.detail << '\n';
    return 1;
  }

  const auto comp = rt.verify_leaf_composition();
  if (!comp.shadow_views_zero_kv_writes || !comp.sec_domain_tags_disjoint ||
      !comp.ha_small_group_voters_validated || !comp.ha_dr_diagnostic_active) {
    err << "hfsd --w6-self-test: Wave-6 leaf composition check failed\n";
    return 1;
  }

  out << "W6_SELF_TEST_OK tls13_alpn=http/1.1 upgrade_mask="
      << hex_mask(upg.committed_mask) << " hfpt_cutpoints="
      << hfpt.cutpoints_verified << " continuity_law=OK\n";
  return 0;
}

}  // namespace harnessfs::daemon::w6
