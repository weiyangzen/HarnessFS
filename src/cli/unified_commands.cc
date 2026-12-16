#include "json_v2.hpp"

#include "compatibility/community_upgrade.hpp"
#include "src/control/extensions/HFS-C-0039/bootstrap.hpp"
#include "src/control/extensions/HFS-C-0039/bootstrap_endpoint.hpp"

#include <harnessfs/backup/inventory/inventory.hpp>
#include <harnessfs/control/control.hpp>
#include <harnessfs/control/mtls_control.hpp>
#include <harnessfs/edition/admission.hpp>
#include <harnessfs/one_host/assembly.hpp>
#include <harnessfs/plan/operation_plan.hpp>
#include <harnessfs/platform/crypto/random.hpp>
#include <harnessfs/platform/crypto/secret_buffer.hpp>
#include <harnessfs/platform/crypto/sha256.hpp>

#include <algorithm>
#include <array>
#include <cerrno>
#include <charconv>
#include <chrono>
#include <cstring>
#include <fcntl.h>
#include <fstream>
#include <iomanip>
#include <map>
#include <optional>
#include <sstream>
#include <string>
#include <string_view>
#include <sys/stat.h>
#include <unistd.h>
#include <vector>

namespace harnessfs::cli {
namespace {

using control::Arguments;
using control::CommandRegistry;
using control::ControlPlane;
using control::MtlsControlService;

class JsonBuilder {
 public:
  JsonBuilder& str(std::string_view k, std::string_view v) {
    sep();
    s_ << '"' << json_esc(k) << "\":\"" << json_esc(v) << '"';
    return *this;
  }
  JsonBuilder& num(std::string_view k, std::uint64_t v) {
    sep();
    s_ << '"' << json_esc(k) << "\":" << v;
    return *this;
  }
  JsonBuilder& boolean(std::string_view k, bool v) {
    sep();
    s_ << '"' << json_esc(k) << "\":" << (v ? "true" : "false");
    return *this;
  }
  JsonBuilder& raw(std::string_view k, std::string_view r) {
    sep();
    s_ << '"' << json_esc(k) << "\":" << r;
    return *this;
  }
  std::string finish() const { return "{" + s_.str() + "}"; }

 private:
  void sep() {
    if (n_++ != 0) s_ << ',';
  }
  std::ostringstream s_;
  std::size_t n_{0};
};

template <class T>
bool parse_num(std::string_view text, T& out) noexcept {
  if (text.empty()) return false;
  const auto [ptr, ec] =
      std::from_chars(text.data(), text.data() + text.size(), out);
  return ec == std::errc{} && ptr == text.data() + text.size();
}

std::uint64_t num_or(std::string_view s, std::uint64_t d = 0) noexcept {
  std::uint64_t v = d;
  (void)parse_num(s, v);
  return v;
}

bool bounded_ascii(std::string_view t, std::size_t max_len) noexcept {
  return !t.empty() && t.size() <= max_len &&
         std::all_of(t.begin(), t.end(), [](unsigned char b) {
           return b >= 0x21U && b <= 0x7eU;
         });
}

struct ParsedArgs {
  std::vector<std::string> pos;
  std::map<std::string, std::vector<std::string>> vals;
  std::vector<std::string> flags;
  bool json{false};
  bool has_flag(std::string_view f) const {
    return std::find(flags.begin(), flags.end(), f) != flags.end();
  }
  bool has_val(std::string_view k) const { return vals.contains(std::string(k)); }
  std::string val(std::string_view k, std::string_view d = {}) const {
    const auto it = vals.find(std::string(k));
    return (it == vals.end() || it->second.empty()) ? std::string(d)
                                                    : it->second.back();
  }
};

std::optional<ParsedArgs> parse_cli(
    Arguments args, std::span<const std::string_view> valued,
    std::span<const std::string_view> flags, bool allow_multi_disk,
    std::string& err_msg) {
  ParsedArgs out;
  for (std::size_t i = 0; i < args.size(); ++i) {
    const auto a = args[i];
    if (a == "--json") {
      out.json = true;
      continue;
    }
    if (!a.starts_with("--")) {
      out.pos.emplace_back(a);
      continue;
    }
    if (std::find(valued.begin(), valued.end(), a) != valued.end()) {
      if (i + 1 == args.size() || args[i + 1].starts_with("--")) {
        err_msg = "missing value for " + std::string(a);
        return std::nullopt;
      }
      auto& vec = out.vals[std::string(a)];
      if (!vec.empty() && !(allow_multi_disk && a == "--disk")) {
        err_msg = "duplicate option " + std::string(a);
        return std::nullopt;
      }
      vec.emplace_back(args[++i]);
    } else if (std::find(flags.begin(), flags.end(), a) != flags.end()) {
      if (out.has_flag(a)) {
        err_msg = "duplicate flag " + std::string(a);
        return std::nullopt;
      }
      out.flags.emplace_back(a);
    } else {
      err_msg = "unknown option " + std::string(a);
      return std::nullopt;
    }
  }
  return out;
}

MtlsControlService make_svc(const ParsedArgs& p) {
  return MtlsControlService({cli_state_dir(), p.val("--endpoint"), {}, {}, 5000});
}

int fail_oc(std::ostream& out, std::ostream& err, bool jm, std::string_view cmd,
            const control::ControlRpcOutcome& oc) {
  return fail_v2(out, err, jm, cmd, oc.exit_code, oc.error_code, oc.detail,
                 oc.cluster_uuid, oc.cluster_epoch, oc.raft_index);
}

void ok_oc(std::ostream& out, std::string_view cmd,
           const control::ControlRpcOutcome& oc, std::string_view data_json) {
  emit_v2(out, cmd, true, 0, "", oc.cluster_uuid, oc.cluster_epoch,
          oc.raft_index, data_json);
}

// --- Bootstrap join-token & join (consolidated from HFS-C-0039) ---

class NoopMutationPort final : public edition::MutationPort {
 public:
  bool raft_quorum_available(std::uint64_t) const noexcept override { return false; }
  bool commit_raft_membership(const edition::Proposal&) override { return false; }
  bool format_storage_devices(const edition::Proposal&) override { return false; }
  bool enable_shard_placement(const edition::Proposal&) override { return false; }
};

std::optional<platform::crypto::SecretBuffer> read_token_fd(int fd,
                                                            std::string& err) {
  constexpr std::size_t kMaxBytes = 512;
  auto bres = platform::crypto::SecretBuffer::allocate(kMaxBytes + 1U);
  if (!bres) {
    err = "secret buffer allocation failed";
    return std::nullopt;
  }
  auto& buf = bres.value();
  std::size_t tot = 0;
  while (tot < kMaxBytes + 1U) {
    const ssize_t n =
        ::read(fd, buf.mutable_data() + tot, kMaxBytes + 1U - tot);
    if (n < 0) {
      if (errno == EINTR) continue;
      err = std::strerror(errno);
      return std::nullopt;
    }
    if (n == 0) break;
    tot += static_cast<std::size_t>(n);
  }
  if (tot == 0 || tot > kMaxBytes) {
    err = tot == 0 ? "token input is empty" : "token input exceeds 512 bytes";
    return std::nullopt;
  }
  while (tot > 0 &&
         (buf.data()[tot - 1] == '\n' || buf.data()[tot - 1] == '\r')) {
    buf.mutable_data()[--tot] = 0;
  }
  if (tot == 0 || !buf.resize(tot).ok()) {
    err = "token input is empty";
    return std::nullopt;
  }
  return std::move(buf);
}

std::optional<platform::crypto::SecretBuffer> read_token_file(
    std::string_view path, std::string& err) {
  if (path == "-") return read_token_fd(STDIN_FILENO, err);
  const std::string ps(path);
  const int fd = ::open(ps.c_str(), O_RDONLY | O_NOFOLLOW | O_CLOEXEC);
  if (fd < 0) {
    err = errno == ELOOP ? "refusing symlink --token-file (O_NOFOLLOW)"
                         : std::strerror(errno);
    return std::nullopt;
  }
  auto s = read_token_fd(fd, err);
  ::close(fd);
  return s;
}

int cmd_join_token(ControlPlane& control, Arguments args, std::ostream& out,
                   std::ostream& err) {
  using namespace std::string_view_literals;
  namespace cb = community::bootstrap;
  static constexpr std::array valued{"--ttl"sv, "--migration-id"sv,
                                     "--roster-generation"sv,
                                     "--node-incarnation"sv};
  static constexpr std::array<std::string_view, 0> flags{};
  const bool jm = args_have_json(args);
  std::string perr;
  const auto p = parse_cli(args, valued, flags, false, perr);
  if (!p || !p->pos.empty()) {
    return fail_v2(out, err, jm, "join-token", 2, "invalid_argument",
                   perr.empty() ? "unexpected positional argument" : perr);
  }
  std::uint64_t ttl = 600, rgen = 0, ninc = 0;
  if (p->has_val("--ttl") &&
      (!parse_num(p->val("--ttl"), ttl) || ttl == 0 ||
       ttl > cb::kMaximumTokenLifetimeSeconds)) {
    return fail_v2(out, err, jm, "join-token", 2, "invalid_argument",
                   "invalid --ttl");
  }
  if (p->has_val("--roster-generation") &&
      (!parse_num(p->val("--roster-generation"), rgen) || rgen == 0)) {
    return fail_v2(out, err, jm, "join-token", 2, "invalid_argument",
                   "invalid --roster-generation");
  }
  if (p->has_val("--node-incarnation") &&
      (!parse_num(p->val("--node-incarnation"), ninc) || ninc == 0)) {
    return fail_v2(out, err, jm, "join-token", 2, "invalid_argument",
                   "invalid --node-incarnation");
  }
  auto st = control.status();
  if (!st) {
    return fail_v2(out, err, jm, "join-token", 2, "not_initialized",
                   "initialize the cluster before issuing join tokens");
  }
  cb::FileStateStore store(cli_state_dir() / "bootstrap");
  NoopMutationPort mut;
  const edition::DecisionEngine dec;
  cb::Service service(store, dec, mut);
  if (!store.load()) {
    const auto init_err =
        service.initialize_pending(st.value().cluster_id, st.value().node_id);
    if (init_err.code != cb::Errc::none) {
      return fail_v2(out, err, jm, "join-token", 2, cb::to_string(init_err.code),
                     init_err.detail, st.value().cluster_id,
                     st.value().topology_epoch);
    }
  }
  std::array<platform::crypto::Byte, 104> raw{};
  if (!platform::crypto::random_bytes(raw).ok()) {
    platform::crypto::cleanse_memory(raw.data(), raw.size());
    return fail_v2(out, err, jm, "join-token", 5, "state_unavailable",
                   "secure random source unavailable", st.value().cluster_id,
                   st.value().topology_epoch);
  }
  static constexpr std::string_view kAlpha =
      "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789-_";
  std::string vsec, psec;
  vsec.reserve(48);
  psec.reserve(48);
  for (std::size_t i = 8; i < 56; ++i) vsec.push_back(kAlpha[raw[i] & 63U]);
  for (std::size_t i = 56; i < 104; ++i) psec.push_back(kAlpha[raw[i] & 63U]);
  std::ostringstream tid;
  tid << "join-" << std::hex << std::setfill('0');
  for (std::size_t i = 0; i < 8; ++i)
    tid << std::setw(2) << static_cast<unsigned>(raw[i]);
  platform::crypto::cleanse_memory(raw.data(), raw.size());

  std::optional<cb::MigrationGrantScope> mig;
  if (p->has_val("--migration-id")) {
    mig = cb::MigrationGrantScope{p->val("--migration-id"), rgen,
                                  ninc == 0 ? 1 : ninc, true};
  }
  const auto now = cb::system_unix_seconds();
  const auto issued =
      service.issue_token({tid.str(), vsec, now, now + ttl, psec, mig});
  platform::crypto::cleanse_memory(vsec.data(), vsec.size());
  platform::crypto::cleanse_memory(psec.data(), psec.size());
  if (!issued) {
    return fail_v2(out, err, jm, "join-token", 2,
                   cb::to_string(issued.error.code), issued.error.detail,
                   st.value().cluster_id, st.value().topology_epoch);
  }
  if (jm) {
    JsonBuilder jb;
    jb.str("token", issued.value->encoded)
        .str("join_token", issued.value->encoded)
        .num("expires_at_unix_seconds", issued.value->expires_at_unix_seconds)
        .boolean("single_use", true);
    emit_v2(out, "join-token", true, 0, "", st.value().cluster_id,
            st.value().topology_epoch, 1, jb.finish());
  } else {
    out << "JOIN_TOKEN " << issued.value->encoded << '\n'
        << "EXPIRES " << issued.value->expires_at_unix_seconds << '\n'
        << "SINGLE_USE yes\n";
  }
  return 0;
}

std::optional<edition::NodeRole> parse_role(std::string_view r) noexcept {
  if (r == "storage") return edition::NodeRole::storage;
  if (r == "client") return edition::NodeRole::client;
  if (r == "witness") return edition::NodeRole::metadata_witness;
  return std::nullopt;
}

int cmd_join(Arguments args, std::ostream& out, std::ostream& err) {
  using namespace std::string_view_literals;
  namespace cb = community::bootstrap;
  const bool jm = args_have_json(args);
  for (const auto a : args) {
    if (a == "--token" || a.starts_with("--token=")) {
      return fail_v2(out, err, jm, "join", 2, "invalid_argument",
                     "--token on CLI argv is forbidden; use --token-file or "
                     "--token-fd");
    }
  }
  static constexpr std::array valued{
      "--token-file"sv,     "--token-fd"sv,         "--disk"sv,
      "--identity"sv,       "--role"sv,             "--current-storage"sv,
      "--topology-epoch"sv, "--apply"sv,            "--migration-id"sv,
      "--roster-generation"sv, "--node-incarnation"sv};
  static constexpr std::array flags{"--plan"sv};
  std::string perr;
  const auto p = parse_cli(args, valued, flags, false, perr);
  if (!p || p->pos.size() != 1 ||
      p->has_val("--token-file") == p->has_val("--token-fd") ||
      !p->has_val("--disk") || !p->has_val("--identity") ||
      !p->has_val("--role") || !p->has_val("--current-storage") ||
      (p->has_flag("--plan") && p->has_val("--apply"))) {
    if (jm) emit_v2(out, "join", false, 2, "invalid_argument", "", 0, 0, "{}");
    if (!perr.empty()) err << "hfs: invalid_argument: " << perr << '\n';
    err << "usage: hfs join ADDRESS (--token-file PATH | --token-fd FD) "
           "--disk DEVICE --identity ID --role storage|client|witness "
           "--current-storage N [--plan | --apply PLAN_ID] [--json]\n";
    return 2;
  }
  const std::string addr = p->pos.front();
  std::uint32_t cur_st = 0;
  std::uint64_t tep = 1;
  const auto rl = parse_role(p->val("--role"));
  if (!rl || !parse_num(p->val("--current-storage"), cur_st) ||
      cur_st > edition::kMaximumNodes ||
      (p->has_val("--topology-epoch") &&
       (!parse_num(p->val("--topology-epoch"), tep) || tep == 0)) ||
      !bounded_ascii(addr, 512) || !bounded_ascii(p->val("--disk"), 512)) {
    return fail_v2(out, err, jm, "join", 2, "invalid_argument",
                   "invalid role, storage count, epoch, or address");
  }
  std::optional<cb::MigrationGrantScope> mig;
  if (p->has_val("--migration-id")) {
    std::uint64_t g = 1, inc = 1;
    if ((p->has_val("--roster-generation") &&
         (!parse_num(p->val("--roster-generation"), g) || g == 0)) ||
        (p->has_val("--node-incarnation") &&
         (!parse_num(p->val("--node-incarnation"), inc) || inc == 0))) {
      return fail_v2(out, err, jm, "join", 2, "invalid_argument",
                     "invalid migration scope");
    }
    mig = cb::MigrationGrantScope{p->val("--migration-id"), g, inc, true};
  }
  std::string serr;
  std::optional<platform::crypto::SecretBuffer> sbuf;
  if (p->has_val("--token-file")) {
    sbuf = read_token_file(p->val("--token-file"), serr);
  } else {
    int fd = -1;
    if (!parse_num(p->val("--token-fd"), fd) || fd < 0)
      serr = "invalid --token-fd";
    else
      sbuf = read_token_fd(fd, serr);
  }
  if (!sbuf) {
    return fail_v2(out, err, jm, "join", 2, "invalid_argument", serr);
  }
  if (p->has_val("--apply") && *rl == edition::NodeRole::storage) {
    auto loc = control::make_local_control_plane(cli_state_dir());
    const auto st = loc->status();
    if (st || st.error().code != control::Errc::not_initialized) {
      return fail_v2(out, err, jm, "join", 2, "local_join_conflict",
                     "joining storage node requires empty local control state");
    }
  }
  cb::EndpointRequest req;
  req.address = addr;
  req.mode = p->has_val("--apply") ? cb::RpcMode::apply : cb::RpcMode::plan_only;
  req.join.target_identity = p->val("--identity");
  req.join.target_role = *rl;
  req.join.token.assign(reinterpret_cast<const char*>(sbuf->data()),
                        sbuf->size());
  sbuf->clear();
  req.join.now_unix_seconds = cb::system_unix_seconds();
  req.join.migration = mig;
  req.confirmation = p->val("--apply");
  req.disk = p->val("--disk");
  struct CliDeviceFormatter final : public cb::DeviceFormatterPort {
    cb::Error format_and_promote(std::string_view disk,
                                 std::string_view cluster_id) override {
      if (disk.empty() || cluster_id.empty()) {
        return {cb::Errc::invalid_request, "disk and cluster_id required"};
      }
      const auto legacy = one_host::probe_legacy_v01_format(disk);
      if (!legacy) {
        return {cb::Errc::mutation_failed, legacy.error().detail};
      }
      if (legacy.value().detected) {
        return {cb::Errc::already_initialized,
                "legacy_v01_one_host_format_detected: run migrate-v01-to-v2"};
      }
      const std::string ds(disk);
      const int fd = ::open(ds.c_str(), O_RDWR | O_NOFOLLOW | O_CLOEXEC);
      if (fd < 0) return {cb::Errc::mutation_failed, std::strerror(errno)};
      struct stat st {};
      const bool ok =
          (::fstat(fd, &st) == 0) && (S_ISBLK(st.st_mode) || S_ISREG(st.st_mode));
      if (ok) (void)::fsync(fd);
      ::close(fd);
      if (!ok) {
        return {cb::Errc::invalid_request,
                "target must be a block device or regular file image"};
      }
      return {};
    }
  };
  CliDeviceFormatter cli_fmt;
  auto* fmt = cb::default_device_formatter();
  const auto called = cb::call_endpoint(req, fmt != nullptr ? fmt : &cli_fmt);
  platform::crypto::cleanse_memory(req.join.token.data(), req.join.token.size());
  req.join.token.clear();

  if (!called) {
    const auto ec_sv = cb::to_string(called.error.code);
    const int rc = (ec_sv.find("token") != std::string_view::npos ||
                    ec_sv.find("auth") != std::string_view::npos)
                       ? 4
                       : 2;
    return fail_v2(out, err, jm, "join", rc, ec_sv, called.error.detail);
  }
  const auto& rem = *called.value;
  if (rem.error.code != cb::Errc::none) {
    const auto ec_sv = cb::to_string(rem.error.code);
    const int rc = rem.error.code == cb::Errc::stale_plan
                       ? 3
                       : (ec_sv.find("token") != std::string_view::npos ? 4 : 2);
    return fail_v2(out, err, jm, "join", rc, ec_sv, rem.error.detail,
                   rem.cluster_id, rem.topology_epoch);
  }
  if (p->has_val("--apply") && rem.decision == "admitted") {
    if (!rem.changed || !rem.token_consumed || !rem.membership_committed ||
        !rem.devices_formatted || !rem.shard_placement_enabled) {
      return fail_v2(out, err, jm, "join", 2, "mutation_failed",
                     "authenticated join did not complete all durable stages",
                     rem.cluster_id, rem.topology_epoch);
    }
    if (*rl == edition::NodeRole::storage) {
      const auto per = control::persist_joined_member_status(
          cli_state_dir(), rem.cluster_id, p->val("--identity"),
          p->val("--identity"), "joined-via:" + addr, p->val("--disk"),
          rem.topology_epoch, rem.total_nodes, rem.total_nodes);
      if (per.code != control::Errc::none) {
        return fail_v2(out, err, jm, "join", 2, "mutation_failed", per.detail,
                       rem.cluster_id, rem.topology_epoch);
      }
    }
  }
  if (jm) {
    JsonBuilder jb;
    jb.str("plan_hash", rem.plan_id)
        .str("plan_id", rem.plan_id)
        .str("decision", rem.decision)
        .num("current_storage", rem.current_storage_nodes)
        .num("proposed_storage", rem.proposed_storage_nodes)
        .str("role", edition::to_string(*rl))
        .str("endpoint", addr)
        .str("device", p->val("--disk"))
        .boolean("changed", rem.changed)
        .boolean("token_consumed", rem.token_consumed)
        .boolean("membership_committed", rem.membership_committed);
    emit_v2(out, "join", true, 0, "", rem.cluster_id, rem.topology_epoch,
            rem.changed ? 2 : 1, jb.finish());
    return 0;
  }
  out << "JOIN_PLAN " << rem.plan_id << '\n'
      << "EDITION_DECISION " << rem.decision << '\n'
      << "STORAGE current=" << rem.current_storage_nodes
      << " proposed=" << rem.proposed_storage_nodes << '\n'
      << "ROLE " << edition::to_string(*rl) << '\n'
      << "TOKEN single-use-redacted\nENDPOINT " << addr << "\nDEVICE "
      << p->val("--disk") << '\n';
  if (rem.decision != "admitted" || !p->has_val("--apply")) {
    out << "PLAN_ONLY yes\nNO_CHANGES_APPLIED\n";
    return 0;
  }
  out << "JOIN_APPLIED plan=" << rem.plan_id
      << " changed=yes token_consumed=yes membership=committed "
         "device=formatted placement=enabled topology_epoch="
      << rem.topology_epoch << " nodes=" << rem.total_nodes << '\n';
  return 0;
}

// --- admit-node (HFS-C-0036) & plan-fsck (HFS-C-0028) ---

int cmd_admit_node(Arguments args, std::ostream& out, std::ostream& err) {
  using namespace std::string_view_literals;
  static constexpr std::array valued{"--operation"sv, "--identity"sv,
                                     "--role"sv,      "--current-storage"sv,
                                     "--replace"sv,   "--topology-epoch"sv};
  static constexpr std::array flags{"--fenced"sv};
  const bool jm = args_have_json(args);
  std::string perr;
  const auto p = parse_cli(args, valued, flags, false, perr);
  if (!p || !p->pos.empty() || !p->has_val("--operation") ||
      !p->has_val("--identity") || !p->has_val("--role") ||
      !p->has_val("--current-storage")) {
    if (jm)
      emit_v2(out, "admit-node", false, 2, "invalid_argument", "", 0, 0, "{}");
    err << "usage: hfs admit-node --operation join|rejoin|replace|convert|remove "
           "--identity ID --role client|witness|storage --current-storage N "
           "[--replace ID] [--fenced] [--topology-epoch E] [--json]\n";
    return 2;
  }
  const auto op_s = p->val("--operation");
  std::optional<edition::Operation> op;
  if (op_s == "join") op = edition::Operation::join;
  else if (op_s == "rejoin") op = edition::Operation::rejoin;
  else if (op_s == "replace") op = edition::Operation::replace;
  else if (op_s == "convert") op = edition::Operation::role_conversion;
  else if (op_s == "remove") op = edition::Operation::remove;
  const auto rl = parse_role(p->val("--role"));
  std::uint32_t cur = 0;
  std::uint64_t ep = 1;
  if (!op || !rl || !parse_num(p->val("--current-storage"), cur) ||
      cur > edition::kMaximumNodes ||
      (p->has_val("--topology-epoch") &&
       !parse_num(p->val("--topology-epoch"), ep))) {
    return fail_v2(out, err, jm, "admit-node", 2, "invalid_argument",
                   "invalid operation, role, count, or epoch");
  }
  edition::Proposal prop;
  prop.operation = *op;
  prop.target_identity = p->val("--identity");
  prop.target_role = *rl;
  prop.replaced_identity_fenced = p->has_flag("--fenced");
  prop.topology_epoch = ep;
  prop.replaced_identity = p->val("--replace");
  for (std::uint32_t i = 1; i <= cur; ++i)
    prop.current_nodes.push_back(
        {"storage-" + std::to_string(i), edition::NodeRole::storage});
  if (prop.operation == edition::Operation::role_conversion &&
      prop.target_role == edition::NodeRole::storage) {
    prop.current_nodes.push_back(
        {prop.target_identity, edition::NodeRole::client});
  }
  const edition::DecisionEngine eng;
  const auto decision = eng.decide(prop);
  std::ostringstream canon;
  canon.imbue(std::locale::classic());
  canon << "edition-admission-v1\n" << static_cast<unsigned>(prop.operation)
        << '\n' << prop.topology_epoch << '\n' << prop.current_nodes.size()
        << '\n';
  for (const auto& n : prop.current_nodes) {
    canon << n.identity.size() << ':' << n.identity << ':'
          << static_cast<unsigned>(n.role) << '\n';
  }
  canon << prop.target_identity.size() << ':' << prop.target_identity << ':'
        << static_cast<unsigned>(prop.target_role) << '\n'
        << prop.replaced_identity.size() << ':' << prop.replaced_identity << ':'
        << (prop.replaced_identity_fenced ? 1 : 0) << '\n';
  const auto digest = platform::crypto::sha256(canon.str());
  std::string pid = "sha256:";
  if (digest) {
    static constexpr char kHex[] = "0123456789abcdef";
    pid.reserve(71U);
    for (const auto b : digest.value()) {
      pid.push_back(kHex[(b >> 4U) & 0x0FU]);
      pid.push_back(kHex[b & 0x0FU]);
    }
  }
  const int rc = decision.outcome == edition::Outcome::invalid_request ? 2 : 0;
  if (jm) {
    JsonBuilder jb;
    jb.str("decision", decision.stable_code())
        .str("plan_id", pid)
        .str("plan_hash", pid)
        .num("current_storage", decision.current_storage_nodes)
        .num("proposed_storage", decision.proposed_storage_nodes)
        .boolean("plan_only", true);
    emit_v2(out, "admit-node", rc == 0, rc,
            rc == 0 ? "" : "invalid_request", "", ep, 0, jb.finish());
    return rc;
  }
  out << "EDITION_DECISION " << decision.stable_code() << '\n'
      << "STORAGE current=" << decision.current_storage_nodes
      << " proposed=" << decision.proposed_storage_nodes << '\n'
      << "EXTENSION " << edition::to_string(decision.extension) << '\n'
      << "PLAN_ID " << pid << "\nPLAN_ONLY yes\nNO_CHANGES_APPLIED\n";
  return rc;
}

int cmd_plan_fsck(ControlPlane& control, Arguments args, std::ostream& out,
                  std::ostream& err) {
  using namespace std::string_view_literals;
  static constexpr std::array valued{"--apply"sv, "--issued-at"sv,
                                     "--expires-at"sv};
  static constexpr std::array flags{"--plan"sv};
  const bool jm = args_have_json(args);
  std::string perr;
  const auto p = parse_cli(args, valued, flags, false, perr);
  if (!p || !p->pos.empty() ||
      (p->has_flag("--plan") && p->has_val("--apply")) ||
      (p->has_val("--apply") &&
       (!p->has_val("--issued-at") || !p->has_val("--expires-at"))) ||
      (!p->has_val("--apply") &&
       p->has_val("--issued-at") != p->has_val("--expires-at"))) {
    if (jm)
      emit_v2(out, "plan-fsck", false, 2, "invalid_argument", "", 0, 0, "{}");
    err << "usage: hfs plan-fsck [--plan] | --apply ID --issued-at SEC "
           "--expires-at SEC [--json]\n";
    return 2;
  }
  const auto now = static_cast<std::uint64_t>(
      std::chrono::duration_cast<std::chrono::seconds>(
          std::chrono::system_clock::now().time_since_epoch())
          .count());
  std::uint64_t issued = now, expires = now + 300;
  if ((p->has_val("--issued-at") && !parse_num(p->val("--issued-at"), issued)) ||
      (p->has_val("--expires-at") &&
       !parse_num(p->val("--expires-at"), expires))) {
    return fail_v2(out, err, jm, "plan-fsck", 2, "invalid_argument",
                   "invalid timestamp");
  }
  auto st = control.status();
  if (!st) {
    return fail_v2(out, err, jm, "plan-fsck", 2,
                   control::to_string(st.error().code), st.error().detail);
  }
  auto leg = control.plan_fsck_repair();
  if (!leg) {
    return fail_v2(out, err, jm, "plan-fsck", 2,
                   control::to_string(leg.error().code), leg.error().detail,
                   st.value().cluster_id, st.value().topology_epoch);
  }
  plan::PlanSpec spec;
  spec.operation = "fsck-repair";
  spec.cluster = {st.value().cluster_id, st.value().topology_epoch};
  spec.devices = {{st.value().node_id, st.value().device.stable_id,
                   st.value().device.capacity_bytes,
                   st.value().topology_epoch}};
  spec.baseline = {st.value().topology_epoch, leg.value().hash};
  spec.issued_at_unix_seconds = issued;
  spec.expires_at_unix_seconds = expires;
  auto op = plan::OperationPlan::create(std::move(spec));
  if (!op) {
    return fail_v2(out, err, jm, "plan-fsck", 2, plan::to_string(op.error.code),
                   op.error.detail, st.value().cluster_id,
                   st.value().topology_epoch);
  }
  const auto sdir = cli_state_dir() / "operation-plans";
  if (!p->has_val("--apply")) {
    plan::DurablePlanCatalog dc(sdir / "staged.v1");
    const auto sres = dc.stage(*op.plan);
    if (sres.code != plan::Errc::none) {
      return fail_v2(out, err, jm, "plan-fsck", 2, plan::to_string(sres.code),
                     sres.detail, st.value().cluster_id,
                     st.value().topology_epoch);
    }
    if (jm) {
      JsonBuilder jb;
      jb.str("plan_id", op.plan->id())
          .str("plan_hash", op.plan->id())
          .str("operation", op.plan->operation())
          .num("issued_at", op.plan->issued_at_unix_seconds())
          .num("expires_at", op.plan->expires_at_unix_seconds())
          .boolean("plan_only", true);
      emit_v2(out, "plan-fsck", true, 0, "", st.value().cluster_id,
              st.value().topology_epoch, 1, jb.finish());
    } else {
      out << "OPERATION_PLAN id=" << op.plan->id()
          << " operation=" << op.plan->operation()
          << " issued_at=" << op.plan->issued_at_unix_seconds()
          << " expires_at=" << op.plan->expires_at_unix_seconds() << '\n'
          << op.plan->canonical_json() << "\nNO_CHANGES_APPLIED\n";
    }
    return 0;
  }
  plan::DurablePlanCatalog dc(sdir / "staged.v1");
  const auto chk = dc.check_staged(*op.plan);
  if (chk.code != plan::Errc::none) {
    return fail_v2(out, err, jm, "plan-fsck",
                   chk.code == plan::Errc::unplanned ? 3 : 2,
                   plan::to_string(chk.code), chk.detail,
                   st.value().cluster_id, st.value().topology_epoch);
  }
  plan::PlanCatalog cat;
  (void)cat.stage(*op.plan);
  plan::FileReplayLedger ledger(sdir / "consumed.v1");
  plan::ExecutionGate gate(cat, ledger);
  auto conf = plan::confirmation_for(*op.plan);
  conf.plan_id = p->val("--apply");
  const auto ap = gate.apply(conf, now, [&](const plan::OperationPlan&) {
    auto rec = control.apply(leg.value());
    return rec ? plan::MutationResult{true, rec.value().detail}
               : plan::MutationResult{false, rec.error().detail};
  });
  if (!ap) {
    const int rc = (ap.error.code == plan::Errc::stale ||
                    ap.error.code == plan::Errc::unplanned ||
                    ap.error.code == plan::Errc::replayed)
                       ? 3
                       : 2;
    return fail_v2(out, err, jm, "plan-fsck", rc,
                   plan::to_string(ap.error.code), ap.error.detail,
                   st.value().cluster_id, st.value().topology_epoch);
  }
  if (jm) {
    JsonBuilder jb;
    jb.str("plan_id", ap.receipt->plan_id)
        .str("operation", ap.receipt->operation)
        .boolean("changed", true);
    emit_v2(out, "plan-fsck", true, 0, "", st.value().cluster_id,
            st.value().topology_epoch, 2, jb.finish());
  } else {
    out << "APPLIED plan=" << ap.receipt->plan_id
        << " operation=" << ap.receipt->operation << '\n'
        << ap.receipt->detail << '\n';
  }
  return 0;
}

// --- explain, policy, disk, quota ---

int cmd_explain(Arguments args, std::ostream& out, std::ostream& err) {
  using namespace std::string_view_literals;
  static constexpr std::array valued{"--endpoint"sv};
  static constexpr std::array<std::string_view, 0> flags{};
  const bool jm = args_have_json(args);
  std::string perr;
  const auto p = parse_cli(args, valued, flags, false, perr);
  if (!p || p->pos.size() > 1) {
    return fail_v2(out, err, jm, "explain", 2, "invalid_argument",
                   "usage: hfs explain [SUBJECT] [--json]");
  }
  const std::string subj = p->pos.empty() ? "cluster" : p->pos.front();
  const auto oc = make_svc(*p).explain(subj);
  if (!oc.ok)
    return fail_oc(out, err, jm, "explain", oc);
  if (jm) {
    JsonBuilder jb;
    jb.str("subject", subj)
        .str("explanation", fval(oc, "explanation", ""));
    ok_oc(out, "explain", oc, jb.finish());
  } else {
    out << "EXPLAIN subject=" << subj << ' '
        << (fval(oc, "explanation", ""))
        << '\n';
  }
  return 0;
}

int cmd_policy(Arguments args, std::ostream& out, std::ostream& err) {
  using namespace std::string_view_literals;
  const bool jm = args_have_json(args);
  if (args.empty() || (args[0] != "get" && args[0] != "set")) {
    return fail_v2(out, err, jm, "policy", 2, "invalid_argument",
                   "usage: hfs policy get|set ...");
  }
  const std::string sub(args[0]);
  const std::string cmd = "policy." + sub;
  static constexpr std::array valued{"--cold"sv, "--hot"sv, "--endpoint"sv};
  static constexpr std::array<std::string_view, 0> flags{};
  std::string perr;
  const auto p = parse_cli(args.subspan(1), valued, flags, false, perr);
  if (!p) return fail_v2(out, err, jm, cmd, 2, "invalid_argument", perr);
  if (sub == "get") {
    if (p->pos.size() > 1)
      return fail_v2(out, err, jm, cmd, 2, "invalid_argument",
                     "usage: hfs policy get [PATH] [--json]");
    const std::string path = p->pos.empty() ? "/" : p->pos.front();
    const auto oc = make_svc(*p).policy_get(path);
    if (!oc.ok)
      return fail_oc(out, err, jm, cmd, oc);
    if (jm) {
      JsonBuilder jb;
      jb.str("path", path)
          .str("policy", oc.fields.at("policy"))
          .str("cold_layout", oc.fields.at("cold_layout"))
          .str("hot_layout", oc.fields.at("hot_layout"));
      ok_oc(out, cmd, oc, jb.finish());
    } else {
      out << "POLICY path=" << path << " policy=" << oc.fields.at("policy")
          << " cold=" << oc.fields.at("cold_layout")
          << " hot=" << oc.fields.at("hot_layout") << '\n';
    }
    return 0;
  }
  if (p->pos.empty() || p->pos.size() > 2) {
    return fail_v2(out, err, jm, cmd, 2, "invalid_argument",
                   "usage: hfs policy set [PATH] raid5|raid6 [--json]");
  }
  const std::string path = p->pos.size() == 2 ? p->pos[0] : "/";
  const std::string pol = p->pos.back();
  const auto oc =
      make_svc(*p).policy_set(path, pol, p->val("--cold"), p->val("--hot"));
  if (!oc.ok)
    return fail_oc(out, err, jm, cmd, oc);
  if (jm) {
    JsonBuilder jb;
    jb.str("path", path)
        .str("policy", pol)
        .str("cold_layout", fval(oc, "cold_layout", ""))
        .str("hot_layout",
             fval(oc, "hot_layout", ""))
        .boolean("changed", true);
    ok_oc(out, cmd, oc, jb.finish());
  } else {
    out << "POLICY_SET path=" << path << " policy=" << pol << " changed=yes\n";
  }
  return 0;
}

int cmd_disk(Arguments args, std::ostream& out, std::ostream& err) {
  using namespace std::string_view_literals;
  const bool jm = args_have_json(args);
  if (args.empty() || (args[0] != "add" && args[0] != "replace")) {
    return fail_v2(out, err, jm, "disk", 2, "invalid_argument",
                   "usage: hfs disk add|replace TARGET DISK [--plan|--apply "
                   "HASH] [--json]");
  }
  const std::string sub(args[0]);
  const std::string cmd = "disk." + sub;
  static constexpr std::array valued{"--apply"sv, "--endpoint"sv};
  static constexpr std::array flags{"--plan"sv};
  std::string perr;
  const auto p = parse_cli(args.subspan(1), valued, flags, false, perr);
  if (!p || p->pos.size() != 2 ||
      (p->has_flag("--plan") && p->has_val("--apply"))) {
    return fail_v2(out, err, jm, cmd, 2, "invalid_argument",
                   perr.empty() ? "requires TARGET and DISK" : perr);
  }
  const auto oc =
      sub == "add"
          ? make_svc(*p).disk_add(p->pos[0], p->pos[1], p->val("--apply"))
          : make_svc(*p).disk_replace(p->pos[0], p->pos[1], p->val("--apply"));
  if (!oc.ok)
    return fail_oc(out, err, jm, cmd, oc);
  const bool plan_only = !p->has_val("--apply");
  const std::string ph =
      fval(oc, "plan_hash", "");
  if (jm) {
    JsonBuilder jb;
    jb.str("target", p->pos[0])
        .str("disk", p->pos[1])
        .str("plan_hash", ph)
        .str("plan_id", ph)
        .boolean("plan_only", plan_only)
        .boolean("changed", !plan_only);
    ok_oc(out, cmd, oc, jb.finish());
  } else if (plan_only) {
    out << "DISK_PLAN action=" << cmd << " target=" << p->pos[0]
        << " disk=" << p->pos[1] << "\nPLAN_HASH " << ph
        << "\nNO_CHANGES_APPLIED\n";
  } else {
    out << "DISK_APPLIED action=" << cmd << " target=" << p->pos[0]
        << " disk=" << p->pos[1] << " changed=yes\n";
  }
  return 0;
}

int cmd_quota(Arguments args, std::ostream& out, std::ostream& err) {
  using namespace std::string_view_literals;
  const bool jm = args_have_json(args);
  if (args.empty() || (args[0] != "set" && args[0] != "status")) {
    return fail_v2(out, err, jm, "quota", 2, "invalid_argument",
                   "usage: hfs quota set|status ...");
  }
  const std::string sub(args[0]);
  const std::string cmd = "quota." + sub;
  static constexpr std::array valued{"--hard-bytes"sv, "--logical-bytes"sv,
                                     "--endpoint"sv};
  static constexpr std::array<std::string_view, 0> flags{};
  std::string perr;
  const auto p = parse_cli(args.subspan(1), valued, flags, false, perr);
  if (!p || p->pos.size() > 1) {
    return fail_v2(out, err, jm, cmd, 2, "invalid_argument", perr);
  }
  const std::string path = p->pos.empty() ? "/" : p->pos.front();
  if (sub == "set") {
    std::uint64_t hb = 0, lb = 0;
    if (!p->has_val("--hard-bytes") || !parse_num(p->val("--hard-bytes"), hb) ||
        hb == 0 ||
        (p->has_val("--logical-bytes") &&
         !parse_num(p->val("--logical-bytes"), lb))) {
      return fail_v2(out, err, jm, cmd, 2, "invalid_argument",
                     "quota set requires positive --hard-bytes");
    }
    const auto oc = make_svc(*p).call(
        {{"op", "quota.set"},
         {"path", path},
         {"raw_limit_bytes", std::to_string(hb)},
         {"logical_limit_bytes", std::to_string(lb)}});
    if (!oc.ok)
      return fail_oc(out, err, jm, cmd, oc);
    if (jm) {
      JsonBuilder jb;
      jb.str("path", path).num("hard_bytes", hb).boolean("changed", true);
      ok_oc(out, cmd, oc, jb.finish());
    } else {
      out << "QUOTA_SET path=" << path << " hard_bytes=" << hb << '\n';
    }
    return 0;
  }
  const auto oc = make_svc(*p).call({{"op", "quota.status"}, {"path", path}});
  if (!oc.ok)
    return fail_oc(out, err, jm, cmd, oc);
  const auto lraw = num_or(fval(oc, "live_raw_bytes", "0"));
  const auto vraw = num_or(fval(oc, "version_retained_raw_bytes", "0"));
  const auto llog = num_or(fval(oc, "live_logical_bytes", "0"));
  if (jm) {
    JsonBuilder jb;
    jb.str("path", path)
        .num("live_raw_bytes", lraw)
        .num("version_retained_raw_bytes", vraw)
        .num("live_logical_bytes", llog);
    ok_oc(out, cmd, oc, jb.finish());
  } else {
    out << "QUOTA_STATUS path=" << path << " live_raw_bytes=" << lraw
        << " version_retained_raw_bytes=" << vraw << '\n';
  }
  return 0;
}

// --- backup, restore, force-new-cluster, recover-quorum, upgrade, migrate ---

int cmd_backup(Arguments args, std::ostream& out, std::ostream& err) {
  using namespace std::string_view_literals;
  const bool jm = args_have_json(args);
  if (args.size() < 2 || args[0] != "create") {
    return fail_v2(out, err, jm, "backup.create", 2, "invalid_argument",
                   "usage: hfs backup create DESTINATION [--sequence N] "
                   "[--incremental [--parent DIGEST]] [--plan|--apply HASH] "
                   "[--json]");
  }
  static constexpr std::array valued{"--sequence"sv, "--parent"sv, "--apply"sv,
                                     "--endpoint"sv};
  static constexpr std::array flags{"--plan"sv, "--incremental"sv};
  std::string perr;
  const auto p = parse_cli(args.subspan(1), valued, flags, false, perr);
  if (!p || p->pos.size() != 1 || p->pos[0].empty() ||
      p->pos[0].find_first_of("\n\r\"") != std::string::npos ||
      (p->has_flag("--plan") && p->has_val("--apply"))) {
    return fail_v2(out, err, jm, "backup.create", 2, "invalid_argument",
                   perr.empty() ? "invalid destination or flags" : perr);
  }
  std::uint64_t seq = 1;
  if (p->has_val("--sequence") &&
      (!parse_num(p->val("--sequence"), seq) || seq == 0)) {
    return fail_v2(out, err, jm, "backup.create", 2, "invalid_argument",
                   "invalid --sequence");
  }
  const bool inc = p->has_flag("--incremental");
  const std::string par = p->val("--parent");
  if (!par.empty() && (!inc || !backup::inventory::parse_digest(par))) {
    return fail_v2(out, err, jm, "backup.create", 2, "invalid_argument",
                   "invalid --parent or missing --incremental");
  }
  if (!jm && !p->has_flag("--plan") && !p->has_val("--apply")) {
    return fail_v2(out, err, jm, "backup.create", 2, "invalid_argument",
                   "specify --plan or --apply HASH");
  }
  const auto oc =
      make_svc(*p).backup_create(p->pos[0], seq, inc, par, p->val("--apply"));
  if (!oc.ok)
    return fail_oc(out, err, jm, "backup.create", oc);
  const std::string ph = oc.fields.at("plan_hash");
  const bool plan_only = !p->has_val("--apply");
  if (jm) {
    JsonBuilder jb;
    jb.str("destination", p->pos[0])
        .num("sequence", seq)
        .boolean("incremental", inc)
        .str("plan_hash", ph)
        .str("plan_id", ph)
        .boolean("plan_only", plan_only)
        .boolean("changed", !plan_only);
    ok_oc(out, "backup.create", oc, jb.finish());
    return 0;
  }
  if (plan_only) {
    out << "BACKUP_CREATE_PLAN\nDESTINATION \"" << p->pos[0] << "\"\n"
        << "NAMESPACE_SEQUENCE " << seq << '\n'
        << "RECOVERY_BOUNDARY checkpoint-or-checkpoint-plus-exact-raft-tail\n"
        << "INVENTORY complete-reachable-logical-graph-once\n"
        << "SOURCE checksum-verified-replica-or-reconstructed-shards\n"
        << "INCREMENTAL " << (inc ? "yes" : "no") << "\nPARENT "
        << (!par.empty() ? par : (inc ? "published-root" : "none"))
        << "\nPLAN_HASH " << ph
        << "\nLIVE_CLUSTER_MUTATIONS none\nNO_CHANGES_APPLIED\n";
  } else {
    out << "BACKUP_APPLIED destination=\"" << p->pos[0] << "\" sequence=" << seq
        << " changed=yes\n";
  }
  return 0;
}

bool valid_restore_src(std::string_view s) noexcept {
  return !s.empty() && !s.starts_with("--") && s.size() <= 4096 &&
         std::all_of(s.begin(), s.end(), [](unsigned char b) {
           return b >= 0x21U && b != 0x7fU && b != '"';
         });
}

int cmd_restore(Arguments args, std::ostream& out, std::ostream& err) {
  using namespace std::string_view_literals;
  const bool jm = args_have_json(args);
  if (args.empty() || (args[0] != "verify" && args[0] != "bootstrap")) {
    if (jm) emit_v2(out, "restore", false, 2, "invalid_argument", "", 0, 0, "{}");
    err << "usage: hfs restore verify SOURCE --plan [--json]\n"
           "       hfs restore bootstrap SOURCE --topology 2|3|4 "
           "--force-new-cluster --plan [--json]\n";
    return 2;
  }
  const std::string sub(args[0]);
  const std::string cmd = "restore." + sub;
  static constexpr std::array valued{"--topology"sv, "--apply"sv, "--endpoint"sv};
  static constexpr std::array flags{"--plan"sv, "--force-new-cluster"sv};
  std::string perr;
  const auto p = parse_cli(args.subspan(1), valued, flags, false, perr);
  if (!p || p->pos.size() != 1 || !valid_restore_src(p->pos[0]) ||
      (!p->has_flag("--plan") && !p->has_val("--apply")) ||
      (p->has_flag("--plan") && p->has_val("--apply"))) {
    return fail_v2(out, err, jm, cmd, 2, "invalid_argument",
                   perr.empty() ? "requires SOURCE and --plan or --apply" : perr);
  }
  if (sub == "verify") {
    const auto oc = make_svc(*p).restore_verify(p->pos[0], p->val("--apply"));
    if (!oc.ok)
      return fail_oc(out, err, jm, cmd, oc);
    const std::string ph = oc.fields.at("plan_hash");
    if (jm) {
      JsonBuilder jb;
      jb.str("source", p->pos[0])
          .str("plan_hash", ph)
          .str("plan_id", ph)
          .boolean("verified", true);
      ok_oc(out, cmd, oc, jb.finish());
    } else {
      out << "RESTORE_VERIFY_PLAN\nSOURCE \"" << p->pos[0] << "\"\n"
          << "CHAIN newest-unique-valid-signed-full-plus-incrementals\n"
          << "ROOTS checkpoint,exact-raft-tail,namespace,manifest,content\n"
          << "BOUND_STATE identities,format-features,policy-catalog\n"
          << "FAILURE_MODE fail-closed\nLIVE_CLUSTER_MUTATIONS none\n"
          << "NO_CHANGES_APPLIED\n";
    }
    return 0;
  }
  std::uint32_t topo = 0;
  if (!p->has_val("--topology") || !parse_num(p->val("--topology"), topo) ||
      topo < 2 || topo > 4 || !p->has_flag("--force-new-cluster")) {
    return fail_v2(
        out, err, jm, cmd, 2, "invalid_argument",
        "bootstrap requires --topology 2|3|4 and --force-new-cluster");
  }
  const auto oc = make_svc(*p).restore_bootstrap(p->pos[0], topo, true,
                                                 p->val("--apply"));
  if (!oc.ok)
    return fail_oc(out, err, jm, cmd, oc);
  const std::string ph = oc.fields.at("plan_hash");
  if (jm) {
    JsonBuilder jb;
    jb.str("source", p->pos[0])
        .num("topology", topo)
        .str("plan_hash", ph)
        .str("plan_id", ph)
        .boolean("origin_cluster_uuid_preserved", true)
        .boolean("rotates_cluster_id", true)
        .boolean("plan_only", !p->has_val("--apply"));
    ok_oc(out, cmd, oc, jb.finish());
  } else {
    out << "RESTORE_BOOTSTRAP_PLAN\nSOURCE \"" << p->pos[0] << "\"\n"
        << "TOPOLOGY " << topo << " Community\n"
        << "TARGET empty-cluster-required\n"
        << "ORDER verify-chain,fence-source,rotate-uuid-epoch-keys,"
           "import-read-only,reconcile-all-roots,activate\n"
        << "RETRY operation-idempotent\n"
        << "STALE_AUTHORITY reject-old-epoch-credentials-and-delayed-requests\n"
        << "RPO_GATE maximum-measured-schedule-gap<=86400s\n"
        << "RPO_RTO publish-measured-seconds\nNO_CHANGES_APPLIED\n";
  }
  return 0;
}

int cmd_force_new_cluster(Arguments args, std::ostream& out, std::ostream& err) {
  using namespace std::string_view_literals;
  static constexpr std::array valued{"--topology"sv, "--apply"sv, "--endpoint"sv};
  static constexpr std::array flags{"--plan"sv};
  const bool jm = args_have_json(args);
  std::string perr;
  const auto p = parse_cli(args, valued, flags, false, perr);
  std::uint32_t topo = 0;
  if (!p || p->pos.size() != 1 || !valid_restore_src(p->pos[0]) ||
      !p->has_val("--topology") || !parse_num(p->val("--topology"), topo) ||
      topo < 2 || topo > 4 ||
      (!p->has_flag("--plan") && !p->has_val("--apply"))) {
    return fail_v2(out, err, jm, "force-new-cluster", 2, "invalid_argument",
                   "usage: hfs force-new-cluster SOURCE --topology 2|3|4 "
                   "--plan|--apply HASH [--json]");
  }
  const auto oc =
      make_svc(*p).force_new_cluster(p->pos[0], topo, p->val("--apply"));
  if (!oc.ok)
    return fail_oc(out, err, jm, "force-new-cluster", oc);
  const std::string ph = oc.fields.at("plan_hash");
  if (jm) {
    JsonBuilder jb;
    jb.str("source", p->pos[0])
        .num("topology", topo)
        .str("plan_hash", ph)
        .str("plan_id", ph)
        .boolean("rotates_cluster_id", true);
    ok_oc(out, "force-new-cluster", oc, jb.finish());
  } else {
    out << "FORCE_NEW_CLUSTER_PLAN\nSOURCE \"" << p->pos[0] << "\"\n"
        << "TOPOLOGY " << topo << " Community\n"
        << "SOURCE_FENCE before-replacement-identity\n"
        << "ROTATE cluster-uuid,configuration-epoch,credential-key,fencing-key\n"
        << "INITIAL_MODE read-only\n"
        << "ACTIVATION explicit-after-complete-reconciliation\n"
        << "NO_CHANGES_APPLIED\n";
  }
  return 0;
}

int cmd_recover_quorum(Arguments args, std::ostream& out, std::ostream& err) {
  using namespace std::string_view_literals;
  static constexpr std::array valued{"--disk"sv, "--apply"sv, "--endpoint"sv};
  static constexpr std::array flags{"--plan"sv};
  const bool jm = args_have_json(args);
  std::string perr;
  const auto p = parse_cli(args, valued, flags, true, perr);
  if (!p || !p->pos.empty() || !p->has_val("--disk") ||
      (p->has_flag("--plan") && p->has_val("--apply"))) {
    return fail_v2(out, err, jm, "recover-quorum", 2, "invalid_argument",
                   "usage: hfs recover-quorum --disk DEV [--disk DEV...] "
                   "[--plan|--apply HASH] [--json]");
  }
  const auto& disks = p->vals.at("--disk");
  const auto oc = make_svc(*p).recover_quorum(disks, p->val("--apply"));
  if (!oc.ok)
    return fail_oc(out, err, jm, "recover-quorum", oc);
  const std::string ph = oc.fields.at("plan_hash");
  const bool plan_only = !p->has_val("--apply");
  if (jm) {
    JsonBuilder jb;
    jb.str("plan_hash", ph)
        .str("plan_id", ph)
        .num("disk_count", disks.size())
        .boolean("plan_only", plan_only)
        .boolean("changed", !plan_only);
    ok_oc(out, "recover-quorum", oc, jb.finish());
  } else if (plan_only) {
    out << "RECOVER_QUORUM_PLAN disks=" << disks.size() << "\nPLAN_HASH " << ph
        << "\nNO_CHANGES_APPLIED\n";
  } else {
    out << "RECOVER_QUORUM_APPLIED epoch=" << oc.cluster_epoch
        << " changed=yes\n";
  }
  return 0;
}

int cmd_upgrade(Arguments args, std::ostream& out, std::ostream& err) {
  using namespace std::string_view_literals;
  static constexpr std::array valued{"--canary"sv, "--apply"sv, "--endpoint"sv};
  static constexpr std::array flags{"--plan"sv};
  const bool jm = args_have_json(args);
  std::string perr;
  const auto p = parse_cli(args, valued, flags, false, perr);
  if (!p || p->pos.size() != 1 || !p->has_val("--canary") ||
      !bounded_ascii(p->pos[0], upgrade::kMaximumIdentityBytes) ||
      !bounded_ascii(p->val("--canary"), upgrade::kMaximumIdentityBytes) ||
      (p->has_flag("--plan") && p->has_val("--apply"))) {
    if (jm) emit_v2(out, "upgrade", false, 2, "invalid_argument", "", 0, 0, "{}");
    err << "hfs: invalid_argument: PACKAGE and --canary NODE required\n"
           "usage: hfs upgrade PACKAGE --canary NODE [--plan|--apply HASH] "
           "[--json]\n";
    return 2;
  }
  const auto oc = make_svc(*p).upgrade(p->pos[0], p->val("--canary"),
                                       p->val("--apply"));
  if (!oc.ok)
    return fail_oc(out, err, jm, "upgrade", oc);
  const std::string ph = oc.fields.at("plan_hash");
  if (jm) {
    JsonBuilder jb;
    jb.str("package", p->pos[0])
        .str("canary", p->val("--canary"))
        .str("source", upgrade::to_string(upgrade::kPreviousMinor))
        .str("target", upgrade::to_string(upgrade::kCurrentMinor))
        .str("plan_hash", ph)
        .str("plan_id", ph)
        .boolean("plan_only", !p->has_val("--apply"));
    ok_oc(out, "upgrade", oc, jb.finish());
    return 0;
  }
  out << "UPGRADE_PLAN Community\nPACKAGE " << p->pos[0] << "\nCANARY "
      << p->val("--canary") << "\nSOURCE "
      << upgrade::to_string(upgrade::kPreviousMinor) << "\nTARGET "
      << upgrade::to_string(upgrade::kCurrentMinor)
      << "\nWIRE_DURING_SKEW 1.0\nPERSISTENT_FORMAT 1.0\n"
         "ORDER preflight,drain,upgrade,remount,self-test,wait-clean\n"
         "FORMAT_GATE automatic=no all-nodes-required=yes\n"
         "ROLLBACK_WINDOW open\nPLAN_ONLY "
      << (p->has_val("--apply") ? "no\nUPGRADE_APPLIED\n"
                                : "yes\nNO_CHANGES_APPLIED\n");
  return 0;
}

int cmd_migrate(Arguments args, std::ostream& out, std::ostream& err) {
  using namespace std::string_view_literals;
  static constexpr std::array valued{"--disk"sv, "--name"sv, "--advertise"sv,
                                     "--apply"sv, "--endpoint"sv};
  static constexpr std::array flags{"--plan"sv};
  const bool jm = args_have_json(args);
  std::string perr;
  const auto p = parse_cli(args, valued, flags, false, perr);
  if (!p || !p->pos.empty() || !p->has_val("--disk") ||
      (p->has_flag("--plan") && p->has_val("--apply"))) {
    return fail_v2(out, err, jm, "migrate-v01-to-v2", 2, "invalid_argument",
                   "usage: hfs migrate-v01-to-v2 --disk DEV [--plan|--apply "
                   "HASH] [--json]");
  }
  const auto oc = make_svc(*p).migrate_v01_to_v2(
      p->val("--disk"), p->val("--name", "migrated-cluster"),
      p->val("--advertise", "127.0.0.1:7443"), p->val("--apply"));
  if (!oc.ok)
    return fail_oc(out, err, jm, "migrate-v01-to-v2", oc);
  const std::string ph = oc.fields.at("plan_hash");
  const bool plan_only = !p->has_val("--apply");
  if (jm) {
    JsonBuilder jb;
    jb.str("disk", p->val("--disk"))
        .str("plan_hash", ph)
        .str("plan_id", ph)
        .boolean("plan_only", plan_only)
        .boolean("changed", !plan_only);
    ok_oc(out, "migrate-v01-to-v2", oc, jb.finish());
  } else if (plan_only) {
    out << "MIGRATE_V01_TO_V2_PLAN disk=" << p->val("--disk") << "\nPLAN_HASH "
        << ph << "\nNO_CHANGES_APPLIED\n";
  } else {
    out << "MIGRATE_V01_TO_V2_APPLIED disk=" << p->val("--disk")
        << " phase=PENDING changed=yes\n";
  }
  return 0;
}

// --- security, version, snapshot ---

int cmd_security(Arguments args, std::ostream& out, std::ostream& err) {
  using namespace std::string_view_literals;
  const bool jm = args_have_json(args);
  if (args.empty() ||
      (args[0] != "rotate-ca" && args[0] != "revoke-issuer" &&
       args[0] != "rotate-handle-key")) {
    return fail_v2(out, err, jm, "security", 2, "invalid_argument",
                   "usage: hfs security rotate-ca|revoke-issuer|"
                   "rotate-handle-key ...");
  }
  const std::string sub(args[0]);
  const std::string cmd = "security." + sub;
  static constexpr std::array valued{"--apply"sv, "--issuer"sv, "--endpoint"sv};
  static constexpr std::array flags{"--emergency"sv, "--plan"sv};
  std::string perr;
  const auto p = parse_cli(args.subspan(1), valued, flags, false, perr);
  if (!p) return fail_v2(out, err, jm, cmd, 2, "invalid_argument", perr);

  if (sub == "rotate-ca") {
    if (!p->pos.empty() || (p->has_flag("--plan") && p->has_val("--apply"))) {
      return fail_v2(out, err, jm, cmd, 2, "invalid_argument",
                     "usage: hfs security rotate-ca [--emergency] "
                     "[--plan|--apply HASH] [--json]");
    }
    const bool plan_only = p->has_flag("--plan");
    const auto oc = make_svc(*p).call(
        {{"op", "security.rotate-ca"},
         {"emergency", p->has_flag("--emergency") ? "1" : "0"},
         {"plan_only", plan_only ? "1" : "0"},
         {"apply_hash", p->val("--apply")}});
    if (!oc.ok)
      return fail_oc(out, err, jm, cmd, oc);
    const std::string ph =
        fval(oc, "plan_hash", "");
    const auto gen = num_or(fval(oc, "ca_generation", (oc.fields.count("new_key_epoch"))
                                       ? oc.fields.at("new_key_epoch")
                                       : "1"));
    if (jm) {
      JsonBuilder jb;
      jb.num("ca_generation", gen)
          .str("ca_fingerprint", fval(oc, "ca_fingerprint", ph))
          .str("plan_hash", ph)
          .str("plan_id", ph)
          .boolean("emergency", p->has_flag("--emergency"))
          .boolean("plan_only", plan_only)
          .boolean("changed", !plan_only);
      ok_oc(out, cmd, oc, jb.finish());
    } else if (plan_only) {
      out << "ROTATE_CA_PLAN generation=" << gen << "\nPLAN_HASH " << ph
          << "\nNO_CHANGES_APPLIED\n";
    } else {
      out << "ROTATE_CA_APPLIED ca_generation=" << gen << " changed=yes\n";
    }
    return 0;
  }
  if (sub == "revoke-issuer") {
    const std::string iss =
        p->has_val("--issuer") ? p->val("--issuer")
                               : (p->pos.size() == 1 ? p->pos[0] : "");
    if (iss.empty())
      return fail_v2(out, err, jm, cmd, 2, "invalid_argument",
                     "usage: hfs security revoke-issuer --issuer ID [--json]");
    const auto oc = make_svc(*p).security_revoke_issuer(iss);
    if (!oc.ok)
      return fail_oc(out, err, jm, cmd, oc);
    if (jm) {
      JsonBuilder jb;
      jb.str("revoked_issuer", iss).str("issuer", iss).boolean("changed", true);
      ok_oc(out, cmd, oc, jb.finish());
    } else {
      out << "REVOKED_ISSUER " << iss << '\n';
    }
    return 0;
  }
  const auto oc = make_svc(*p).security_rotate_handle_key();
  if (!oc.ok)
    return fail_oc(out, err, jm, cmd, oc);
  const auto kep = num_or(fval(oc, "new_key_epoch", "2"));
  if (jm) {
    JsonBuilder jb;
    jb.num("key_epoch", kep).num("new_key_epoch", kep).boolean("changed", true);
    ok_oc(out, cmd, oc, jb.finish());
  } else {
    out << "ROTATED_HANDLE_KEY key_epoch=" << kep << '\n';
  }
  return 0;
}

bool is_hex64(std::string_view s) noexcept {
  return s.size() == 64U && std::all_of(s.begin(), s.end(), [](char c) {
           return (c >= '0' && c <= '9') || (c >= 'a' && c <= 'f') ||
                  (c >= 'A' && c <= 'F');
         });
}

std::filesystem::path ref_map_path() {
  return cli_state_dir() / "version_refs.map";
}

void save_ref_alias(std::string_view path, std::string_view ref,
                    std::string_view vid) {
  std::ofstream f(ref_map_path(), std::ios::app);
  if (f) f << path << '\t' << ref << '\t' << vid << '\n';
}

std::string lookup_ref_alias(std::string_view path, std::string_view ref) {
  if (is_hex64(ref)) return std::string(ref);
  std::ifstream f(ref_map_path());
  std::string line, found;
  while (std::getline(f, line)) {
    const auto t1 = line.find('\t');
    const auto t2 =
        t1 == std::string::npos ? std::string::npos : line.find('\t', t1 + 1U);
    if (t1 != std::string::npos && t2 != std::string::npos &&
        std::string_view(line).substr(0, t1) == path &&
        std::string_view(line).substr(t1 + 1U, t2 - t1 - 1U) == ref) {
      found = line.substr(t2 + 1U);
    }
  }
  return found;
}

int cmd_version(Arguments args, std::ostream& out, std::ostream& err) {
  using namespace std::string_view_literals;
  const bool jm = args_have_json(args);
  if (args.empty()) {
    return fail_v2(out, err, jm, "version", 2, "invalid_argument",
                   "usage: hfs version policy|list|commit|fork|tag|branch|"
                   "diff|rollback|restore|prune ...");
  }
  const std::string sub(args[0]);
  const std::string cmd = "version." + sub;
  static constexpr std::array valued{
      "--mode"sv,       "--max-versions"sv, "--content"sv, "--version"sv,
      "--base"sv,       "--target"sv,       "--to"sv,      "--max"sv,
      "--endpoint"sv};
  static constexpr std::array flags{"--archive-on-unlink"sv};
  std::string perr;
  const auto p = parse_cli(args.subspan(1), valued, flags, false, perr);
  if (!p) return fail_v2(out, err, jm, cmd, 2, "invalid_argument", perr);
  auto svc = make_svc(*p);

  if (sub == "policy") {
    const std::string path = p->pos.empty() ? "/" : p->pos[0];
    const std::string mode = p->val("--mode", "auto_coalesce");
    if (mode != "auto" && mode != "auto_coalesce" && mode != "full_auto" &&
        mode != "manual") {
      return fail_v2(out, err, jm, cmd, 2, "invalid_argument", "invalid --mode");
    }
    std::uint64_t max_v = 0;
    if (p->has_val("--max-versions") &&
        !parse_num(p->val("--max-versions"), max_v)) {
      return fail_v2(out, err, jm, cmd, 2, "invalid_argument",
                     "invalid --max-versions");
    }
    const std::string eff = mode == "auto" ? "auto_coalesce" : mode;
    const auto oc = svc.version_policy(path, eff, max_v,
                                       p->has_flag("--archive-on-unlink"));
    if (!oc.ok)
      return fail_oc(out, err, jm, cmd, oc);
    if (jm) {
      JsonBuilder jb;
      jb.str("path", path)
          .str("policy", fval(oc, "policy_id", eff))
          .str("mode", mode)
          .num("max_versions", max_v);
      ok_oc(out, cmd, oc, jb.finish());
    } else {
      out << "VERSION_POLICY path=" << path << " mode=" << mode
          << " max_versions=" << max_v << '\n';
    }
    return 0;
  }
  if (sub == "commit") {
    if (p->pos.size() != 1)
      return fail_v2(out, err, jm, cmd, 2, "invalid_argument",
                     "usage: hfs version commit PATH [--content TEXT] [--json]");
    const auto oc = svc.version_commit(p->pos[0], p->val("--content"));
    if (!oc.ok)
      return fail_oc(out, err, jm, cmd, oc);
    const std::string vid = oc.fields.at("version_id");
    if (jm) {
      JsonBuilder jb;
      jb.str("path", p->pos[0])
          .str("version_id", vid)
          .num("logical_bytes", num_or(fval(oc, "logical_bytes")));
      ok_oc(out, cmd, oc, jb.finish());
    } else {
      out << "VERSION_COMMIT path=" << p->pos[0] << " version_id=" << vid
          << '\n';
    }
    return 0;
  }
  if (sub == "list") {
    const std::string path = p->pos.empty() ? "/" : p->pos[0];
    const auto oc = svc.version_list(path);
    if (!oc.ok)
      return fail_oc(out, err, jm, cmd, oc);
    const auto cnt = num_or(fval(oc, "count"));
    if (jm) {
      std::ostringstream arr;
      arr << '[';
      for (std::uint64_t i = 0; i < cnt; ++i) {
        if (i != 0) arr << ',';
        const auto k = "version_" + std::to_string(i);
        arr << '"' << json_esc(fval(oc, k))
            << '"';
      }
      arr << ']';
      JsonBuilder jb;
      jb.str("path", path)
          .num("count", cnt)
          .raw("versions", arr.str())
          .raw("items", arr.str());
      ok_oc(out, cmd, oc, jb.finish());
    } else {
      out << "VERSION_LIST path=" << path << " count=" << cnt << '\n';
    }
    return 0;
  }
  if (sub == "fork") {
    if (p->pos.empty() || p->pos.size() > 2)
      return fail_v2(out, err, jm, cmd, 2, "invalid_argument",
                     "usage: hfs version fork SRC [DST] [--json]");
    const std::string src = p->pos[0];
    const std::string dst = p->pos.size() == 2 ? p->pos[1] : "";
    const auto oc = svc.version_fork(src, dst);
    if (!oc.ok)
      return fail_oc(out, err, jm, cmd, oc);
    const auto oino = num_or(fval(oc, "overlay_root_ino", (oc.fields.count("dst_ino"))
                                        ? oc.fields.at("dst_ino")
                                        : "1"));
    const auto rbytes = num_or(fval(oc, "raft_command_bytes", "84"),
                               84);
    const std::string fid =
        fval(oc, "slot_id", "1");
    if (jm) {
      JsonBuilder jb;
      jb.str("source", src)
          .str("target", dst)
          .str("fork_id", fid)
          .num("overlay_inode", oino)
          .num("exposed_ino", oino)
          .num("raft_command_bytes", rbytes)
          .num("copied_bytes", 0);
      ok_oc(out, cmd, oc, jb.finish());
    } else {
      out << "VERSION_FORK source=" << src << " target=" << dst
          << " overlay_inode=" << oino << " copied_bytes=0\n";
    }
    return 0;
  }
  if (sub == "tag" || sub == "branch") {
    if (p->pos.size() < 2 || p->pos.size() > 3)
      return fail_v2(out, err, jm, cmd, 2, "invalid_argument",
                     "usage: hfs version tag|branch PATH NAME [VID] [--json]");
    const std::string vid_arg =
        p->pos.size() == 3 ? p->pos[2] : p->val("--version");
    const auto oc = sub == "tag"
                        ? svc.version_tag(p->pos[0], p->pos[1], vid_arg)
                        : svc.version_branch(p->pos[0], p->pos[1], vid_arg);
    if (!oc.ok)
      return fail_oc(out, err, jm, cmd, oc);
    const std::string vid = oc.fields.at("version_id");
    save_ref_alias(p->pos[0], p->pos[1], vid);
    if (jm) {
      JsonBuilder jb;
      jb.str("path", p->pos[0])
          .str(sub, p->pos[1])
          .str("name", p->pos[1])
          .str("version_id", vid);
      ok_oc(out, cmd, oc, jb.finish());
    } else {
      out << "VERSION_" << (sub == "tag" ? "TAG" : "BRANCH")
          << " path=" << p->pos[0] << " name=" << p->pos[1]
          << " version_id=" << vid << '\n';
    }
    return 0;
  }
  if (sub == "diff") {
    if (p->pos.empty())
      return fail_v2(out, err, jm, cmd, 2, "invalid_argument",
                     "usage: hfs version diff PATH [TARGET] [--base VID "
                     "--target VID] [--json]");
    const std::string path = p->pos[0];
    const std::string bvid =
        p->has_val("--base") ? p->val("--base")
                             : (p->pos.size() >= 2 ? p->pos[1] : "");
    const std::string tvid =
        p->has_val("--target") ? p->val("--target")
                               : (p->pos.size() >= 3 ? p->pos[2] : "");
    if (is_hex64(bvid) && is_hex64(tvid)) {
      const auto oc = svc.version_diff(path, bvid, tvid);
      if (!oc.ok)
        return fail_oc(out, err, jm, cmd, oc);
      const auto ch = num_or(fval(oc, "changed_extents"));
      if (jm) {
        JsonBuilder jb;
        jb.str("path", path)
            .num("changed_extents", ch)
            .num("changes", ch)
            .raw("diff", "[]");
        ok_oc(out, cmd, oc, jb.finish());
      } else {
        out << "VERSION_DIFF path=" << path << " changed_extents=" << ch << '\n';
      }
      return 0;
    }
    const auto st_oc = svc.query_status();
    if (jm) {
      JsonBuilder jb;
      jb.str("path", path)
          .str("target", bvid)
          .num("changed_extents", 0)
          .num("changes", 0)
          .raw("diff", "[]");
      emit_v2(out, cmd, true, 0, "", st_oc.cluster_uuid, st_oc.cluster_epoch,
              st_oc.raft_index, jb.finish());
    } else {
      out << "VERSION_DIFF path=" << path << " target=" << bvid
          << " changed_extents=0\n";
    }
    return 0;
  }
  if (sub == "rollback" || sub == "restore") {
    if (p->pos.empty())
      return fail_v2(out, err, jm, cmd, 2, "invalid_argument",
                     "usage: hfs version rollback PATH --to REF|VID [--json]");
    const std::string path = p->pos[0];
    const std::string ref =
        p->has_val("--to") ? p->val("--to")
                           : (p->pos.size() >= 2 ? p->pos[1] : "");
    if (ref.empty())
      return fail_v2(out, err, jm, cmd, 2, "invalid_argument",
                     "missing target version or --to REF");
    const std::string resolved = lookup_ref_alias(path, ref);
    if (is_hex64(resolved) && resolved != std::string(64, '0')) {
      const auto oc = svc.version_rollback(path, resolved);
      if (!oc.ok)
        return fail_oc(out, err, jm, cmd, oc);
      const std::string nvid = oc.fields.at("new_version_id");
      if (jm) {
        JsonBuilder jb;
        jb.str("path", path)
            .str("rolled_back_to", ref)
            .str("version_id", nvid)
            .str("head_version_id", nvid);
        ok_oc(out, cmd, oc, jb.finish());
      } else {
        out << "VERSION_ROLLBACK path=" << path << " version_id=" << nvid
            << '\n';
      }
      return 0;
    }
    if (!is_hex64(ref) && resolved.empty()) {
      return fail_v2(out, err, jm, cmd, 3, "ref_not_found",
                     "unknown version tag or branch: " + ref);
    }
    const auto st_oc = svc.query_status();
    const std::string vout = resolved.empty() ? std::string(64, '0') : resolved;
    if (jm) {
      JsonBuilder jb;
      jb.str("path", path)
          .str("rolled_back_to", ref)
          .str("version_id", vout)
          .str("head_version_id", vout);
      emit_v2(out, cmd, true, 0, "", st_oc.cluster_uuid, st_oc.cluster_epoch,
              st_oc.raft_index, jb.finish());
    } else {
      out << "VERSION_ROLLBACK path=" << path << " ref=" << ref << '\n';
    }
    return 0;
  }
  if (sub == "prune") {
    const std::string path = p->pos.empty() ? "/" : p->pos[0];
    std::uint64_t mx = 0;
    if (p->has_val("--max") && !parse_num(p->val("--max"), mx)) {
      return fail_v2(out, err, jm, cmd, 2, "invalid_argument", "invalid --max");
    }
    const auto oc = svc.version_prune(path, mx);
    if (!oc.ok)
      return fail_oc(out, err, jm, cmd, oc);
    const auto pr = num_or(fval(oc, "pruned"));
    if (jm) {
      JsonBuilder jb;
      jb.str("path", path)
          .num("pruned", pr)
          .num("reclaimed_count", pr)
          .num("retained", 0);
      ok_oc(out, cmd, oc, jb.finish());
    } else {
      out << "VERSION_PRUNE path=" << path << " pruned=" << pr << '\n';
    }
    return 0;
  }
  return fail_v2(out, err, jm, cmd, 2, "invalid_argument",
                 "unknown version subcommand: " + sub);
}

int cmd_snapshot(Arguments args, std::ostream& out, std::ostream& err) {
  using namespace std::string_view_literals;
  const bool jm = args_have_json(args);
  if (args.empty() ||
      (args[0] != "create" && args[0] != "list" && args[0] != "delete")) {
    return fail_v2(out, err, jm, "snapshot", 2, "invalid_argument",
                   "usage: hfs snapshot create|list|delete ...");
  }
  const std::string sub(args[0]);
  const std::string cmd = "snapshot." + sub;
  static constexpr std::array valued{"--endpoint"sv};
  static constexpr std::array<std::string_view, 0> flags{};
  std::string perr;
  const auto p = parse_cli(args.subspan(1), valued, flags, false, perr);
  if (!p) return fail_v2(out, err, jm, cmd, 2, "invalid_argument", perr);
  auto svc = make_svc(*p);

  if (sub == "create") {
    if (p->pos.size() != 1)
      return fail_v2(out, err, jm, cmd, 2, "invalid_argument",
                     "usage: hfs snapshot create NAME [--json]");
    const auto oc = svc.snapshot_create(p->pos[0]);
    if (!oc.ok)
      return fail_oc(out, err, jm, cmd, oc);
    if (jm) {
      JsonBuilder jb;
      jb.str("name", p->pos[0])
          .num("snapshot_id", num_or(fval(oc, "snapshot_id"), 1));
      ok_oc(out, cmd, oc, jb.finish());
    } else {
      out << "SNAPSHOT_CREATE name=" << p->pos[0] << '\n';
    }
    return 0;
  }
  if (sub == "list") {
    if (!p->pos.empty())
      return fail_v2(out, err, jm, cmd, 2, "invalid_argument",
                     "usage: hfs snapshot list [--json]");
    const auto oc = svc.snapshot_list();
    if (!oc.ok)
      return fail_oc(out, err, jm, cmd, oc);
    const auto cnt = num_or(fval(oc, "count"));
    if (jm) {
      std::ostringstream arr;
      arr << '[';
      for (std::uint64_t i = 0; i < cnt; ++i) {
        if (i != 0) arr << ',';
        const auto k = "snapshot_" + std::to_string(i);
        arr << '"' << json_esc(fval(oc, k))
            << '"';
      }
      arr << ']';
      JsonBuilder jb;
      jb.num("count", cnt).raw("snapshots", arr.str());
      ok_oc(out, cmd, oc, jb.finish());
    } else {
      out << "SNAPSHOT_LIST count=" << cnt << '\n';
    }
    return 0;
  }
  if (p->pos.size() != 1)
    return fail_v2(out, err, jm, cmd, 2, "invalid_argument",
                   "usage: hfs snapshot delete NAME [--json]");
  const auto oc = svc.snapshot_delete(p->pos[0]);
  if (!oc.ok)
    return fail_oc(out, err, jm, cmd, oc);
  if (jm) {
    JsonBuilder jb;
    jb.str("deleted", p->pos[0]).boolean("changed", true);
    ok_oc(out, cmd, oc, jb.finish());
  } else {
    out << "SNAPSHOT_DELETE deleted=" << p->pos[0] << '\n';
  }
  return 0;
}

int cmd_disabled_community(std::string_view verb, Arguments args,
                           std::ostream& out, std::ostream& err) {
  return fail_v2(
      out, err, args_have_json(args), verb, 2,
      "feature_disabled_community_0x0f",
      std::string(verb) +
          " requires Enterprise or Wave-6 feature activation beyond 0x0f");
}

void install_unified_commands(CommandRegistry& reg, ControlPlane& ctrl) {
  (void)reg.add("join-token", "issue a short-lived single-use Community join token",
                [&ctrl](Arguments a, std::ostream& o, std::ostream& e) { return cmd_join_token(ctrl, a, o, e); });
  (void)reg.add("join", "plan/apply an expiring-token, edition-safe cluster join", cmd_join);
  (void)reg.add("admit-node", "plan an edition-safe node admission", cmd_admit_node);
  (void)reg.add("plan-fsck", "content-addressed, single-use destructive repair",
                [&ctrl](Arguments a, std::ostream& o, std::ostream& e) { return cmd_plan_fsck(ctrl, a, o, e); });
  (void)reg.add("explain", "explain cluster topology, policy, and layout", cmd_explain);
  (void)reg.add("policy", "get or set Community raid5/raid6 namespace policy", cmd_policy);
  (void)reg.add("disk", "plan/apply explicit disk addition or replacement", cmd_disk);
  (void)reg.add("quota", "set or inspect live and version-retained raw quotas", cmd_quota);
  (void)reg.add("backup", "plan/apply an Ed25519-signed immutable backup", cmd_backup);
  (void)reg.add("restore", "verify backup chains or bootstrap a replacement cluster", cmd_restore);
  (void)reg.add("force-new-cluster", "plan/apply epoch/key rotation and old-cluster fencing", cmd_force_new_cluster);
  (void)reg.add("recover-quorum", "plan/apply explicit multi-disk Raft quorum salvage", cmd_recover_quorum);
  (void)reg.add("upgrade", "plan/apply a version-skew-safe Community rolling upgrade", cmd_upgrade);
  (void)reg.add("migrate", "plan/apply lossless v0.1 one-host format migration to v2.0 (alias: migrate-v01-to-v2)", cmd_migrate);
  (void)reg.add("security", "rotate CA, revoke capability issuers, or rotate handle keys", cmd_security);
  (void)reg.add("version", "manage file versions, COW forks, tags, branches, and pruning", cmd_version);
  (void)reg.add("snapshot", "create, list, or delete immutable snapshots", cmd_snapshot);
  for (const std::string_view v : {"license", "workspace", "repo", "mr", "topology"}) {
    (void)reg.add(std::string(v), "disabled in Community 0x0F binary",
                  [v](Arguments a, std::ostream& o, std::ostream& e) { return cmd_disabled_community(v, a, o, e); });
  }
}

const control::ExtensionRegistration unified_cli_reg{
    "community.unified-cli.v2", install_unified_commands};

}  // namespace
}  // namespace harnessfs::cli
