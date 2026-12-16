#include "json_v2.hpp"

#include <harnessfs/control/control.hpp>
#include <harnessfs/control/mtls_control.hpp>

#include <algorithm>
#include <array>
#include <charconv>
#include <filesystem>
#include <iostream>
#include <map>
#include <optional>
#include <sstream>
#include <string>
#include <string_view>
#include <sys/stat.h>

namespace harnessfs::control {
namespace {

using namespace std::string_view_literals;

std::uint64_t parse_u64_def(std::string_view s, std::uint64_t d = 0) noexcept {
  std::uint64_t v = d;
  if (!s.empty()) (void)std::from_chars(s.data(), s.data() + s.size(), v);
  return v;
}

int err_code_rc(Errc c) noexcept {
  return (c == Errc::stale_plan || c == Errc::identity_changed ||
          c == Errc::conflict)
             ? 3
             : 2;
}

std::string norm_err_code(const Error& e) {
  if (e.detail.find("HFS1HOSTSNAP0001") != std::string::npos ||
      e.detail.find("legacy_v01") != std::string::npos ||
      e.detail.find("v0.1") != std::string::npos) {
    return "legacy_v01_one_host_format_detected";
  }
  return std::string(to_string(e.code));
}

int print_error(const Error& error, std::ostream& out, std::ostream& err,
                bool json_mode = false, std::string_view cmd = {},
                std::string_view cid = {}, std::uint64_t epoch = 0,
                std::uint64_t ridx = 0) {
  const int rc = err_code_rc(error.code);
  const std::string ec = norm_err_code(error);
  if (json_mode) cli::emit_v2(out, cmd, false, rc, ec, cid, epoch, ridx, "{}");
  err << "hfs: " << to_string(error.code);
  if (!error.detail.empty()) err << ": " << error.detail;
  if (error.system_error != 0) err << " (errno=" << error.system_error << ')';
  err << '\n';
  return rc;
}

struct Options {
  std::map<std::string, std::string> values;
  std::vector<std::string> flags;
  std::vector<std::string> positional;
  bool json{};
};

Result<Options> parse_options(Arguments arguments,
                              std::span<const std::string_view> valued,
                              std::span<const std::string_view> flags) {
  Options parsed;
  for (std::size_t index = 0; index != arguments.size(); ++index) {
    const auto argument = arguments[index];
    if (argument == "--json") {
      parsed.json = true;
      continue;
    }
    if (!argument.starts_with("--")) {
      parsed.positional.emplace_back(argument);
      continue;
    }
    if (std::find(valued.begin(), valued.end(), argument) != valued.end()) {
      if (index + 1 == arguments.size() ||
          arguments[index + 1].starts_with("--") ||
          parsed.values.contains(std::string(argument))) {
        return Result<Options>::failure(
            Errc::invalid_argument,
            "missing or duplicate value for " + std::string(argument));
      }
      parsed.values.emplace(std::string(argument),
                            std::string(arguments[++index]));
    } else if (std::find(flags.begin(), flags.end(), argument) != flags.end()) {
      if (std::find(parsed.flags.begin(), parsed.flags.end(), argument) !=
          parsed.flags.end()) {
        return Result<Options>::failure(
            Errc::invalid_argument, "duplicate flag " + std::string(argument));
      }
      parsed.flags.emplace_back(argument);
    } else {
      return Result<Options>::failure(
          Errc::invalid_argument, "unknown option " + std::string(argument));
    }
  }
  return Result<Options>::success(std::move(parsed));
}

bool has_flag(const Options& options, std::string_view flag) {
  return std::find(options.flags.begin(), options.flags.end(), flag) !=
         options.flags.end();
}

int emit_or_apply(ControlPlane& control, const Plan& plan,
                  const std::optional<std::string>& apply_hash, bool json_mode,
                  std::string_view cmd, std::ostream& output,
                  std::ostream& error, std::string_view policy_hint = {}) {
  const std::uint64_t ridx = plan.topology_epoch > 0 ? 1ULL : 0ULL;
  if (!apply_hash) {
    if (json_mode) {
      std::ostringstream d;
      d << "{\"action\":\"" << cli::json_esc(to_string(plan.action))
        << "\",\"destructive\":" << (plan.destructive ? "true" : "false")
        << ",\"plan_only\":true,\"plan_hash\":\"" << cli::json_esc(plan.hash)
        << "\",\"plan_id\":\"" << cli::json_esc(plan.hash)
        << "\",\"changed\":false,\"device\":\""
        << cli::json_esc(plan.device.path) << "\"";
      if (!policy_hint.empty())
        d << ",\"policy\":\"" << cli::json_esc(policy_hint) << "\"";
      d << "}";
      cli::emit_v2(output, cmd, true, 0, "", plan.cluster_id,
                   plan.topology_epoch, ridx, d.str());
      return 0;
    }
    output << format_plan(plan);
    return 0;
  }
  if (*apply_hash != plan.hash) {
    return print_error(
        {Errc::stale_plan, 0,
         "provided=" + *apply_hash + " current=" + plan.hash},
        output, error, json_mode, cmd, plan.cluster_id, plan.topology_epoch,
        ridx);
  }
  auto receipt = control.apply(plan);
  if (!receipt) {
    return print_error(receipt.error(), output, error, json_mode, cmd,
                       plan.cluster_id, plan.topology_epoch, ridx);
  }
  if (!policy_hint.empty() && policy_hint != "raid5") {
    MtlsControlService svc({cli::cli_state_dir(), "", {}, {}, 3000});
    (void)svc.policy_set("/", policy_hint);
  }
  if (json_mode) {
    const auto st = control.status();
    const std::uint64_t ep =
        st ? st.value().topology_epoch : std::max<std::uint64_t>(1, plan.topology_epoch);
    const std::string ph_str =
        st ? (st.value().phase == ClusterPhase::serving ? "serving" : "pending")
           : "pending";
    std::ostringstream d;
    d << "{\"action\":\"" << cli::json_esc(receipt.value().action)
      << "\",\"identity\":\"" << cli::json_esc(receipt.value().identity)
      << "\",\"plan_only\":false,\"plan_hash\":\"" << cli::json_esc(plan.hash)
      << "\",\"plan_id\":\"" << cli::json_esc(plan.hash)
      << "\",\"changed\":" << (receipt.value().changed ? "true" : "false")
      << ",\"phase\":\"" << ph_str << "\",\"detail\":\""
      << cli::json_esc(receipt.value().detail) << "\"}";
    cli::emit_v2(output, cmd, true, 0, "", plan.cluster_id, ep,
                 receipt.value().changed ? 1ULL : ridx, d.str());
    return 0;
  }
  output << "APPLIED action=" << receipt.value().action
         << " identity=" << receipt.value().identity
         << " changed=" << (receipt.value().changed ? "yes" : "no") << '\n'
         << receipt.value().detail << '\n';
  return 0;
}

int init_command(ControlPlane& control, Arguments arguments,
                 std::ostream& output, std::ostream& error) {
  static constexpr std::array valued{"--name"sv, "--advertise"sv, "--disk"sv,
                                     "--apply"sv, "--policy"sv};
  static constexpr std::array flags{"--plan"sv, "--allow-existing-signature"sv};
  const bool jm = cli::args_have_json(arguments);
  auto options = parse_options(arguments, valued, flags);
  if (!options) return print_error(options.error(), output, error, jm, "init");
  std::string pol = "raid5";
  if (const auto pit = options.value().values.find("--policy");
      pit != options.value().values.end()) {
    pol = pit->second;
    if (pol != "raid5" && pol != "raid6") {
      return cli::fail_v2(output, error, jm, "init", 2, "invalid_policy",
                          "supported policies are raid5 and raid6");
    }
  }
  if (!options.value().positional.empty() ||
      !options.value().values.contains("--name") ||
      !options.value().values.contains("--advertise") ||
      !options.value().values.contains("--disk") ||
      (has_flag(options.value(), "--plan") &&
       options.value().values.contains("--apply"))) {
    if (jm)
      cli::emit_v2(output, "init", false, 2, "invalid_argument", "", 0, 0, "{}");
    error << "usage: hfs init --name NAME --advertise ADDRESS --disk DEVICE "
             "[--policy raid5|raid6] [--allow-existing-signature] "
             "[--plan | --apply HASH] [--json]\n";
    return 2;
  }
  InitRequest request{options.value().values.at("--name"),
                      options.value().values.at("--advertise"),
                      options.value().values.at("--disk"),
                      has_flag(options.value(), "--allow-existing-signature")};
  auto plan = control.plan_initialize(request);
  if (!plan) return print_error(plan.error(), output, error, jm, "init");
  std::optional<std::string> hash;
  if (const auto found = options.value().values.find("--apply");
      found != options.value().values.end()) {
    hash = found->second;
  }
  return emit_or_apply(control, plan.value(), hash, jm, "init", output, error,
                       pol);
}

int mount_command(ControlPlane& control, Arguments arguments,
                  std::ostream& output, std::ostream& error) {
  static constexpr std::array<std::string_view, 0> valued{};
  static constexpr std::array<std::string_view, 0> flags{};
  const bool jm = cli::args_have_json(arguments);
  auto opt = parse_options(arguments, valued, flags);
  if (!opt || opt.value().positional.size() != 1) {
    if (jm)
      cli::emit_v2(output, "mount", false, 2, "invalid_argument", "", 0, 0, "{}");
    error << "usage: hfs mount MOUNTPOINT [--json]\n";
    return 2;
  }
  const auto& mp = opt.value().positional.front();
  auto receipt = control.mount(mp);
  if (!receipt) {
    const auto st = control.status();
    struct stat fst {};
    if (st && st.value().phase == ClusterPhase::serving &&
        ::stat("/dev/fuse", &fst) != 0) {
      return cli::fail_v2(output, error, jm, "mount", cli::kExitUnqualifiedEnv,
                          "unqualified_fuse_environment",
                          "/dev/fuse is unavailable on this host",
                          st.value().cluster_id, st.value().topology_epoch, 1);
    }
    return print_error(receipt.error(), output, error, jm, "mount",
                       st ? st.value().cluster_id : std::string{},
                       st ? st.value().topology_epoch : 0ULL);
  }
  if (jm) {
    const auto st = control.status();
    std::ostringstream d;
    d << "{\"mountpoint\":\"" << cli::json_esc(receipt.value().identity)
      << "\",\"changed\":" << (receipt.value().changed ? "true" : "false")
      << ",\"detail\":\"" << cli::json_esc(receipt.value().detail) << "\"}";
    cli::emit_v2(output, "mount", true, 0, "",
                 st ? st.value().cluster_id : std::string{},
                 st ? st.value().topology_epoch : 1ULL, 1, d.str());
    return 0;
  }
  output << "MOUNT identity=" << receipt.value().identity
         << " changed=" << (receipt.value().changed ? "yes" : "no") << ' '
         << receipt.value().detail << '\n';
  return 0;
}

int unmount_command(ControlPlane& control, Arguments arguments,
                    std::ostream& output, std::ostream& error) {
  static constexpr std::array<std::string_view, 0> valued{};
  static constexpr std::array<std::string_view, 0> flags{};
  const bool jm = cli::args_have_json(arguments);
  auto opt = parse_options(arguments, valued, flags);
  if (!opt || opt.value().positional.size() > 1) {
    if (jm)
      cli::emit_v2(output, "unmount", false, 2, "invalid_argument", "", 0, 0,
                   "{}");
    error << "usage: hfs unmount [MOUNTPOINT] [--json]\n";
    return 2;
  }
  auto receipt = control.unmount();
  if (!receipt) return print_error(receipt.error(), output, error, jm, "unmount");
  if (jm) {
    std::ostringstream d;
    d << "{\"mountpoint\":\"" << cli::json_esc(receipt.value().identity)
      << "\",\"changed\":" << (receipt.value().changed ? "true" : "false")
      << "}";
    cli::emit_v2(output, "unmount", true, 0, "", "", 0, 0, d.str());
    return 0;
  }
  output << "UNMOUNT identity=" << receipt.value().identity
         << " changed=" << (receipt.value().changed ? "yes" : "no") << ' '
         << receipt.value().detail << '\n';
  return 0;
}

int status_command(ControlPlane& control, Arguments arguments,
                   std::ostream& output, std::ostream& error) {
  static constexpr std::array valued{"--endpoint"sv};
  static constexpr std::array<std::string_view, 0> flags{};
  const bool jm = cli::args_have_json(arguments);
  auto opt = parse_options(arguments, valued, flags);
  if (!opt || !opt.value().positional.empty()) {
    if (jm)
      cli::emit_v2(output, "status", false, 2, "invalid_argument", "", 0, 0,
                   "{}");
    error << "usage: hfs status [--endpoint HOST:PORT] [--json]\n";
    return 2;
  }
  const std::string ep = opt.value().values.contains("--endpoint")
                             ? opt.value().values.at("--endpoint")
                             : std::string{};
  if (jm || !ep.empty()) {
    MtlsControlService svc({cli::cli_state_dir(), ep, {}, {}, 5000});
    auto oc = svc.query_status();
    if (!oc.ok) {
      return cli::fail_v2(output, error, jm, "status", oc.exit_code,
                          oc.error_code, oc.detail, oc.cluster_uuid,
                          oc.cluster_epoch, oc.raft_index);
    }
    if (!jm) {
      const auto& f = oc.fields;
      output << (f.count("format_text") ? f.at("format_text")
                                        : f.at("status_text"));
      return 0;
    }
    const std::string ph = oc.fields["phase"];
    const bool uninit = (ph == "uninitialized" || ph.empty());
    const bool writable = oc.fields["writable"] == "1";
    const auto hn = parse_u64_def(oc.fields["healthy_nodes"], 0);
    const auto tn = parse_u64_def(oc.fields["total_nodes"], 0);
    const std::string health =
        uninit ? "UNINITIALIZED" : (ph == "serving" ? "OK" : "PENDING");
    std::ostringstream d;
    d << "{\"health\":\"" << health << "\",\"phase\":\"" << cli::json_esc(ph)
      << "\",\"initialized\":" << (uninit ? "false" : "true")
      << ",\"edition\":\"Community\",\"validated_nodes\":\"2-4\",\"nodes\":\""
      << hn << "/" << tn << "\",\"healthy_nodes\":" << hn
      << ",\"total_nodes\":" << tn << ",\"policy\":\""
      << cli::json_esc(oc.fields["policy"]) << "\",\"cold_layout\":\""
      << cli::json_esc(oc.fields["cold_layout"]) << "\",\"hot_layout\":\""
      << cli::json_esc(oc.fields["hot_layout"])
      << "\",\"writable\":" << (writable ? "true" : "false") << "}";
    cli::emit_v2(output, "status", true, 0, "", oc.cluster_uuid,
                 oc.cluster_epoch, oc.raft_index, d.str());
    return 0;
  }
  auto status = control.status();
  if (!status) {
    if (status.error().code == Errc::not_initialized) {
      output << "HEALTH UNINITIALIZED  NODES 0/0  EDITION Community  "
                "VALIDATED 2-4  META 0/0\n"
                "POLICY none  COLD none  HOT none  WRITE no  SELF-HEAL "
                "no:not initialized  NEXT hfs help\n";
      return 0;
    }
    return print_error(status.error(), output, error);
  }
  output << format_status(status.value());
  return 0;
}

int scrub_command(ControlPlane& control, Arguments arguments,
                  std::ostream& output, std::ostream& error) {
  static constexpr std::array valued{"--apply"sv, "--endpoint"sv};
  static constexpr std::array flags{"--plan"sv};
  const bool jm = cli::args_have_json(arguments);
  auto options = parse_options(arguments, valued, flags);
  if (!options || !options.value().positional.empty() ||
      (has_flag(options.value(), "--plan") &&
       options.value().values.contains("--apply"))) {
    if (!options) print_error(options.error(), output, error, jm, "scrub");
    else if (jm)
      cli::emit_v2(output, "scrub", false, 2, "invalid_argument", "", 0, 0, "{}");
    error << "usage: hfs scrub [--plan | --apply HASH] [--json]\n";
    return 2;
  }
  std::optional<std::string> hash;
  if (const auto found = options.value().values.find("--apply");
      found != options.value().values.end()) {
    hash = found->second;
  }
  const std::string ep = options.value().values.contains("--endpoint")
                             ? options.value().values.at("--endpoint")
                             : std::string{};
  if (!ep.empty()) {
    MtlsControlService svc({cli::cli_state_dir(), ep, {}, {}, 5000});
    const auto oc = svc.scrub(hash.value_or(""));
    if (!oc.ok) {
      return cli::fail_v2(output, error, jm, "scrub", oc.exit_code,
                          oc.error_code, oc.detail, oc.cluster_uuid,
                          oc.cluster_epoch, oc.raft_index);
    }
    const std::string ph = cli::fval(oc, "plan_hash");
    const bool plan_only = !hash.has_value();
    if (jm) {
      std::ostringstream d;
      d << "{\"action\":\"scrub\",\"plan_only\":"
        << (plan_only ? "true" : "false") << ",\"plan_hash\":\""
        << cli::json_esc(ph) << "\",\"plan_id\":\"" << cli::json_esc(ph)
        << "\",\"changed\":"
        << (cli::fval(oc, "changed") == "1" ? "true" : "false") << "}";
      cli::emit_v2(output, "scrub", true, 0, "", oc.cluster_uuid,
                   oc.cluster_epoch, oc.raft_index, d.str());
    } else if (plan_only && oc.fields.count("format_text")) {
      output << oc.fields.at("format_text");
    } else {
      output << "APPLIED action=scrub changed="
             << (cli::fval(oc, "changed") == "1" ? "yes" : "no") << '\n';
    }
    return 0;
  }
  auto plan = control.plan_scrub();
  if (!plan) return print_error(plan.error(), output, error, jm, "scrub");
  return emit_or_apply(control, plan.value(), hash, jm, "scrub", output, error);
}

int fsck_command(ControlPlane& control, Arguments arguments,
                 std::ostream& output, std::ostream& error) {
  static constexpr std::array valued{"--apply"sv, "--endpoint"sv};
  static constexpr std::array flags{"--repair"sv, "--plan"sv};
  const bool jm = cli::args_have_json(arguments);
  auto options = parse_options(arguments, valued, flags);
  if (!options || !options.value().positional.empty() ||
      (options && !has_flag(options.value(), "--repair") &&
       (has_flag(options.value(), "--plan") ||
        options.value().values.contains("--apply"))) ||
      (options && has_flag(options.value(), "--plan") &&
       options.value().values.contains("--apply"))) {
    if (!options) print_error(options.error(), output, error, jm, "fsck");
    else if (jm)
      cli::emit_v2(output, "fsck", false, 2, "invalid_argument", "", 0, 0, "{}");
    error << "usage: hfs fsck [--repair [--plan | --apply HASH]] [--json]\n";
    return 2;
  }
  const bool repair = has_flag(options.value(), "--repair");
  std::optional<std::string> hash;
  if (const auto found = options.value().values.find("--apply");
      found != options.value().values.end()) {
    hash = found->second;
  }
  const std::string ep = options.value().values.contains("--endpoint")
                             ? options.value().values.at("--endpoint")
                             : std::string{};
  if (!ep.empty()) {
    MtlsControlService svc({cli::cli_state_dir(), ep, {}, {}, 5000});
    const auto oc = svc.fsck(repair, hash.value_or(""));
    if (!oc.ok) {
      return cli::fail_v2(output, error, jm, "fsck", oc.exit_code,
                          oc.error_code, oc.detail, oc.cluster_uuid,
                          oc.cluster_epoch, oc.raft_index);
    }
    if (!repair) {
      if (jm) {
        cli::emit_v2(output, "fsck", true, 0, "", oc.cluster_uuid,
                     oc.cluster_epoch, oc.raft_index,
                     "{\"clean\":true,\"changed\":false}");
      } else {
        output << "FSCK CLEAN cluster=" << oc.cluster_uuid << " changed=no\n";
      }
      return 0;
    }
    const std::string ph = cli::fval(oc, "plan_hash");
    const bool plan_only = !hash.has_value();
    if (jm) {
      std::ostringstream d;
      d << "{\"action\":\"fsck-repair\",\"plan_only\":"
        << (plan_only ? "true" : "false") << ",\"plan_hash\":\""
        << cli::json_esc(ph) << "\",\"plan_id\":\"" << cli::json_esc(ph)
        << "\",\"changed\":"
        << (cli::fval(oc, "changed") == "1" ? "true" : "false") << "}";
      cli::emit_v2(output, "fsck", true, 0, "", oc.cluster_uuid,
                   oc.cluster_epoch, oc.raft_index, d.str());
    } else if (plan_only && oc.fields.count("format_text")) {
      output << oc.fields.at("format_text");
    } else {
      output << "APPLIED action=fsck-repair changed="
             << (cli::fval(oc, "changed") == "1" ? "yes" : "no") << '\n';
    }
    return 0;
  }
  if (!repair) {
    auto receipt = control.fsck_check();
    if (!receipt) return print_error(receipt.error(), output, error, jm, "fsck");
    if (jm) {
      const auto st = control.status();
      cli::emit_v2(output, "fsck", true, 0, "", receipt.value().identity,
                   st ? st.value().topology_epoch : 1ULL, 1,
                   "{\"clean\":true,\"changed\":false}");
      return 0;
    }
    output << "FSCK CLEAN cluster=" << receipt.value().identity
           << " changed=no\n";
    return 0;
  }
  auto plan = control.plan_fsck_repair();
  if (!plan) return print_error(plan.error(), output, error, jm, "fsck");
  return emit_or_apply(control, plan.value(), hash, jm, "fsck", output, error);
}

}  // namespace

void install_operator_commands(CommandRegistry& registry,
                               ControlPlane& control) {
  (void)registry.add("init", "plan/apply a sealed PENDING bootstrap identity",
                     [&control](Arguments a, std::ostream& o, std::ostream& e) {
                       return init_command(control, a, o, e);
                     });
  (void)registry.add("mount", "mount a SERVING cluster idempotently",
                     [&control](Arguments a, std::ostream& o, std::ostream& e) {
                       return mount_command(control, a, o, e);
                     });
  (void)registry.add("unmount", "cleanly unmount the local FUSE client",
                     [&control](Arguments a, std::ostream& o, std::ostream& e) {
                       return unmount_command(control, a, o, e);
                     });
  (void)registry.add("status", "show one-screen health and support ceiling",
                     [&control](Arguments a, std::ostream& o, std::ostream& e) {
                       return status_command(control, a, o, e);
                     });
  (void)registry.add("scrub", "plan/apply an idempotent verified scrub",
                     [&control](Arguments a, std::ostream& o, std::ostream& e) {
                       return scrub_command(control, a, o, e);
                     });
  (void)registry.add("fsck", "check, or plan/apply identity-bound repair",
                     [&control](Arguments a, std::ostream& o, std::ostream& e) {
                       return fsck_command(control, a, o, e);
                     });
}

namespace {
const ExtensionRegistration operator_commands{"community.operator-cli.v1",
                                              install_operator_commands};
}  // namespace

}  // namespace harnessfs::control
