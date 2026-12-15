#include "tests/harness/fault_plan.hpp"

#include <cerrno>
#include <cstring>
#include <sstream>
#include <sys/wait.h>
#include <unistd.h>

namespace harnessfs::harness {

namespace {

bool safe_token(std::string_view sv) {
  if (sv.empty() || sv.front() == '-') return false;
  for (unsigned char c : sv) {
    const bool ok = (c >= 'A' && c <= 'Z') || (c >= 'a' && c <= 'z') ||
                    (c >= '0' && c <= '9') || c == '.' || c == '_' ||
                    c == ':' || c == '/' || c == '-';
    if (!ok) return false;
  }
  return true;
}

bool parse_u8_dec(std::string_view sv, int max_val) {
  if (sv.empty() || sv.size() > 3) return false;
  if (sv.size() > 1 && sv.front() == '0') return false;
  int v = 0;
  for (char c : sv) {
    if (c < '0' || c > '9') return false;
    v = v * 10 + (c - '0');
  }
  return v <= max_val;
}

bool valid_ipv4_cidr(std::string_view sv) {
  const auto slash = sv.find('/');
  if (slash == std::string_view::npos || slash == 0 || slash + 1 >= sv.size()) {
    return false;
  }
  if (!parse_u8_dec(sv.substr(slash + 1), 32)) return false;
  const std::string_view ip = sv.substr(0, slash);
  std::size_t pos = 0;
  for (int oct = 0; oct < 4; ++oct) {
    const auto dot = ip.find('.', pos);
    if (oct < 3) {
      if (dot == std::string_view::npos || !parse_u8_dec(ip.substr(pos, dot - pos), 255)) {
        return false;
      }
      pos = dot + 1;
    } else if (dot != std::string_view::npos || !parse_u8_dec(ip.substr(pos), 255)) {
      return false;
    }
  }
  return true;
}

std::string strip_cidr_mask(std::string_view cidr) {
  const auto slash = cidr.find('/');
  return std::string(slash == std::string_view::npos ? cidr : cidr.substr(0, slash));
}

}  // namespace

bool validate_dm_flakey_spec(const DmFlakeySpec& spec, std::string* error_out) {
  if (!safe_token(spec.device_name) || !safe_token(spec.backing_device)) {
    if (error_out) *error_out = "invalid dm-flakey device name or backing path";
    return false;
  }
  if (spec.num_sectors == 0 || spec.up_interval_s == 0 ||
      spec.down_interval_s == 0) {
    if (error_out) *error_out = "dm-flakey sector count and intervals must be > 0";
    return false;
  }
  return true;
}

std::string build_dm_flakey_table(const DmFlakeySpec& spec) {
  std::ostringstream oss;
  oss << "0 " << spec.num_sectors << " flakey " << spec.backing_device << " 0 "
      << spec.up_interval_s << " " << spec.down_interval_s;
  if (spec.drop_writes) {
    oss << " 1 drop_writes";
  }
  return oss.str();
}

std::vector<CommandSpec> build_dm_flakey_lifecycle_plan(
    const DmFlakeySpec& spec) {
  const std::string flakey_tbl = build_dm_flakey_table(spec);
  const std::string linear_tbl =
      "0 " + std::to_string(spec.num_sectors) + " linear " +
      spec.backing_device + " 0";
  return {
      {{"dmsetup", "create", spec.device_name, "--table", linear_tbl}},
      {{"dmsetup", "suspend", spec.device_name}},
      {{"dmsetup", "load", spec.device_name, "--table", flakey_tbl}},
      {{"dmsetup", "resume", spec.device_name}},
      {{"dmsetup", "suspend", spec.device_name}},
      {{"dmsetup", "load", spec.device_name, "--table", linear_tbl}},
      {{"dmsetup", "resume", spec.device_name}},
      {{"dmsetup", "remove", spec.device_name}},
  };
}

bool validate_netns_spec(const NetnsPartitionSpec& spec,
                         std::string* error_out) {
  if (!safe_token(spec.left_ns) || !safe_token(spec.right_ns) ||
      spec.left_ns == spec.right_ns) {
    if (error_out) *error_out = "netns names must be valid and distinct";
    return false;
  }
  if (!safe_token(spec.left_veth) || !safe_token(spec.right_veth) ||
      spec.left_veth == spec.right_veth) {
    if (error_out) *error_out = "veth names must be valid and distinct";
    return false;
  }
  if (!valid_ipv4_cidr(spec.left_cidr) || !valid_ipv4_cidr(spec.right_cidr) ||
      spec.left_cidr == spec.right_cidr) {
    if (error_out) *error_out = "CIDRs must be valid IPv4/CIDR and distinct";
    return false;
  }
  if (spec.blocked_port == 0 || spec.loss_pct > 100) {
    if (error_out) *error_out = "port must be > 0 and loss_pct <= 100";
    return false;
  }
  return true;
}

std::vector<CommandSpec> build_netns_setup_plan(const NetnsPartitionSpec& spec) {
  return {
      {{"ip", "netns", "add", spec.left_ns}},
      {{"ip", "netns", "add", spec.right_ns}},
      {{"ip", "link", "add", spec.left_veth, "type", "veth", "peer", "name",
        spec.right_veth}},
      {{"ip", "link", "set", spec.left_veth, "netns", spec.left_ns}},
      {{"ip", "link", "set", spec.right_veth, "netns", spec.right_ns}},
      {{"ip", "-n", spec.left_ns, "addr", "add", spec.left_cidr, "dev",
        spec.left_veth}},
      {{"ip", "-n", spec.right_ns, "addr", "add", spec.right_cidr, "dev",
        spec.right_veth}},
      {{"ip", "-n", spec.left_ns, "link", "set", "lo", "up"}},
      {{"ip", "-n", spec.right_ns, "link", "set", "lo", "up"}},
      {{"ip", "-n", spec.left_ns, "link", "set", spec.left_veth, "up"}},
      {{"ip", "-n", spec.right_ns, "link", "set", spec.right_veth, "up"}},
  };
}

std::vector<CommandSpec> build_netns_partition_plan(
    const NetnsPartitionSpec& spec) {
  const std::string port = std::to_string(spec.blocked_port);
  const std::string right_ip = strip_cidr_mask(spec.right_cidr);
  const std::string delay = std::to_string(spec.delay_ms) + "ms";
  const std::string loss = std::to_string(spec.loss_pct) + "%";
  return {
      {{"ip", "netns", "exec", spec.left_ns, "tc", "qdisc", "replace", "dev",
        spec.left_veth, "root", "netem", "delay", delay, "loss", loss}},
      {{"ip", "netns", "exec", spec.left_ns, "iptables", "-A", "OUTPUT", "-d",
        right_ip, "-p", "tcp", "--dport", port, "-j", "DROP"}},
      {{"ip", "netns", "exec", spec.right_ns, "iptables", "-A", "INPUT", "-p",
        "tcp", "--dport", port, "-j", "DROP"}},
      {{"ip", "netns", "exec", spec.left_ns, "iptables", "-D", "OUTPUT", "-d",
        right_ip, "-p", "tcp", "--dport", port, "-j", "DROP"}},
      {{"ip", "netns", "exec", spec.right_ns, "iptables", "-D", "INPUT", "-p",
        "tcp", "--dport", port, "-j", "DROP"}},
      {{"ip", "netns", "exec", spec.left_ns, "tc", "qdisc", "del", "dev",
        spec.left_veth, "root"}},
  };
}

std::vector<CommandSpec> build_netns_teardown_plan(
    const NetnsPartitionSpec& spec) {
  return {
      {{"ip", "netns", "del", spec.left_ns}},
      {{"ip", "netns", "del", spec.right_ns}},
  };
}

int execute_command_plan(const std::vector<CommandSpec>& plan,
                         const LiveEnvRequirements& reqs,
                         std::string* error_out) {
  const auto probe = probe_live_environment(reqs);
  if (!probe.qualified) {
    if (error_out) *error_out = probe.diagnostic;
    return probe.exit_code;
  }
  for (const auto& cmd : plan) {
    if (cmd.argv.empty()) {
      if (error_out) *error_out = "empty command in plan";
      return 1;
    }
    std::vector<std::string> copy = cmd.argv;
    std::vector<char*> argv;
    argv.reserve(copy.size() + 1);
    for (auto& arg : copy) argv.push_back(arg.data());
    argv.push_back(nullptr);

    const pid_t pid = ::fork();
    if (pid < 0) {
      if (error_out) *error_out = std::string("fork: ") + std::strerror(errno);
      return 1;
    }
    if (pid == 0) {
      ::execvp(argv[0], argv.data());
      ::_exit(127);
    }
    int raw = 0;
    while (::waitpid(pid, &raw, 0) < 0) {
      if (errno != EINTR) {
        if (error_out) *error_out = std::string("waitpid: ") + std::strerror(errno);
        return 1;
      }
    }
    if (!WIFEXITED(raw) || WEXITSTATUS(raw) != 0) {
      if (error_out) {
        *error_out = "command failed: " + cmd.argv.front();
      }
      return WIFEXITED(raw) ? WEXITSTATUS(raw) : 1;
    }
  }
  return 0;
}

}  // namespace harnessfs::harness
