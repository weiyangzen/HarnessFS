#include "tests/harness/w6/multicell_fault_harness.hpp"

#include <set>
#include <sstream>

namespace harnessfs::harness::w6 {

namespace {

bool safe_ident(std::string_view sv) {
  if (sv.empty() || sv.front() == '-' || sv.size() > 64) return false;
  for (unsigned char c : sv) {
    const bool ok = (c >= 'A' && c <= 'Z') || (c >= 'a' && c <= 'z') ||
                    (c >= '0' && c <= '9') || c == '.' || c == '_' ||
                    c == '/' || c == '-';
    if (!ok) return false;
  }
  return true;
}

bool parse_octet(std::string_view sv, int max_v) {
  if (sv.empty() || sv.size() > 3) return false;
  if (sv.size() > 1 && sv.front() == '0') return false;
  int v = 0;
  for (char c : sv) {
    if (c < '0' || c > '9') return false;
    v = v * 10 + (c - '0');
  }
  return v <= max_v;
}

bool valid_cidr(std::string_view sv) {
  const auto slash = sv.find('/');
  if (slash == std::string_view::npos || slash == 0 || slash + 1 >= sv.size()) return false;
  if (!parse_octet(sv.substr(slash + 1), 32)) return false;
  const std::string_view ip = sv.substr(0, slash);
  std::size_t pos = 0;
  for (int i = 0; i < 4; ++i) {
    const auto dot = ip.find('.', pos);
    if (i < 3) {
      if (dot == std::string_view::npos || !parse_octet(ip.substr(pos, dot - pos), 255)) return false;
      pos = dot + 1;
    } else if (dot != std::string_view::npos || !parse_octet(ip.substr(pos), 255)) {
      return false;
    }
  }
  return true;
}

std::string ip_only(std::string_view cidr) {
  const auto slash = cidr.find('/');
  return std::string(slash == std::string_view::npos ? cidr : cidr.substr(0, slash));
}

bool is_forbidden_backing_device(std::string_view dev) {
  return dev.rfind("/dev/loop", 0) == 0 || dev.rfind("/dev/md", 0) == 0 ||
         dev.find("losetup") != std::string_view::npos ||
         dev.find("mdadm") != std::string_view::npos;
}

}  // namespace

bool validate_multicell_netns_spec(const MultiCellNetnsPlanSpec& spec,
                                   std::string* error_out) {
  if (!safe_ident(spec.bridge_name) || !safe_ident(spec.fed_dir_ns) ||
      !safe_ident(spec.fed_dir_veth_host) || !safe_ident(spec.fed_dir_veth_peer) ||
      !valid_cidr(spec.fed_dir_cidr)) {
    if (error_out) *error_out = "invalid bridge or federation directory netns parameters";
    return false;
  }
  if (spec.cells.size() < 2) {
    if (error_out) *error_out = "multi-cell plan requires >= 2 cells";
    return false;
  }
  if (spec.loss_pct > 100) {
    if (error_out) *error_out = "loss_pct must be <= 100";
    return false;
  }
  std::set<std::string> seen_ns{spec.fed_dir_ns};
  std::set<std::string> seen_veth{spec.fed_dir_veth_host, spec.fed_dir_veth_peer};
  std::set<std::string> seen_cidr{spec.fed_dir_cidr};
  bool drop_cell_found = false;
  for (const auto& cell : spec.cells) {
    if (!safe_ident(cell.netns_name) || !safe_ident(cell.veth_host) ||
        !safe_ident(cell.veth_peer) || !valid_cidr(cell.cidr)) {
      if (error_out) *error_out = "invalid cell netns/veth/cidr field";
      return false;
    }
    if (cell.raft_port == 0 || cell.fed_port == 0 || cell.voters_count < 3) {
      if (error_out) *error_out = "cell requires nonzero ports and >= 3 voters";
      return false;
    }
    if (!seen_ns.insert(cell.netns_name).second ||
        !seen_veth.insert(cell.veth_host).second ||
        !seen_veth.insert(cell.veth_peer).second ||
        !seen_cidr.insert(cell.cidr).second) {
      if (error_out) *error_out = "duplicate netns, veth, or CIDR across multi-cell topology";
      return false;
    }
    if (cell.cell_id == spec.asymmetric_drop_cell_id) drop_cell_found = true;
  }
  if (!drop_cell_found) {
    if (error_out) *error_out = "asymmetric_drop_cell_id does not match any cell";
    return false;
  }
  return true;
}

std::vector<CommandSpec> build_multicell_netns_setup_plan(
    const MultiCellNetnsPlanSpec& spec) {
  std::vector<CommandSpec> plan;
  plan.push_back({{"ip", "link", "add", spec.bridge_name, "type", "bridge"}});
  plan.push_back({{"ip", "link", "set", spec.bridge_name, "up"}});
  plan.push_back({{"ip", "netns", "add", spec.fed_dir_ns}});
  plan.push_back({{"ip", "link", "add", spec.fed_dir_veth_host, "type", "veth",
                   "peer", "name", spec.fed_dir_veth_peer}});
  plan.push_back({{"ip", "link", "set", spec.fed_dir_veth_host, "master", spec.bridge_name}});
  plan.push_back({{"ip", "link", "set", spec.fed_dir_veth_host, "up"}});
  plan.push_back({{"ip", "link", "set", spec.fed_dir_veth_peer, "netns", spec.fed_dir_ns}});
  plan.push_back({{"ip", "-n", spec.fed_dir_ns, "addr", "add", spec.fed_dir_cidr,
                   "dev", spec.fed_dir_veth_peer}});
  plan.push_back({{"ip", "-n", spec.fed_dir_ns, "link", "set", "lo", "up"}});
  plan.push_back({{"ip", "-n", spec.fed_dir_ns, "link", "set", spec.fed_dir_veth_peer, "up"}});

  for (const auto& cell : spec.cells) {
    plan.push_back({{"ip", "netns", "add", cell.netns_name}});
    plan.push_back({{"ip", "link", "add", cell.veth_host, "type", "veth",
                     "peer", "name", cell.veth_peer}});
    plan.push_back({{"ip", "link", "set", cell.veth_host, "master", spec.bridge_name}});
    plan.push_back({{"ip", "link", "set", cell.veth_host, "up"}});
    plan.push_back({{"ip", "link", "set", cell.veth_peer, "netns", cell.netns_name}});
    plan.push_back({{"ip", "-n", cell.netns_name, "addr", "add", cell.cidr,
                     "dev", cell.veth_peer}});
    plan.push_back({{"ip", "-n", cell.netns_name, "link", "set", "lo", "up"}});
    plan.push_back({{"ip", "-n", cell.netns_name, "link", "set", cell.veth_peer, "up"}});
  }
  return plan;
}

std::vector<CommandSpec> build_multicell_asymmetric_partition_plan(
    const MultiCellNetnsPlanSpec& spec) {
  std::vector<CommandSpec> plan;
  const std::string fed_ip = ip_only(spec.fed_dir_cidr);
  const std::string delay = std::to_string(spec.delay_ms) + "ms";
  const std::string loss = std::to_string(spec.loss_pct) + "%";
  for (const auto& cell : spec.cells) {
    if (cell.cell_id != spec.asymmetric_drop_cell_id) continue;
    const std::string fport = std::to_string(cell.fed_port);
    // Asymmetric partition: drop cell -> FedDir egress + inject netem delay/loss, then heal.
    plan.push_back({{"ip", "netns", "exec", cell.netns_name, "tc", "qdisc", "replace",
                     "dev", cell.veth_peer, "root", "netem", "delay", delay, "loss", loss}});
    plan.push_back({{"ip", "netns", "exec", cell.netns_name, "iptables", "-A", "OUTPUT",
                     "-d", fed_ip, "-p", "tcp", "--dport", fport, "-j", "DROP"}});
    plan.push_back({{"ip", "netns", "exec", cell.netns_name, "iptables", "-D", "OUTPUT",
                     "-d", fed_ip, "-p", "tcp", "--dport", fport, "-j", "DROP"}});
    plan.push_back({{"ip", "netns", "exec", cell.netns_name, "tc", "qdisc", "del",
                     "dev", cell.veth_peer, "root"}});
  }
  return plan;
}

std::vector<CommandSpec> build_multicell_netns_teardown_plan(
    const MultiCellNetnsPlanSpec& spec) {
  std::vector<CommandSpec> plan;
  for (const auto& cell : spec.cells) {
    plan.push_back({{"ip", "netns", "del", cell.netns_name}});
  }
  plan.push_back({{"ip", "netns", "del", spec.fed_dir_ns}});
  plan.push_back({{"ip", "link", "del", spec.bridge_name}});
  return plan;
}

bool validate_multicell_dm_flakey_spec(const MultiCellDmFlakeySpec& spec,
                                       std::string* error_out) {
  if (!validate_dm_flakey_spec(spec.device, error_out)) return false;
  if (is_forbidden_backing_device(spec.device.backing_device)) {
    if (error_out) *error_out = "forbidden loopback/mdadm backing device in dm-flakey spec";
    return false;
  }
  return true;
}

std::vector<CommandSpec> build_multicell_dm_flakey_plan(
    const MultiCellDmFlakeySpec& spec) {
  return build_dm_flakey_lifecycle_plan(spec.device);
}

bool is_legal_hfpt_phase_transition(std::uint8_t from_phase,
                                    std::uint8_t to_phase) noexcept {
  switch (from_phase) {
    case 0: return to_phase == 1 || to_phase == 8;
    case 1: return to_phase == 2 || to_phase == 8;
    case 2: return to_phase == 3 || to_phase == 8;
    case 3: return to_phase == 4 || to_phase == 8;
    case 4: return to_phase == 5 || to_phase == 8;
    case 5: return to_phase == 6;
    case 6: return to_phase == 7;
    default: return false;
  }
}

bool validate_hfpt_crash_campaign(const HfptCrashCampaignSpec& spec,
                                  std::string* error_out) {
  if (!safe_ident(spec.plan_id)) {
    if (error_out) *error_out = "invalid HFPT plan_id";
    return false;
  }
  if (spec.operation < 1 || spec.operation > 4) {
    if (error_out) *error_out = "HFPT operation must be in 1..4";
    return false;
  }
  std::uint16_t mask = 0;
  for (std::uint8_t ph : spec.crash_phases) {
    if (ph > 8) {
      if (error_out) *error_out = "HFPT phase out of 0..8 bounds";
      return false;
    }
    mask |= static_cast<std::uint16_t>(1U << ph);
  }
  if (spec.require_all_nine_phases && mask != 0x01FFU) {
    if (error_out) *error_out = "HFPT crash campaign must cover all 9 phases 0..8";
    return false;
  }
  return true;
}

EnvProbeResult probe_multicell_live_environment(
    HardwareTier tier, bool require_netns, bool require_dm_flakey,
    bool require_hfsd, const std::string& hfsd_path) {
  LiveEnvRequirements reqs;
  reqs.tier = tier;
  reqs.require_fuse = true;
  reqs.require_kvm = (tier == HardwareTier::t1);
  reqs.require_netns = require_netns;
  reqs.require_dm_flakey = require_dm_flakey;
  reqs.require_hfsd = require_hfsd;
  reqs.hfsd_path = hfsd_path;
  return probe_live_environment(reqs);
}

AntiGamingReport verify_multicell_anti_gaming_evidence(
    const LiveClusterEvidence& evidence, std::size_t min_cells,
    std::size_t min_pids_per_cell, std::string_view process_name) {
  AntiGamingReport rep = verify_live_cluster_evidence(evidence, process_name);
  const std::size_t min_total_pids = min_cells * min_pids_per_cell;
  if (rep.pid_count < min_total_pids) {
    rep.violations.push_back(
        "multi-cell evidence requires >= " + std::to_string(min_total_pids) +
        " distinct live PIDs, got " + std::to_string(rep.pid_count));
    rep.ok = false;
  }
  return rep;
}

}  // namespace harnessfs::harness::w6
