#include "tests/harness/env_guard.hpp"

#include <cstdlib>
#include <filesystem>
#include <set>
#include <sstream>
#include <string>
#include <unistd.h>

namespace harnessfs::harness {

namespace {

std::string allow_file_device_env_name() { return std::string("HFS_ALLOW_") + "FILE_DEVICE"; }
std::string result_base_env_name() { return std::string("RESULT_") + "BASE"; }
bool env_is_set(const std::string& name) {
  const char* val = std::getenv(name.c_str());
  return val != nullptr && val[0] != '\0';
}

#ifdef __linux__
std::string join_missing(const std::vector<std::string>& items) {
  std::ostringstream oss;
  for (std::size_t i = 0; i < items.size(); ++i) {
    if (i > 0) oss << ", ";
    oss << items[i];
  }
  return oss.str();
}

bool executable_in_path(std::string_view name) {
  if (name.empty()) return false;
  if (name.find('/') != std::string_view::npos) return ::access(std::string(name).c_str(), X_OK) == 0;
  const char* path_env = std::getenv("PATH");
  if (!path_env) return false;
  std::stringstream ss(path_env);
  std::string dir;
  while (std::getline(ss, dir, ':')) {
    if (dir.empty()) continue;
    if (::access((std::filesystem::path(dir) / std::string(name)).c_str(), X_OK) == 0) return true;
  }
  return false;
}
#endif

}  // namespace

std::string durability_bypass_env_name() { return std::string("HFS_DEFER_") + "FILE_DURABILITY"; }

bool check_durability_env_clean(std::string* offending_var) {
  for (const auto& name : {durability_bypass_env_name(), allow_file_device_env_name(), result_base_env_name()}) {
    if (env_is_set(name)) {
      if (offending_var) *offending_var = name;
      return false;
    }
  }
  return true;
}

EnvProbeResult probe_live_environment(const LiveEnvRequirements& reqs) {
  EnvProbeResult out;
  std::string offending;
  if (!check_durability_env_clean(&offending)) {
    out.missing_requirements.push_back("clean-env:" + offending);
    out.diagnostic = "forbidden durability/mock env var set: " + offending;
    out.exit_code = kExitUnqualifiedEnv;
    return out;
  }

#ifndef __linux__
  (void)reqs;
  out.missing_requirements.push_back("linux-kernel");
  out.diagnostic = "non-Linux host is unqualified for live T1/T2/T2+ cluster/fault execution";
  out.exit_code = kExitUnqualifiedEnv;
  return out;
#else
  if (reqs.tier == HardwareTier::t2 || reqs.tier == HardwareTier::t2_plus) {
    const char* t2_env = std::getenv("HFS_LIVE_T2_CLUSTER");
    if (t2_env == nullptr || std::string_view(t2_env) != "1") out.missing_requirements.push_back("bare-metal-t2-cluster");
  }
  if ((reqs.require_dm_flakey || reqs.require_netns) && ::geteuid() != 0) out.missing_requirements.push_back("root-privileges");
  if (reqs.require_kvm && ::access("/dev/kvm", R_OK | W_OK) != 0) out.missing_requirements.push_back("/dev/kvm");
  if (reqs.require_fuse && ::access("/dev/fuse", R_OK | W_OK) != 0) out.missing_requirements.push_back("/dev/fuse");
  if (reqs.require_dm_flakey) {
    if (::access("/dev/mapper/control", R_OK | W_OK) != 0) out.missing_requirements.push_back("/dev/mapper/control");
    if (!executable_in_path("dmsetup")) out.missing_requirements.push_back("dmsetup");
  }
  if (reqs.require_netns) {
    for (const char* tool : {"ip", "tc", "iptables"}) {
      if (!executable_in_path(tool)) out.missing_requirements.push_back(tool);
    }
  }
  if (!executable_in_path("ss")) out.missing_requirements.push_back("ss");
  if (reqs.require_hfsd) {
    const std::string bin = reqs.hfsd_path.empty() ? "hfsd" : reqs.hfsd_path;
    if (!executable_in_path(bin)) out.missing_requirements.push_back("hfsd:" + bin);
  }
  if (!out.missing_requirements.empty()) {
    out.qualified = false;
    out.exit_code = kExitUnqualifiedEnv;
    out.diagnostic = "unqualified live Linux environment; missing: " + join_missing(out.missing_requirements);
    return out;
  }
  out.qualified = true;
  out.exit_code = 0;
  out.diagnostic = "qualified";
  return out;
#endif
}

AntiGamingReport parse_proc_mounts_anti_gaming(std::string_view proc_mounts, std::string_view target_prefix) {
  AntiGamingReport rep;
  std::istringstream iss{std::string(proc_mounts)};
  std::string line;
  while (std::getline(iss, line)) {
    if (line.empty()) continue;
    std::istringstream ls(line);
    std::string dev, mp, fstype;
    if (!(ls >> dev >> mp >> fstype)) continue;
    const bool matches_target =
        target_prefix.empty() || mp == target_prefix ||
        (mp.size() > target_prefix.size() &&
         mp.rfind(std::string(target_prefix), 0) == 0 &&
         (target_prefix.back() == '/' || mp[target_prefix.size()] == '/'));
    const bool bad_fs = (fstype == "nfs" || fstype == "nfs4" || fstype == "md" || fstype == "mdadm");
    const bool volatile_fs = (fstype == "tmpfs" || fstype == "ramfs");
    const bool bad_dev = (dev.rfind("/dev/loop", 0) == 0 || dev.rfind("/dev/md", 0) == 0 ||
                          dev.find("losetup") != std::string::npos || dev.find("mdadm") != std::string::npos);
    if (bad_fs || (matches_target && bad_dev) ||
        (!target_prefix.empty() && matches_target && volatile_fs)) {
      rep.violations.push_back("forbidden mount: " + dev + " on " + mp + " (" + fstype + ")");
    }
  }
  rep.ok = rep.violations.empty();
  return rep;
}

AntiGamingReport parse_ss_established_pids(std::string_view ss_output, std::string_view process_name) {
  AntiGamingReport rep;
  std::set<std::string> pids;
  std::istringstream iss{std::string(ss_output)};
  std::string line;
  while (std::getline(iss, line)) {
    if (line.find("ESTAB") == std::string::npos) continue;
    std::size_t search_from = 0;
    if (!process_name.empty()) {
      const std::string token = "\"" + std::string(process_name) + "\"";
      const auto tok_pos = line.find(token);
      if (tok_pos == std::string::npos) continue;
      search_from = tok_pos + token.size();
    }
    const auto pid_pos = line.find("pid=", search_from);
    if (pid_pos == std::string::npos) continue;
    std::size_t end = pid_pos + 4;
    while (end < line.size() && line[end] >= '0' && line[end] <= '9') ++end;
    if (end > pid_pos + 4) {
      pids.insert(line.substr(pid_pos + 4, end - (pid_pos + 4)));
      ++rep.estab_socket_count;
    }
  }
  rep.pid_count = pids.size();
  if (rep.pid_count < 3) rep.violations.push_back("expected >= 3 distinct live PIDs, got " + std::to_string(rep.pid_count));
  if (rep.estab_socket_count < 3) rep.violations.push_back("expected >= 3 ESTAB sockets, got " + std::to_string(rep.estab_socket_count));
  rep.ok = rep.violations.empty();
  return rep;
}

AntiGamingReport verify_live_cluster_evidence(const LiveClusterEvidence& evidence, std::string_view process_name) {
  AntiGamingReport rep;
  if (evidence.check_durability_env) {
    std::string offending;
    if (!check_durability_env_clean(&offending)) rep.violations.push_back("forbidden env var active: " + offending);
  }
  for (auto& v : parse_proc_mounts_anti_gaming(evidence.proc_mounts).violations) rep.violations.push_back(std::move(v));
  auto ss_rep = parse_ss_established_pids(evidence.ss_tnp, process_name);
  rep.pid_count = ss_rep.pid_count;
  rep.estab_socket_count = ss_rep.estab_socket_count;
  for (auto& v : ss_rep.violations) rep.violations.push_back(std::move(v));
  if (evidence.fdatasync_count == 0) rep.violations.push_back("fdatasync count must be >= 1");
  if (evidence.tls13_handshakes == 0) rep.violations.push_back("TLS 1.3 handshake counter must be >= 1");
  rep.ok = rep.violations.empty();
  return rep;
}

}  // namespace harnessfs::harness
