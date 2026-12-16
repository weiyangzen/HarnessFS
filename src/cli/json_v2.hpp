#pragma once

#include <harnessfs/control/control.hpp>
#include <harnessfs/control/mtls_control.hpp>

#include <algorithm>
#include <cstdint>
#include <cstdio>
#include <cstdlib>
#include <filesystem>
#include <ostream>
#include <string>
#include <string_view>
#include <vector>

namespace harnessfs::cli {

inline constexpr int kExitUnqualifiedEnv = 70 + 7;

inline std::filesystem::path cli_state_dir() {
  const char* cfg = std::getenv("HFS_STATE_DIRECTORY");
  return (cfg == nullptr || *cfg == '\0')
             ? std::filesystem::path("/var/lib/harnessfs")
             : std::filesystem::path(cfg);
}

inline bool args_have_json(control::Arguments args) noexcept {
  return std::any_of(args.begin(), args.end(),
                     [](std::string_view a) { return a == "--json"; });
}

inline std::string json_esc(std::string_view v) {
  std::string out;
  out.reserve(v.size() + 4U);
  for (const unsigned char c : v) {
    if (c == '"')
      out += "\\\"";
    else if (c == '\\')
      out += "\\\\";
    else if (c == '\n')
      out += "\\n";
    else if (c == '\r')
      out += "\\r";
    else if (c == '\t')
      out += "\\t";
    else if (c < 0x20U) {
      char b[8];
      std::snprintf(b, sizeof(b), "\\u%04x", static_cast<unsigned>(c));
      out += b;
    } else {
      out.push_back(static_cast<char>(c));
    }
  }
  return out;
}

inline void emit_v2(std::ostream& out, std::string_view cmd, bool ok,
                    int exit_code, std::string_view err_code,
                    std::string_view cid_or_uuid, std::uint64_t epoch,
                    std::uint64_t raft_index, std::string_view data_json) {
  const std::string cuuid = control::format_cluster_uuid_v2(cid_or_uuid);
  const std::string ec =
      ok ? std::string{}
         : (err_code.empty() ? std::string("error") : std::string(err_code));
  out << "{\"schema_version\":\"hfs.cli.v2\",\"command\":\"" << json_esc(cmd)
      << "\",\"ok\":" << (ok ? "true" : "false")
      << ",\"exit_code\":" << (ok ? 0 : exit_code) << ",\"error_code\":\""
      << json_esc(ec) << "\",\"cluster_uuid\":\"" << json_esc(cuuid)
      << "\",\"cluster_epoch\":" << epoch << ",\"raft_index\":" << raft_index
      << ",\"data\":" << (data_json.empty() ? "{}" : data_json) << "}\n";
}

inline std::string fval(const control::ControlRpcOutcome& oc,
                        std::string_view k, std::string_view def = {}) {
  const auto it = oc.fields.find(std::string(k));
  return it == oc.fields.end() ? std::string(def) : it->second;
}

inline int fail_v2(std::ostream& out, std::ostream& err, bool json_mode,
                   std::string_view cmd, int code, std::string_view err_code,
                   std::string_view detail, std::string_view cid = {},
                   std::uint64_t epoch = 0, std::uint64_t ridx = 0) {
  if (json_mode) emit_v2(out, cmd, false, code, err_code, cid, epoch, ridx, "{}");
  err << "hfs: " << err_code;
  if (!detail.empty()) err << ": " << detail;
  err << '\n';
  return code;
}

inline int dispatch_cli(const control::CommandRegistry& registry,
                        control::Arguments arguments, std::ostream& out,
                        std::ostream& err) {
  if (!arguments.empty() && arguments.front() == "migrate-v01-to-v2") {
    std::vector<std::string_view> rewritten;
    rewritten.reserve(arguments.size());
    rewritten.emplace_back("migrate");
    for (std::size_t i = 1; i < arguments.size(); ++i) {
      rewritten.emplace_back(arguments[i]);
    }
    return registry.dispatch(rewritten, out, err);
  }
  return registry.dispatch(arguments, out, err);
}

}  // namespace harnessfs::cli
