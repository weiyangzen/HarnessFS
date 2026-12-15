#include "tests/model/trace_emitter/trace_scenarios.hpp"

#include <cstdlib>
#include <filesystem>
#include <iostream>
#include <string>
#include <unistd.h>

namespace {
struct ScopedTempDir {
  std::filesystem::path path;
  explicit ScopedTempDir(const char* prefix) {
    std::string tmpl =
        (std::filesystem::temp_directory_path() / (std::string(prefix) + ".XXXXXX")).string();
    if (char* p = ::mkdtemp(tmpl.data())) {
      path = p;
    } else {
      path = std::filesystem::temp_directory_path() /
             (std::string(prefix) + "_" + std::to_string(::getpid()));
    }
  }
  ~ScopedTempDir() {
    std::error_code ec;
    if (!path.empty()) std::filesystem::remove_all(path, ec);
  }
  ScopedTempDir(const ScopedTempDir&) = delete;
  ScopedTempDir& operator=(const ScopedTempDir&) = delete;
};
}  // namespace

int main() {
  try {
    ScopedTempDir work_dir("hfs_model_trace_emitter_self_test");
    const auto bundle =
        harnessfs::model_trace::generate_live_trace_bundle(work_dir.path);

    if (bundle.wal_events < 5 || bundle.format_v2_events < 6) {
      std::cerr << "insufficient wal/format_v2 trace events\n";
      return 1;
    }
    if (bundle.model_trace_ndjson.find("\"domain\":\"core\"") == std::string::npos ||
        bundle.model_trace_ndjson.find("\"domain\":\"namespace\"") == std::string::npos ||
        bundle.model_trace_ndjson.find("\"domain\":\"publication\"") == std::string::npos ||
        bundle.model_trace_ndjson.find("\"domain\":\"session\"") == std::string::npos) {
      std::cerr << "missing domain in emitted model trace\n";
      return 1;
    }
    if (bundle.client_history_ndjson.find("\"schema\":\"harnessfs.client_history.v1\"") ==
        std::string::npos) {
      std::cerr << "missing schema in client history NDJSON\n";
      return 1;
    }
    std::cout << "trace_emitter_self_test: PASSED (wal=" << bundle.wal_events
              << ", format_v2=" << bundle.format_v2_events << ")\n";
    return 0;
  } catch (const std::exception& ex) {
    std::cerr << "trace_emitter_self_test failed: " << ex.what() << '\n';
    return 1;
  }
}
