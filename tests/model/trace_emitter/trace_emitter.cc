#include "tests/model/trace_emitter/trace_scenarios.hpp"

#include <cstdlib>
#include <filesystem>
#include <iostream>
#include <string>
#include <string_view>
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

int main(int argc, char** argv) {
  std::string trace_out;
  std::string history_out;

  for (int i = 1; i < argc; ++i) {
    const std::string_view arg(argv[i]);
    if (arg == "--emit" && i + 1 < argc) {
      trace_out = argv[++i];
    } else if (arg == "--emit-history" && i + 1 < argc) {
      history_out = argv[++i];
    } else {
      std::cerr << "usage: " << argv[0]
                << " [--emit PATH|-] [--emit-history PATH|-]\n";
      return 2;
    }
  }

  try {
    ScopedTempDir work_dir("hfs_model_trace_emitter_work");
    const auto bundle =
        harnessfs::model_trace::generate_live_trace_bundle(work_dir.path);

    if (trace_out == "-") {
      std::cout << bundle.model_trace_ndjson;
    } else if (!trace_out.empty()) {
      const auto st = harnessfs::harness::write_text_atomic(
          trace_out, bundle.model_trace_ndjson, "mtrace");
      if (!st.ok()) {
        std::cerr << "failed to write trace to " << trace_out << '\n';
        return 1;
      }
    }

    if (history_out == "-") {
      std::cout << bundle.client_history_ndjson;
    } else if (!history_out.empty()) {
      const auto st = harnessfs::harness::write_text_atomic(
          history_out, bundle.client_history_ndjson, "mhist");
      if (!st.ok()) {
        std::cerr << "failed to write history to " << history_out << '\n';
        return 1;
      }
    }

    if (trace_out.empty() && history_out.empty()) {
      std::cout << bundle.model_trace_ndjson;
    }
    return 0;
  } catch (const std::exception& ex) {
    std::cerr << "trace_emitter error: " << ex.what() << '\n';
    return 1;
  }
}
