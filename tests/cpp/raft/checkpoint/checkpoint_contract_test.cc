#include <harnessfs/raft/checkpoint/checkpoint.hpp>

#include <atomic>
#include <cstdint>
#include <exception>
#include <filesystem>
#include <fstream>
#include <iostream>
#include <stdexcept>
#include <string>
#include <utility>
#include <vector>

#include <unistd.h>

namespace {

using harnessfs::raft::checkpoint::Checkpoint;
using harnessfs::raft::checkpoint::CheckpointErrc;
using harnessfs::raft::checkpoint::DurableCheckpoint;
using harnessfs::raft::core::Bytes;
using harnessfs::raft::core::LogEntry;

#define REQUIRE(condition)                                                     \
  do {                                                                         \
    if (!(condition)) {                                                        \
      throw std::runtime_error(std::string("requirement failed: ") +          \
                               #condition + " at line " +                     \
                               std::to_string(__LINE__));                       \
    }                                                                          \
  } while (false)

Bytes bytes(std::string value) { return Bytes(value.begin(), value.end()); }

class TemporaryDirectory {
 public:
  TemporaryDirectory() {
    static std::atomic<unsigned> sequence{};
    path_ = std::filesystem::temp_directory_path() /
            ("hfs-raft-checkpoint-" + std::to_string(::getpid()) + "-" +
             std::to_string(sequence.fetch_add(1)));
    REQUIRE(std::filesystem::create_directory(path_));
  }
  ~TemporaryDirectory() {
    std::error_code ignored;
    std::filesystem::remove_all(path_, ignored);
  }
  [[nodiscard]] std::filesystem::path checkpoint() const {
    return path_ / "metadata.checkpoint";
  }

 private:
  std::filesystem::path path_;
};

std::unique_ptr<DurableCheckpoint> open_checkpoint(
    const std::filesystem::path& path) {
  auto opened = DurableCheckpoint::open(path);
  REQUIRE(opened);
  return std::move(opened).value();
}

void checkpoint_installation_survives_restart() {
  TemporaryDirectory directory;
  const auto path = directory.checkpoint();
  const Checkpoint expected{4, 2, 9, bytes("materialized namespace at four")};
  {
    auto store = open_checkpoint(path);
    REQUIRE(!store->installed());
    REQUIRE(store->install(expected, 4, 2));
    REQUIRE(store->installed() == expected);
    REQUIRE(store->install(expected, 4, 2));  // idempotent retry
  }
  auto restarted = open_checkpoint(path);
  REQUIRE(restarted->installed() == expected);
}

void checkpoint_plus_exact_raft_tail_loses_no_commit() {
  TemporaryDirectory directory;
  auto store = open_checkpoint(directory.checkpoint());
  REQUIRE(store->install(Checkpoint{2, 1, 3, bytes("state@2")}, 2, 1));
  const std::vector<LogEntry> tail{
      {3, 2, bytes("committed-3")},
      {4, 2, bytes("committed-4")},
      {5, 3, bytes("uncommitted-5")},
  };
  auto recovered = store->recover(tail, 4);
  REQUIRE(recovered);
  REQUIRE(recovered.value().checkpoint.state == bytes("state@2"));
  REQUIRE(recovered.value().commit_index == 4);
  REQUIRE(recovered.value().committed_tail.size() == 2);
  REQUIRE(recovered.value().committed_tail.back().index == 4);
  REQUIRE(recovered.value().committed_tail.back().command ==
          bytes("committed-4"));
}

void missing_or_noncontiguous_committed_tail_fails_closed() {
  TemporaryDirectory directory;
  auto store = open_checkpoint(directory.checkpoint());
  REQUIRE(store->install(Checkpoint{8, 4, 2, bytes("state@8")}, 8, 4));

  auto missing = store->recover({LogEntry{9, 5, bytes("nine")}}, 10);
  REQUIRE(!missing);
  REQUIRE(missing.error().code == CheckpointErrc::tail_mismatch);

  auto gap = store->recover({LogEntry{10, 5, bytes("ten")}}, 10);
  REQUIRE(!gap);
  REQUIRE(gap.error().code == CheckpointErrc::tail_mismatch);

  auto invalid_term = store->recover({LogEntry{9, 0, bytes("nine")}}, 9);
  REQUIRE(!invalid_term);
  REQUIRE(invalid_term.error().code == CheckpointErrc::tail_mismatch);

  auto regressed_term = store->recover({LogEntry{9, 3, bytes("nine")}}, 9);
  REQUIRE(!regressed_term);
  REQUIRE(regressed_term.error().code == CheckpointErrc::tail_mismatch);

  auto regressed_commit = store->recover({}, 7);
  REQUIRE(!regressed_commit);
  REQUIRE(regressed_commit.error().code == CheckpointErrc::tail_mismatch);
}

void stale_and_conflicting_checkpoint_installations_are_rejected() {
  TemporaryDirectory directory;
  auto store = open_checkpoint(directory.checkpoint());
  REQUIRE(store->install(Checkpoint{5, 2, 1, bytes("five")}, 5, 2));
  auto stale = store->install(Checkpoint{4, 2, 1, bytes("four")}, 4, 2);
  REQUIRE(!stale);
  REQUIRE(stale.error.code == CheckpointErrc::stale_checkpoint);
  auto conflicting =
      store->install(Checkpoint{5, 2, 1, bytes("other-five")}, 5, 2);
  REQUIRE(!conflicting);
  REQUIRE(conflicting.error.code == CheckpointErrc::corrupt_checkpoint);
  auto ahead = store->install(Checkpoint{7, 3, 1, bytes("seven")}, 6, 3);
  REQUIRE(!ahead);
  REQUIRE(ahead.error.code == CheckpointErrc::invalid_argument);
  REQUIRE(store->installed()->state == bytes("five"));
}

void corruption_and_truncation_are_detected_before_restore() {
  for (bool truncate : {false, true}) {
    TemporaryDirectory directory;
    const auto path = directory.checkpoint();
    {
      auto store = open_checkpoint(path);
      REQUIRE(store->install(Checkpoint{3, 1, 1, bytes("protected-state")},
                             3, 1));
    }
    if (truncate) {
      std::filesystem::resize_file(path, 20);
    } else {
      std::fstream file(path, std::ios::binary | std::ios::in | std::ios::out);
      file.seekg(-1, std::ios::end);
      char value = 0;
      file.read(&value, 1);
      value ^= 0x5a;
      file.seekp(-1, std::ios::end);
      file.write(&value, 1);
    }
    auto rejected = DurableCheckpoint::open(path);
    REQUIRE(!rejected);
    REQUIRE(rejected.error().code == CheckpointErrc::corrupt_checkpoint);
  }
}

void checkpoint_has_exactly_one_live_writer() {
  TemporaryDirectory directory;
  auto first = open_checkpoint(directory.checkpoint());
  auto second = DurableCheckpoint::open(directory.checkpoint());
  REQUIRE(!second);
  REQUIRE(second.error().code == CheckpointErrc::io_error);
  first.reset();
  REQUIRE(DurableCheckpoint::open(directory.checkpoint()));
}

using Test = std::pair<const char*, void (*)()>;

}  // namespace

int main() {
  const std::vector<Test> tests = {
      {"restart checkpoint", checkpoint_installation_survives_restart},
      {"checkpoint and tail", checkpoint_plus_exact_raft_tail_loses_no_commit},
      {"tail gaps", missing_or_noncontiguous_committed_tail_fails_closed},
      {"checkpoint regression",
       stale_and_conflicting_checkpoint_installations_are_rejected},
      {"checkpoint corruption",
       corruption_and_truncation_are_detected_before_restore},
      {"single checkpoint writer", checkpoint_has_exactly_one_live_writer},
  };
  for (const auto& [name, test] : tests) {
    try {
      test();
    } catch (const std::exception& exception) {
      std::cerr << name << ": " << exception.what() << '\n';
      return 1;
    }
  }
  std::cout << tests.size() << " checkpoint contract tests passed\n";
  return 0;
}
