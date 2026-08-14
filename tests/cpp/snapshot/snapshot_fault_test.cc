#include <harnessfs/snapshot/snapshot.hpp>

#include <atomic>
#include <cerrno>
#include <cstdint>
#include <exception>
#include <iostream>
#include <memory>
#include <stdexcept>
#include <string>
#include <thread>
#include <utility>
#include <vector>

namespace snapshot = harnessfs::snapshot;
namespace manifest = harnessfs::manifest;

namespace {

#define REQUIRE(condition)                                                     \
  do {                                                                         \
    if (!(condition)) {                                                        \
      throw std::runtime_error(std::string("requirement failed: ") +          \
                               #condition + " at line " +                    \
                               std::to_string(__LINE__));                       \
    }                                                                          \
  } while (false)

manifest::BlockRef block(std::uint8_t tag, std::uint64_t generation = 1) {
  manifest::BlockRef result;
  result.object_id[0] = tag;
  result.object_id[31] = static_cast<std::uint8_t>(tag + 1);
  result.generation = generation;
  result.block_index = tag;
  result.logical_end = 8192;
  return result;
}

snapshot::MetadataImage image(
    std::string key, std::string value,
    std::vector<manifest::BlockRef> blocks = {}) {
  return {std::move(key), true,
          snapshot::Bytes(value.begin(), value.end()), std::move(blocks)};
}

snapshot::SnapshotConfig config(std::uint8_t nodes = 3) {
  snapshot::SnapshotConfig result;
  result.storage_nodes = nodes;
  result.topology_epoch = 700 + nodes;
  result.maximum_metadata_keys = 10'000;
  result.maximum_metadata_versions = 20'000;
  return result;
}

std::unique_ptr<snapshot::SnapshotCatalog> open(
    const std::shared_ptr<snapshot::MemoryJournal>& journal,
    std::uint8_t nodes = 3) {
  auto opened = snapshot::SnapshotCatalog::open(journal, config(nodes));
  REQUIRE(opened);
  return std::move(opened).value();
}

std::string read_value(snapshot::SnapshotCatalog& catalog,
                       std::string_view pin, std::string_view key) {
  auto read = catalog.read(pin, key);
  REQUIRE(read);
  return {read.value().image.value.begin(), read.value().image.value.end()};
}

void failed_durability_boundaries_publish_nothing() {
  auto journal = std::make_shared<snapshot::MemoryJournal>();
  auto catalog = open(journal);
  REQUIRE(catalog->publish({1, {image("inode", "one")}}));

  journal->fail_next_append(EIO);
  auto failed_create = catalog->create("pin", 1);
  REQUIRE(!failed_create &&
          failed_create.error().code == snapshot::SnapshotErrc::io_error);
  REQUIRE(catalog->snapshot_count() == 0);

  REQUIRE(catalog->create("pin", 1));
  journal->fail_next_append(ENOSPC);
  auto failed_publish = catalog->publish({2, {image("inode", "two")}});
  REQUIRE(!failed_publish &&
          failed_publish.error.code == snapshot::SnapshotErrc::io_error);
  REQUIRE(catalog->latest_sequence() == 1);
  REQUIRE(read_value(*catalog, "pin", "inode") == "one");

  journal->fail_next_append(EIO);
  auto failed_delete = catalog->erase("pin");
  REQUIRE(!failed_delete &&
          failed_delete.error.code == snapshot::SnapshotErrc::io_error);
  REQUIRE(catalog->pin("pin"));
  REQUIRE(catalog->version_retained("inode", 1));
}

void every_maintenance_path_fails_closed_for_retained_versions() {
  auto journal = std::make_shared<snapshot::MemoryJournal>();
  auto catalog = open(journal, 4);
  const auto root = block(61);
  const auto leaf = block(62);
  REQUIRE(catalog->publish({1, {image("inode", "old", {root, leaf})}}));
  REQUIRE(catalog->create("held", 1));
  REQUIRE(catalog->publish({2, {image("inode", "new", {block(63, 2)})}}));

  auto compacted = catalog->compact(3, 1);
  REQUIRE(compacted && compacted.value().versions_removed == 0);
  for (auto kind : {snapshot::MaintenanceKind::repair,
                    snapshot::MaintenanceKind::rebalance,
                    snapshot::MaintenanceKind::upgrade}) {
    const auto denied = catalog->reclaim_version("inode", 1, kind, 1);
    REQUIRE(!denied && denied.error.code == snapshot::SnapshotErrc::retained);
    REQUIRE(catalog->maintenance_barrier(kind, 1));
    REQUIRE(catalog->maintenance_epoch(kind) == 1);
    REQUIRE(catalog->version_retained("inode", 1));
    REQUIRE(catalog->manifest_retained(root));
    REQUIRE(catalog->manifest_retained(leaf));
    REQUIRE(read_value(*catalog, "held", "inode") == "old");
  }

  catalog.reset();
  auto restarted = open(journal, 4);
  REQUIRE(restarted->version_retained("inode", 1));
  REQUIRE(restarted->manifest_retained(root));
  REQUIRE(restarted->manifest_retained(leaf));
  REQUIRE(read_value(*restarted, "held", "inode") == "old");
  REQUIRE(restarted->maintenance_epoch(snapshot::MaintenanceKind::repair) == 1);
  REQUIRE(restarted->maintenance_epoch(snapshot::MaintenanceKind::rebalance) ==
          1);
  REQUIRE(restarted->maintenance_epoch(snapshot::MaintenanceKind::upgrade) ==
          1);
}

void deletion_and_reclamation_survive_restart_without_early_release() {
  auto journal = std::make_shared<snapshot::MemoryJournal>();
  const auto old = block(71);
  {
    auto catalog = open(journal, 2);
    REQUIRE(catalog->publish({1, {image("inode", "old", {old})}}));
    REQUIRE(catalog->create("first", 1));
    REQUIRE(catalog->create("second", 1));
    REQUIRE(catalog->publish({2, {image("inode", "new", {block(72, 2)})}}));
    REQUIRE(catalog->erase("first"));
  }
  {
    auto restarted = open(journal, 2);
    REQUIRE(restarted->version_retained("inode", 1));
    REQUIRE(restarted->manifest_retained(old));
    REQUIRE(read_value(*restarted, "second", "inode") == "old");
    REQUIRE(restarted->erase("second"));
    REQUIRE(!restarted->version_retained("inode", 1));
    auto compacted = restarted->compact(3, 1);
    REQUIRE(compacted && compacted.value().versions_removed == 1);
  }
  auto final_restart = open(journal, 2);
  REQUIRE(final_restart->metadata_version_count() == 1);
  REQUIRE(!final_restart->manifest_retained(old));
}

void corruption_truncation_and_topology_drift_fail_before_restore() {
  auto journal = std::make_shared<snapshot::MemoryJournal>();
  {
    auto catalog = open(journal, 3);
    REQUIRE(catalog->publish({1, {image("inode", "one")}}));
    REQUIRE(catalog->create("pin", 1));
  }
  snapshot::Bytes valid = journal->bytes();

  snapshot::Bytes corrupt = valid;
  corrupt.back() ^= 0x5aU;
  auto corrupt_open = snapshot::SnapshotCatalog::open(
      std::make_shared<snapshot::MemoryJournal>(std::move(corrupt)), config(3));
  REQUIRE(!corrupt_open &&
          corrupt_open.error().code == snapshot::SnapshotErrc::corrupt_journal);

  snapshot::Bytes truncated = valid;
  truncated.resize(truncated.size() - 3);
  auto truncated_open = snapshot::SnapshotCatalog::open(
      std::make_shared<snapshot::MemoryJournal>(std::move(truncated)),
      config(3));
  REQUIRE(!truncated_open &&
          truncated_open.error().code ==
              snapshot::SnapshotErrc::corrupt_journal);

  auto wrong_topology = snapshot::SnapshotCatalog::open(journal, config(4));
  REQUIRE(!wrong_topology &&
          wrong_topology.error().code ==
              snapshot::SnapshotErrc::topology_mismatch);
}

void concurrent_publish_and_create_have_one_atomic_order() {
  for (unsigned iteration = 0; iteration != 100; ++iteration) {
    auto journal = std::make_shared<snapshot::MemoryJournal>();
    auto catalog = open(journal);
    REQUIRE(catalog->publish({1, {image("inode", "one")}}));
    std::atomic<bool> start{false};
    std::atomic<bool> create_succeeded{false};
    std::thread creator([&] {
      while (!start.load(std::memory_order_acquire)) {
      }
      create_succeeded.store(static_cast<bool>(catalog->create("race", 1)),
                             std::memory_order_release);
    });
    std::thread publisher([&] {
      while (!start.load(std::memory_order_acquire)) {
      }
      REQUIRE(catalog->publish({2, {image("inode", "two")}}));
    });
    start.store(true, std::memory_order_release);
    creator.join();
    publisher.join();
    REQUIRE(catalog->latest_sequence() == 2);
    if (create_succeeded.load(std::memory_order_acquire)) {
      REQUIRE(catalog->pin("race")->namespace_sequence == 1);
      REQUIRE(read_value(*catalog, "race", "inode") == "one");
    } else {
      REQUIRE(!catalog->pin("race"));
    }
  }
}

using Test = std::pair<const char*, void (*)()>;

}  // namespace

int main() {
  const std::vector<Test> tests{
      {"durability failures", failed_durability_boundaries_publish_nothing},
      {"maintenance retention",
       every_maintenance_path_fails_closed_for_retained_versions},
      {"delete restart reclaim",
       deletion_and_reclamation_survive_restart_without_early_release},
      {"corrupt replay",
       corruption_truncation_and_topology_drift_fail_before_restore},
      {"concurrent order", concurrent_publish_and_create_have_one_atomic_order},
  };
  for (const auto& [name, test] : tests) {
    try {
      test();
    } catch (const std::exception& exception) {
      std::cerr << name << ": " << exception.what() << '\n';
      return 1;
    }
  }
  std::cout << tests.size() << " snapshot fault tests passed\n";
  return 0;
}
