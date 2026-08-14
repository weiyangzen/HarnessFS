#include <harnessfs/snapshot/snapshot.hpp>

#include <cstdint>
#include <exception>
#include <iostream>
#include <memory>
#include <stdexcept>
#include <string>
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
  result.object_id[31] = static_cast<std::uint8_t>(tag ^ 0xa5U);
  result.generation = generation;
  result.block_index = tag;
  result.logical_begin = 0;
  result.logical_end = 4096;
  return result;
}

snapshot::MetadataImage image(
    std::string key, std::string value,
    std::vector<manifest::BlockRef> blocks = {}) {
  return {std::move(key), true,
          snapshot::Bytes(value.begin(), value.end()), std::move(blocks)};
}

std::string value(const snapshot::VersionView& view) {
  return {view.image.value.begin(), view.image.value.end()};
}

std::unique_ptr<snapshot::SnapshotCatalog> open(
    const std::shared_ptr<snapshot::MemoryJournal>& journal,
    std::uint8_t storage_nodes, std::size_t maximum_changes = 65'536) {
  snapshot::SnapshotConfig config;
  config.storage_nodes = storage_nodes;
  config.topology_epoch = 90 + storage_nodes;
  config.maximum_changes_per_commit = maximum_changes;
  config.maximum_metadata_keys = 100'000;
  config.maximum_metadata_versions = 200'000;
  auto opened = snapshot::SnapshotCatalog::open(journal, config);
  REQUIRE(opened);
  return std::move(opened).value();
}

void every_community_topology_pins_and_reads_one_atomic_sequence() {
  for (std::uint8_t nodes : {2, 3, 4}) {
    auto journal = std::make_shared<snapshot::MemoryJournal>();
    auto catalog = open(journal, nodes, 20'000);
    REQUIRE(catalog->storage_nodes() == nodes);
    REQUIRE(catalog->required_metadata_replicas() == (nodes == 2 ? 2 : 3));

    const auto old_root = block(static_cast<std::uint8_t>(10 + nodes));
    const auto old_leaf = block(static_cast<std::uint8_t>(20 + nodes));
    REQUIRE(catalog->publish(
        {1, {image("inode:7", "generation-one", {old_root, old_leaf})}}));

    auto first = catalog->create("a1", 1);
    auto second = catalog->create("a2", 1);
    REQUIRE(first && second);
    REQUIRE(first.value().pin.namespace_sequence == 1);
    REQUIRE(first.value().namespace_versions_examined == 0);
    REQUIRE(second.value().namespace_versions_examined == 0);
    REQUIRE(first.value().journal_bytes == second.value().journal_bytes);

    const auto new_root = block(static_cast<std::uint8_t>(30 + nodes), 2);
    REQUIRE(catalog->publish(
        {2, {image("inode:7", "generation-two", {new_root})}}));
    auto current = catalog->create("a3", 2);
    REQUIRE(current);
    REQUIRE(current.value().namespace_versions_examined == 0);
    REQUIRE(current.value().journal_bytes == first.value().journal_bytes);

    auto old_read = catalog->read("a1", "inode:7");
    auto second_old_read = catalog->read("a2", "inode:7");
    auto new_read = catalog->read("a3", "inode:7");
    REQUIRE(old_read && second_old_read && new_read);
    REQUIRE(value(old_read.value()) == "generation-one");
    REQUIRE(value(second_old_read.value()) == "generation-one");
    REQUIRE(value(new_read.value()) == "generation-two");
    REQUIRE(old_read.value().version_sequence == 1);
    REQUIRE(new_read.value().version_sequence == 2);
    REQUIRE(catalog->version_retained("inode:7", 1));
    REQUIRE(catalog->manifest_retained(old_root));
    REQUIRE(catalog->manifest_retained(old_leaf));

    auto compacted = catalog->compact(3, 1);
    REQUIRE(compacted);
    REQUIRE(compacted.value().versions_removed == 0);
    REQUIRE(compacted.value().retained_versions == 2);
    REQUIRE(catalog->read("a1", "inode:7"));

    REQUIRE(catalog->erase("a1"));
    REQUIRE(catalog->version_retained("inode:7", 1));
    REQUIRE(catalog->manifest_retained(old_leaf));
    REQUIRE(catalog->erase("a2"));
    REQUIRE(!catalog->version_retained("inode:7", 1));
    REQUIRE(!catalog->manifest_retained(old_root));
    REQUIRE(!catalog->manifest_retained(old_leaf));

    auto released = catalog->compact(3, 2);
    REQUIRE(released);
    REQUIRE(released.value().versions_removed == 1);
    REQUIRE(catalog->metadata_version_count() == 1);

    catalog.reset();
    auto restarted = open(journal, nodes, 20'000);
    REQUIRE(restarted->snapshot_count() == 1);
    REQUIRE(restarted->metadata_version_count() == 1);
    auto restored = restarted->read("a3", "inode:7");
    REQUIRE(restored && value(restored.value()) == "generation-two");
    REQUIRE(restarted->manifest_retained(new_root));
  }
}

void creation_work_is_independent_of_namespace_size() {
  auto journal = std::make_shared<snapshot::MemoryJournal>();
  auto catalog = open(journal, 4, 20'000);
  REQUIRE(catalog->publish({1, {image("seed", "one")}}));
  auto before = catalog->create("x1", 1);
  REQUIRE(before);

  std::vector<snapshot::MetadataImage> bulk;
  bulk.reserve(12'000);
  for (std::size_t index = 0; index != 12'000; ++index) {
    bulk.push_back(image("bulk:" + std::to_string(index), "value"));
  }
  REQUIRE(catalog->publish({2, std::move(bulk)}));
  REQUIRE(catalog->metadata_version_count() == 12'001);
  auto after = catalog->create("x2", 2);
  REQUIRE(after);
  REQUIRE(before.value().namespace_versions_examined == 0);
  REQUIRE(after.value().namespace_versions_examined == 0);
  REQUIRE(before.value().journal_bytes == after.value().journal_bytes);
}

void pins_at_distinct_sequences_retain_only_their_visible_versions() {
  auto journal = std::make_shared<snapshot::MemoryJournal>();
  auto catalog = open(journal, 3);
  const auto one = block(41, 1);
  const auto two = block(42, 2);
  const auto three = block(43, 3);
  REQUIRE(catalog->publish({1, {image("inode:9", "one", {one})}}));
  REQUIRE(catalog->create("p1", 1));
  REQUIRE(catalog->publish({5, {image("inode:9", "two", {two})}}));
  REQUIRE(catalog->create("p2", 5));
  REQUIRE(catalog->publish({9, {image("inode:9", "three", {three})}}));

  REQUIRE(catalog->version_retained("inode:9", 1));
  REQUIRE(catalog->version_retained("inode:9", 5));
  REQUIRE(catalog->version_retained("inode:9", 9));
  REQUIRE(catalog->erase("p1"));
  REQUIRE(!catalog->version_retained("inode:9", 1));
  REQUIRE(catalog->version_retained("inode:9", 5));

  auto compacted = catalog->compact(10, 1);
  REQUIRE(compacted && compacted.value().versions_removed == 1);
  REQUIRE(catalog->read("p2", "inode:9"));
  REQUIRE(value(catalog->read("p2", "inode:9").value()) == "two");
  REQUIRE(!catalog->manifest_retained(one));
  REQUIRE(catalog->manifest_retained(two));
  REQUIRE(catalog->manifest_retained(three));
}

void tombstones_do_not_change_an_older_snapshot_view() {
  auto journal = std::make_shared<snapshot::MemoryJournal>();
  auto catalog = open(journal, 2);
  const auto root = block(51);
  REQUIRE(catalog->publish({1, {image("dentry:/file", "inode:11", {root})}}));
  REQUIRE(catalog->create("before-delete", 1));
  snapshot::MetadataImage tombstone;
  tombstone.key = "dentry:/file";
  tombstone.present = false;
  REQUIRE(catalog->publish({2, {std::move(tombstone)}}));
  REQUIRE(catalog->create("after-delete", 2));
  REQUIRE(catalog->read("before-delete", "dentry:/file"));
  auto absent = catalog->read("after-delete", "dentry:/file");
  REQUIRE(!absent && absent.error().code == snapshot::SnapshotErrc::not_found);
  REQUIRE(catalog->manifest_retained(root));
  REQUIRE(catalog->erase("before-delete"));
  REQUIRE(!catalog->manifest_retained(root));
}

void selected_sequence_is_an_exact_linearizable_precondition() {
  auto journal = std::make_shared<snapshot::MemoryJournal>();
  auto catalog = open(journal, 3);
  REQUIRE(catalog->publish({4, {image("inode:1", "four")}}));
  auto stale = catalog->create("stale", 3);
  REQUIRE(!stale &&
          stale.error().code == snapshot::SnapshotErrc::stale_selection);
  REQUIRE(catalog->snapshot_count() == 0);
  auto exact = catalog->create("exact", 4);
  REQUIRE(exact && exact.value().pin.namespace_sequence == 4);
  REQUIRE(catalog->publish({7, {image("inode:1", "seven")}}));
  REQUIRE(value(catalog->read("exact", "inode:1").value()) == "four");
}

using Test = std::pair<const char*, void (*)()>;

}  // namespace

int main() {
  const std::vector<Test> tests{
      {"community topology matrix",
       every_community_topology_pins_and_reads_one_atomic_sequence},
      {"constant namespace work", creation_work_is_independent_of_namespace_size},
      {"distinct sequence pins",
       pins_at_distinct_sequences_retain_only_their_visible_versions},
      {"tombstone view", tombstones_do_not_change_an_older_snapshot_view},
      {"exact selection", selected_sequence_is_an_exact_linearizable_precondition},
  };
  for (const auto& [name, test] : tests) {
    try {
      test();
    } catch (const std::exception& exception) {
      std::cerr << name << ": " << exception.what() << '\n';
      return 1;
    }
  }
  std::cout << tests.size() << " snapshot contract tests passed\n";
  return 0;
}
