#include <harnessfs/backup/export/export.hpp>
#include <harnessfs/manifest/manifest.hpp>

#include "../../repair/verify/test_support.hpp"

#include <algorithm>
#include <cstdint>
#include <exception>
#include <filesystem>
#include <iostream>
#include <optional>
#include <stdexcept>
#include <string>
#include <string_view>
#include <utility>
#include <vector>
#include <unistd.h>

namespace backup = harnessfs::backup;
namespace exporter = harnessfs::backup::exporter;
namespace inventory = harnessfs::backup::inventory;
namespace verify = harnessfs::repair::verify;
namespace support = harnessfs::repair::verify::test_support;

namespace {

#define REQUIRE(condition)                                                     \
  do {                                                                         \
    if (!(condition)) {                                                        \
      throw std::runtime_error(std::string("requirement failed: ") +          \
                               #condition + " at line " +                    \
                               std::to_string(__LINE__));                       \
    }                                                                          \
  } while (false)

inventory::BoundState state(std::uint64_t sequence = 12) {
  inventory::BoundState result;
  result.cluster_uuid = support::uuid(1);
  if (sequence == 12) {
    result.boundary = {12, 10, 3, 7, 11, 12};
  } else {
    result.boundary = {sequence, sequence, 4, 8, 0, 0};
  }
  result.format_features = {"manifest.v1", "persistent.v1", "raft.v1"};
  result.policy_catalog = support::bytes("raid6=/datasets;rep3=/hot");
  result.identities = support::bytes("uid:1000=builder;node:1=storage");
  return result;
}

exporter::ReachableObject object(
    inventory::ObjectKind kind, std::uint64_t generation,
    std::uint64_t extent, std::uint8_t seed, std::string_view text,
    harnessfs::codec::MatrixId matrix =
        harnessfs::codec::MatrixId::rep2_v1) {
  auto fixture = support::fixture(matrix, seed, text);
  fixture.expected.record = {support::digest(seed), generation, extent};
  for (auto& candidate : fixture.candidates) {
    candidate->receipt.object_id = fixture.expected.record.object_id;
    candidate->receipt.data_generation = generation;
    candidate->receipt.extent_index = extent;
  }
  return {{kind, fixture.expected.record.object_id, generation, extent},
          std::move(fixture.expected), std::move(fixture.candidates), {}};
}

exporter::PinnedBackup image(std::uint64_t sequence = 12) {
  exporter::PinnedBackup result;
  result.state = state(sequence);
  if (sequence == 12) {
    result.reachable_objects = {
        object(inventory::ObjectKind::content, 4, 0, 45,
               "cold-logical-object-with-reconstruction",
               harnessfs::codec::MatrixId::pq_2_2_v1),
        object(inventory::ObjectKind::namespace_metadata, 12, 1, 43,
               "namespace-image"),
        object(inventory::ObjectKind::metadata_checkpoint, 10, 3, 41,
               "checkpoint-at-ten"),
        object(inventory::ObjectKind::manifest_block, 4, 0, 44,
               "manifest-block"),
        object(inventory::ObjectKind::raft_tail, 11, 12, 42,
               "raft-entries-eleven-through-twelve"),
    };
    auto& content = result.reachable_objects[0];
    auto& metadata = result.reachable_objects[1];
    auto& checkpoint = result.reachable_objects[2];
    auto& manifest = result.reachable_objects[3];
    auto& tail = result.reachable_objects[4];
    checkpoint.references = {tail.logical_id};
    tail.references = {metadata.logical_id};
    metadata.references = {manifest.logical_id};
    manifest.references = {content.logical_id};
    result.roots = {checkpoint.logical_id};
    // Two unavailable/bad shards force the exporter to derive the logical
    // object from the remaining checksum-verified 2+2 shards.
    result.reachable_objects.front().candidates[0]->payload[0] ^= 0x80U;
    result.reachable_objects.front().candidates[1].reset();
  } else {
    result.reachable_objects = {
        object(inventory::ObjectKind::metadata_checkpoint, sequence, 4, 51,
               "new-checkpoint"),
        object(inventory::ObjectKind::namespace_metadata, sequence, 1, 52,
               "new-namespace-image"),
        object(inventory::ObjectKind::content, 5, 0, 53,
               "new-content"),
    };
    result.reachable_objects[0].references = {
        result.reachable_objects[1].logical_id};
    result.reachable_objects[1].references = {
        result.reachable_objects[2].logical_id};
    result.roots = {result.reachable_objects[0].logical_id};
  }
  return result;
}

class FixedSource final : public exporter::Source {
 public:
  explicit FixedSource(exporter::PinnedBackup value)
      : value_(std::move(value)) {}
  exporter::Result<exporter::PinnedBackup> pin(
      std::uint64_t expected) override {
    ++pins;
    if (expected != value_.state.boundary.namespace_sequence) {
      return exporter::Result<exporter::PinnedBackup>::failure(
          exporter::Errc::boundary_mismatch);
    }
    return exporter::Result<exporter::PinnedBackup>::success(value_);
  }
  int pins{};

 private:
  exporter::PinnedBackup value_;
};

class TestSignature final : public exporter::RootSigner,
                            public exporter::RootVerifier {
 public:
  explicit TestSignature(std::uint8_t key = 0x5a) : key_(key) {}
  std::string_view signer_id() const noexcept override {
    return "test-backup-key-v1";
  }
  exporter::Result<inventory::Bytes> sign(
      std::span<const std::uint8_t> canonical) const override {
    inventory::Bytes input{key_};
    input.insert(input.end(), canonical.begin(), canonical.end());
    const auto value = inventory::digest(input);
    return exporter::Result<inventory::Bytes>::success(
        {value.begin(), value.end()});
  }
  bool verify(std::string_view signer,
              std::span<const std::uint8_t> canonical,
              std::span<const std::uint8_t> signature) const noexcept override {
    auto expected = sign(canonical);
    return signer == signer_id() && expected &&
           std::equal(expected.value().begin(), expected.value().end(),
                      signature.begin(), signature.end());
  }

 private:
  std::uint8_t key_;
};

class FailingSink final : public exporter::ObjectSink {
 public:
  FailingSink(exporter::ObjectSink& sink, std::size_t fail_after)
      : sink_(sink), remaining_(fail_after) {}
  exporter::Result<std::optional<inventory::Bytes>> get(
      const inventory::Digest256& address) const override {
    return sink_.get(address);
  }
  exporter::Result<bool> put(
      const inventory::Digest256& address,
      std::span<const std::uint8_t> bytes) override {
    if (remaining_ == 0) {
      return exporter::Result<bool>::failure(exporter::Errc::sink_io);
    }
    --remaining_;
    return sink_.put(address, bytes);
  }
  exporter::Result<std::vector<inventory::Digest256>> list() const override {
    return sink_.list();
  }
  exporter::Result<std::optional<inventory::Digest256>> published_root()
      const override {
    return sink_.published_root();
  }
  exporter::Result<bool> publish_root(
      const inventory::Digest256& root,
      const std::optional<inventory::Digest256>& parent) override {
    return sink_.publish_root(root, parent);
  }

 private:
  exporter::ObjectSink& sink_;
  std::size_t remaining_;
};

struct Completed {
  exporter::MemoryObjectSink sink;
  exporter::MemoryProgressStore progress;
  FixedSource source{image()};
  TestSignature signature;
  exporter::ExportReport report;
};

void complete(Completed& value) {
  exporter::Exporter engine;
  auto result = engine.run({12, std::nullopt}, value.source, value.sink,
                           value.progress, value.signature);
  REQUIRE(result);
  value.report = result.value();
}

exporter::VerificationExpectation expected(
    const inventory::BoundState& bound = state()) {
  return {bound.cluster_uuid, bound.boundary, true};
}

void exact_boundary_verified_sources_and_determinism() {
  Completed first;
  complete(first);
  REQUIRE(first.source.pins == 1);
  REQUIRE(first.report.logical_objects == 5);
  REQUIRE(first.report.objects_written == 5);
  REQUIRE(first.report.bytes_verified != 0);
  REQUIRE(!first.progress.load().value());
  auto published = first.sink.published_root();
  REQUIRE(published && published.value() == first.report.root_digest);
  auto verified = exporter::verify_repository(first.sink, expected(),
                                               first.signature);
  REQUIRE(verified);
  REQUIRE(verified.value().roots_verified == 1);
  REQUIRE(verified.value().logical_objects == 5);

  Completed second;
  complete(second);
  REQUIRE(second.report.root_digest == first.report.root_digest);
  REQUIRE(second.report.inventory_digest == first.report.inventory_digest);

  auto inventory_bytes = first.sink.get(first.report.inventory_digest);
  REQUIRE(inventory_bytes && inventory_bytes.value());
  auto decoded = inventory::decode_inventory(*inventory_bytes.value());
  REQUIRE(decoded);
  REQUIRE(std::is_sorted(decoded.value().entries.begin(),
                         decoded.value().entries.end()));
  REQUIRE(decoded.value().state == state());
}

void interruption_resumes_without_publishing_a_partial_root() {
  exporter::MemoryObjectSink sink;
  exporter::MemoryProgressStore progress;
  FixedSource source(image());
  TestSignature signature;
  FailingSink interrupted(sink, 2);
  exporter::Exporter engine;
  auto failed = engine.run({12, std::nullopt}, source, interrupted, progress,
                           signature);
  REQUIRE(!failed && failed.error().code == exporter::Errc::sink_io);
  REQUIRE(!sink.published_root().value());
  auto checkpoint = progress.load();
  REQUIRE(checkpoint && checkpoint.value());
  REQUIRE(checkpoint.value()->completed.size() == 2);

  auto resumed = engine.run({12, std::nullopt}, source, sink, progress,
                            signature);
  REQUIRE(resumed);
  REQUIRE(resumed.value().objects_resumed >= 2);
  REQUIRE(sink.published_root().value() == resumed.value().root_digest);
  REQUIRE(!progress.load().value());
}

void mounted_repository_and_progress_survive_process_reopen() {
  const auto directory = std::filesystem::temp_directory_path() /
                         ("hfs-backup-contract-" +
                          std::to_string(static_cast<long long>(::getpid())));
  std::error_code ignored;
  std::filesystem::remove_all(directory, ignored);
  auto sink = exporter::DirectoryObjectSink::open(directory / "repository",
                                                   true);
  auto progress = exporter::FileProgressStore::open(directory / "state" /
                                                     "export.progress");
  REQUIRE(sink && progress);
  FixedSource source(image());
  TestSignature signature;
  exporter::Exporter engine;
  FailingSink interrupted(*sink.value(), 2);
  auto failed = engine.run({12, std::nullopt}, source, interrupted,
                           *progress.value(), signature);
  REQUIRE(!failed && failed.error().code == exporter::Errc::sink_io);
  REQUIRE(progress.value()->load().value()->completed.size() == 2);
  progress.value().reset();

  auto reopened_progress = exporter::FileProgressStore::open(
      directory / "state" / "export.progress");
  REQUIRE(reopened_progress);
  auto resumed = engine.run({12, std::nullopt}, source, *sink.value(),
                            *reopened_progress.value(), signature);
  REQUIRE(resumed && resumed.value().objects_resumed >= 2);
  sink.value().reset();
  reopened_progress.value().reset();

  auto reopened_sink = exporter::DirectoryObjectSink::open(
      directory / "repository", false);
  REQUIRE(reopened_sink);
  auto verified = exporter::verify_repository(*reopened_sink.value(),
                                               expected(), signature);
  REQUIRE(verified && verified.value().logical_objects == 5);
  reopened_sink.value().reset();
  std::filesystem::remove_all(directory, ignored);
  REQUIRE(!ignored);
}

void parent_chain_is_complete_and_repository_strict() {
  Completed base;
  complete(base);
  FixedSource next(image(15));
  exporter::Exporter engine;
  auto child = engine.run({15, base.report.root_digest}, next, base.sink,
                          base.progress, base.signature);
  REQUIRE(child);
  auto expectation = expected(state(15));
  auto verified = exporter::verify_repository(base.sink, expectation,
                                               base.signature);
  REQUIRE(verified);
  REQUIRE(verified.value().roots_verified == 2);
  REQUIRE(verified.value().logical_objects == 8);

  const auto junk = support::bytes("unreferenced-object");
  const auto junk_digest = inventory::digest(junk);
  REQUIRE(base.sink.put(junk_digest, junk));
  auto extra = exporter::verify_repository(base.sink, expectation,
                                            base.signature);
  REQUIRE(!extra && extra.error().code == exporter::Errc::extra_object);
}

void missing_corrupt_wrong_cluster_boundary_and_signature_fail() {
  {
    Completed value;
    complete(value);
    const auto missing =
        value.source.pin(12).value().reachable_objects.front()
            .expectation.content_root;
    value.sink.erase_for_test(missing);
    auto result = exporter::verify_repository(value.sink, expected(),
                                               value.signature);
    REQUIRE(!result && result.error().code == exporter::Errc::missing_object);
  }
  {
    Completed value;
    complete(value);
    value.sink.corrupt_for_test(value.report.inventory_digest);
    auto result = exporter::verify_repository(value.sink, expected(),
                                               value.signature);
    REQUIRE(!result && result.error().code == exporter::Errc::corrupt_object);
  }
  {
    Completed value;
    complete(value);
    auto wrong = expected();
    wrong.cluster_uuid = support::uuid(99);
    auto result = exporter::verify_repository(value.sink, wrong,
                                               value.signature);
    REQUIRE(!result && result.error().code == exporter::Errc::wrong_cluster);
  }
  {
    Completed value;
    complete(value);
    auto wrong = expected();
    wrong.boundary->checkpoint_term++;
    auto result = exporter::verify_repository(value.sink, wrong,
                                               value.signature);
    REQUIRE(!result && result.error().code ==
                           exporter::Errc::boundary_mismatch);
  }
  {
    Completed value;
    complete(value);
    TestSignature wrong_key(0x33);
    auto result = exporter::verify_repository(value.sink, expected(),
                                               wrong_key);
    REQUIRE(!result && result.error().code ==
                           exporter::Errc::invalid_signature);
  }
}

void duplicate_empty_and_unrecoverable_sources_fail_closed() {
  exporter::Exporter engine;
  exporter::MemoryObjectSink sink;
  exporter::MemoryProgressStore progress;
  TestSignature signature;
  {
    auto duplicate = image();
    duplicate.reachable_objects.push_back(duplicate.reachable_objects.back());
    FixedSource source(std::move(duplicate));
    auto result = engine.run({12, std::nullopt}, source, sink, progress,
                             signature);
    REQUIRE(!result && result.error().code == exporter::Errc::duplicate_object);
  }
  {
    auto empty = image();
    empty.reachable_objects.clear();
    FixedSource source(std::move(empty));
    auto result = engine.run({12, std::nullopt}, source, sink, progress,
                             signature);
    REQUIRE(!result && result.error().code == exporter::Errc::empty_backup);
  }
  {
    auto lost = image();
    auto& cold = lost.reachable_objects.front();
    for (auto& candidate : cold.candidates) candidate.reset();
    FixedSource source(std::move(lost));
    auto result = engine.run({12, std::nullopt}, source, sink, progress,
                             signature);
    REQUIRE(!result && result.error().code ==
                           exporter::Errc::insufficient_verified_sources);
  }
  {
    auto incomplete = image();
    auto missing = incomplete.reachable_objects.front().logical_id;
    missing.object_id = support::digest(0xee);
    incomplete.reachable_objects[3].references = {missing};
    FixedSource source(std::move(incomplete));
    auto result = engine.run({12, std::nullopt}, source, sink, progress,
                             signature);
    REQUIRE(!result && result.error().code == exporter::Errc::invalid_record);
  }
  {
    auto with_unreachable = image();
    with_unreachable.reachable_objects[3].references.clear();
    FixedSource source(std::move(with_unreachable));
    auto result = engine.run({12, std::nullopt}, source, sink, progress,
                             signature);
    REQUIRE(!result && result.error().code == exporter::Errc::invalid_record);
  }
  {
    auto cyclic = image();
    cyclic.reachable_objects[0].references = {cyclic.roots.front()};
    FixedSource source(std::move(cyclic));
    auto result = engine.run({12, std::nullopt}, source, sink, progress,
                             signature);
    REQUIRE(!result && result.error().code == exporter::Errc::invalid_record);
  }
}

using Test = std::pair<const char*, void (*)()>;

}  // namespace

int main() {
  const std::vector<Test> tests{
      {"exact export", exact_boundary_verified_sources_and_determinism},
      {"resume", interruption_resumes_without_publishing_a_partial_root},
      {"durable repository",
       mounted_repository_and_progress_survive_process_reopen},
      {"parent chain", parent_chain_is_complete_and_repository_strict},
      {"verification failures",
       missing_corrupt_wrong_cluster_boundary_and_signature_fail},
      {"source failures", duplicate_empty_and_unrecoverable_sources_fail_closed},
  };
  for (const auto& [name, test] : tests) {
    try {
      test();
    } catch (const std::exception& exception) {
      std::cerr << name << ": " << exception.what() << '\n';
      return 1;
    }
  }
  std::cout << tests.size() << " backup export contract tests passed\n";
  return 0;
}
