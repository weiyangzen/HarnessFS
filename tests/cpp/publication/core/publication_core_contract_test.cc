#include <harnessfs/file/core/core.hpp>

#include <algorithm>
#include <array>
#include <cstdint>
#include <iostream>
#include <map>
#include <set>
#include <span>
#include <string>
#include <utility>
#include <vector>

namespace {

namespace publication = harnessfs::file::core;

int failures = 0;

void expect(bool condition, const std::string& description) {
  if (!condition) {
    std::cerr << "FAIL: " << description << '\n';
    ++failures;
  }
}

publication::ObjectId id(publication::Byte seed) {
  publication::ObjectId result{};
  for (std::size_t index = 0; index != result.size(); ++index) {
    result[index] = static_cast<publication::Byte>(seed + index);
  }
  return result;
}

publication::Bytes bytes(std::size_t size, publication::Byte value) {
  return publication::Bytes(size, value);
}

publication::ExtentObject extent(publication::Byte object_seed,
                                 std::uint64_t object_generation,
                                 publication::Byte root_seed,
                                 publication::Bytes payload) {
  return {{id(object_seed), object_generation}, id(root_seed),
          std::move(payload)};
}

publication::Manifest manifest(publication::Byte root_seed,
                               std::uint64_t logical_size,
                               std::vector<publication::ManifestLeaf> leaves) {
  return {id(root_seed), logical_size, std::move(leaves)};
}

publication::ManifestLeaf leaf(const publication::ExtentObject& object,
                               std::uint64_t offset) {
  return {object.key, offset, object.payload.size(), object.content_root};
}

publication::PublicationCore new_core() {
  auto result = publication::PublicationCore::create();
  expect(static_cast<bool>(result), "valid publication configuration creates");
  return result ? std::move(result).value() : publication::PublicationCore{};
}

void immutable_objects_and_receipts_gate_reachability() {
  auto core = new_core();
  const auto first_extent = extent(1, 41, 51, bytes(4, 'A'));
  auto inserted = core.register_extent(first_extent);
  expect(inserted && inserted.value(), "new immutable extent registers");
  auto repeated = core.register_extent(first_extent);
  expect(repeated && !repeated.value(), "byte-identical extent retry is idempotent");

  auto conflicting_extent = first_extent;
  conflicting_extent.payload[0] = 'X';
  const auto conflict = core.register_extent(conflicting_extent);
  expect(!conflict && conflict.error().code ==
                          publication::PublicationErrc::immutable_conflict,
         "an extent key cannot be rebound to different bytes");

  const auto first_manifest =
      manifest(71, 4, {leaf(first_extent, 0)});
  const std::array<std::uint64_t, 2> protection{2, 1};
  auto staged = core.stage(7, first_manifest, protection);
  expect(static_cast<bool>(staged), "valid immutable generation stages");
  if (!staged) {
    return;
  }
  expect(!core.visible(7) && !core.extent_reachable(first_extent.key) &&
             !core.manifest_root_reachable(first_manifest.root),
         "staged extents and roots have no namespace reachability");
  const auto invisible_read = core.read(7, 0, 4);
  expect(!invisible_read && invisible_read.error().code ==
                                publication::PublicationErrc::no_visible_generation,
         "uncommitted bytes cannot be read through an inode");

  auto authority = core.acquire_write(7);
  expect(static_cast<bool>(authority), "write authority is acquired");
  expect(static_cast<bool>(core.record_receipt(staged.value().id, 1)),
         "one durable receipt records");
  const auto before_incomplete = core.canonical_bytes();
  auto incomplete = core.publish(staged.value().id, 0, authority.value());
  expect(!incomplete && incomplete.error().code ==
                            publication::PublicationErrc::incomplete_protection &&
             incomplete.error().details == std::vector<std::uint64_t>{2},
         "publication reports every missing protection domain");
  expect(core.canonical_bytes() == before_incomplete && !core.visible(7),
         "a rejected publication has no partial state mutation");

  auto second_receipt = core.record_receipt(staged.value().id, 2);
  auto duplicate_receipt = core.record_receipt(staged.value().id, 2);
  expect(second_receipt && second_receipt.value() && duplicate_receipt &&
             !duplicate_receipt.value(),
         "durable receipt retries are idempotent");
  auto published = core.publish(staged.value().id, 0, authority.value());
  expect(published && published.value().data_generation == 1 &&
             published.value().published_at_sequence == 1,
         "the complete receipted generation publishes once");
  const auto read = core.read(7, 0, 4);
  expect(read && read.value() == bytes(4, 'A'),
         "published manifest resolves exactly its immutable bytes");
  expect(core.extent_reachable(first_extent.key) &&
             core.manifest_root_reachable(first_manifest.root) &&
             !core.stage_state(staged.value().id),
         "one atomic commit makes only the complete generation reachable");

  const auto orphan_extent = extent(2, 42, 52, bytes(4, 'B'));
  expect(static_cast<bool>(core.register_extent(orphan_extent)),
         "orphan candidate extent registers outside the namespace");
  const auto orphan_manifest = manifest(72, 4, {leaf(orphan_extent, 0)});
  auto orphan = core.stage(7, orphan_manifest, protection);
  expect(static_cast<bool>(orphan), "orphan generation stages");
  if (orphan) {
    expect(static_cast<bool>(core.record_receipt(orphan.value().id, 1)) &&
               static_cast<bool>(core.record_receipt(orphan.value().id, 2)),
           "orphan may become fully durable without becoming reachable");
    expect(!core.extent_reachable(orphan_extent.key) &&
               !core.manifest_root_reachable(orphan_manifest.root),
           "even a fully receipted stage is invisible before root commit");
    expect(static_cast<bool>(core.discard_stage(orphan.value().id)),
           "uncommitted orphan discards cleanly");
    expect(!core.extent_reachable(orphan_extent.key) &&
               !core.manifest_root_reachable(orphan_manifest.root),
           "discarded extent and root remain unreachable");
  }

  auto root_alias = manifest(71, 4, {leaf(orphan_extent, 0)});
  const auto root_conflict = core.stage(7, root_alias, protection);
  expect(!root_conflict && root_conflict.error().code ==
                               publication::PublicationErrc::immutable_conflict,
         "a manifest root cannot be rebound to different leaves");
}

void every_interruption_cut_exposes_only_one_whole_generation() {
  const auto old_extent = extent(11, 1, 31, bytes(4, 'O'));
  const auto old_tail = extent(13, 1, 33, bytes(4, 'o'));
  const auto new_extent = extent(12, 2, 32, bytes(4, 'N'));
  const auto new_tail = extent(14, 2, 34, bytes(4, 'n'));
  const auto old_manifest =
      manifest(81, 8, {leaf(old_extent, 0), leaf(old_tail, 4)});
  const auto new_manifest =
      manifest(82, 8, {leaf(new_extent, 0), leaf(new_tail, 4)});
  const publication::Bytes old_bytes{'O', 'O', 'O', 'O', 'o', 'o', 'o', 'o'};
  const publication::Bytes new_bytes{'N', 'N', 'N', 'N', 'n', 'n', 'n', 'n'};
  const std::array<std::uint64_t, 2> protection{11, 12};

  // Each cut is a possible process interruption between two state-machine
  // events. Replaying only that durable prefix must expose none, old, or new.
  for (std::size_t cut = 1; cut <= 9; ++cut) {
    auto core = new_core();
    expect(static_cast<bool>(core.register_extent(old_extent)) &&
               static_cast<bool>(core.register_extent(old_tail)) &&
               static_cast<bool>(core.register_extent(new_extent)) &&
               static_cast<bool>(core.register_extent(new_tail)),
           "interruption fixture extents register");
    publication::WriteAuthority writer{};
    if (cut >= 1) {
      expect(static_cast<bool>(core.stage(99, old_manifest, protection)),
             "old generation stage event replays");
    }
    if (cut >= 2) {
      expect(static_cast<bool>(core.record_receipt(1, 11)),
             "old first receipt event replays");
    }
    if (cut >= 3) {
      auto acquired = core.acquire_write(99);
      expect(static_cast<bool>(acquired), "write acquisition event replays");
      if (acquired) {
        writer = acquired.value();
      }
    }
    if (cut >= 4) {
      expect(static_cast<bool>(core.record_receipt(1, 12)),
             "old final receipt event replays");
    }
    if (cut >= 5) {
      expect(static_cast<bool>(core.publish(1, 0, writer)),
             "old root commit event replays");
    }
    if (cut >= 6) {
      expect(static_cast<bool>(core.stage(99, new_manifest, protection)),
             "new generation stage event replays");
    }
    if (cut >= 7) {
      expect(static_cast<bool>(core.record_receipt(2, 11)),
             "new first receipt event replays");
    }
    if (cut >= 8) {
      expect(static_cast<bool>(core.record_receipt(2, 12)),
             "new final receipt event replays");
    }
    if (cut >= 9) {
      expect(static_cast<bool>(core.publish(2, 1, writer)),
             "new root commit event replays");
    }

    const auto visible = core.visible(99);
    if (cut < 5) {
      expect(!visible, "pre-commit interruption exposes no generation");
      expect(!core.extent_reachable(old_extent.key),
             "pre-commit old extent is unreachable");
    } else if (cut < 9) {
      const auto read = core.read(99, 0, 8);
      expect(visible && visible->data_generation == 1 && read &&
                 read.value() == old_bytes,
             "mid-construction interruption exposes the whole old generation");
      expect(!core.extent_reachable(new_extent.key) &&
                 !core.extent_reachable(new_tail.key) &&
                 !core.manifest_root_reachable(new_manifest.root),
             "new staged generation is unreachable at every pre-commit cut");
    } else {
      const auto read = core.read(99, 0, 8);
      expect(visible && visible->data_generation == 2 && read &&
                 read.value() == new_bytes,
             "post-commit history exposes the whole new generation");
      const auto retained = core.generation(99, 1);
      expect(retained && retained->manifest.root == old_manifest.root,
             "atomic replacement retains an internally whole old generation");
    }
  }
}

void empty_and_sparse_generations_are_complete_manifests() {
  auto core = new_core();
  const std::array<std::uint64_t, 1> protection{4};
  const auto empty_manifest = manifest(83, 0, {});
  auto empty = core.stage(44, empty_manifest, protection);
  auto writer = core.acquire_write(44);
  expect(empty && writer &&
             static_cast<bool>(core.record_receipt(empty.value().id, 4)) &&
             static_cast<bool>(core.publish(empty.value().id, 0,
                                            writer.value())),
         "a protected zero-length manifest publishes as a whole generation");
  const auto empty_read = core.read(44, 0, 100);
  expect(empty_read && empty_read.value().empty(),
         "zero-length generation exposes no stale bytes");

  const auto sparse_extent = extent(13, 3, 33, bytes(2, 'S'));
  expect(static_cast<bool>(core.register_extent(sparse_extent)),
         "sparse generation extent registers");
  const auto sparse_manifest =
      manifest(84, 5, {leaf(sparse_extent, 2)});
  auto sparse = core.stage(44, sparse_manifest, protection);
  expect(sparse &&
             static_cast<bool>(core.record_receipt(sparse.value().id, 4)) &&
             static_cast<bool>(core.publish(sparse.value().id, 1,
                                            writer.value())),
         "a sparse manifest atomically replaces the empty root");
  const auto sparse_read = core.read(44, 0, 20);
  expect(sparse_read &&
             sparse_read.value() == publication::Bytes({0, 0, 'S', 'S', 0}),
         "sparse holes read as zero and the read is clamped at logical EOF");

  auto unknown_leaf = leaf(sparse_extent, 0);
  unknown_leaf.extent.object_generation = 999;
  const auto before_invalid = core.canonical_bytes();
  const auto invalid =
      core.stage(44, manifest(85, 2, {unknown_leaf}), protection);
  expect(!invalid && invalid.error().code ==
                         publication::PublicationErrc::unknown_extent &&
             core.canonical_bytes() == before_invalid,
         "a manifest cannot make an unknown extent reachable");

  const std::array<std::uint64_t, 2> invalid_domains{4, 0};
  const auto invalid_protection =
      core.stage(44, manifest(86, 2, {leaf(sparse_extent, 0)}),
                 invalid_domains);
  expect(!invalid_protection && invalid_protection.error().code ==
                                    publication::PublicationErrc::
                                        invalid_protection_domain,
         "zero is never accepted as a protection domain");
}

class ReferenceEncoder {
 public:
  void raw(std::span<const publication::Byte> bytes) {
    bytes_.insert(bytes_.end(), bytes.begin(), bytes.end());
  }
  void u16(std::uint16_t value) {
    bytes_.push_back(static_cast<publication::Byte>(value >> 8U));
    bytes_.push_back(static_cast<publication::Byte>(value));
  }
  void u64(std::uint64_t value) {
    for (unsigned shift = 64; shift != 0; shift -= 8) {
      bytes_.push_back(static_cast<publication::Byte>(value >> (shift - 8)));
    }
  }
  void length(std::size_t value) { u64(value); }
  void bytes(std::span<const publication::Byte> value) {
    length(value.size());
    raw(value);
  }
  void values(const std::set<std::uint64_t>& values) {
    length(values.size());
    for (const auto value : values) {
      u64(value);
    }
  }
  publication::Bytes finish() { return std::move(bytes_); }

 private:
  publication::Bytes bytes_;
};

struct ReferenceStage {
  std::uint64_t inode{};
  publication::Bytes manifest;
  std::set<std::uint64_t> required;
  std::set<std::uint64_t> receipts;
};

struct ReferenceGeneration {
  publication::Bytes manifest;
  std::uint64_t sequence{};
};

struct PublicationReference {
  std::uint64_t cluster_epoch{1};
  std::uint64_t term{1};
  std::uint64_t sequence{};
  std::uint64_t next_stage{1};
  std::map<std::uint64_t, std::uint64_t> write_epochs;
  std::map<std::uint64_t, ReferenceStage> staging;
  std::map<std::uint64_t,
           std::map<std::uint64_t, ReferenceGeneration>> generations;

  publication::Bytes canonical() const {
    ReferenceEncoder encoder;
    constexpr std::array<publication::Byte, 4> magic{'H', 'F', 'S', 'P'};
    encoder.raw(magic);
    encoder.u16(1);
    encoder.u64(cluster_epoch);
    encoder.u64(term);
    encoder.u64(1);
    encoder.u64(sequence);
    encoder.u64(next_stage);
    encoder.u64(1);
    encoder.u64(1);
    encoder.u64(1);
    encoder.length(write_epochs.size());
    for (const auto& [inode, epoch] : write_epochs) {
      encoder.u64(inode);
      encoder.u64(epoch);
    }
    encoder.length(staging.size());
    for (const auto& [stage, value] : staging) {
      encoder.u64(stage);
      encoder.u64(value.inode);
      encoder.bytes(value.manifest);
      encoder.values(value.required);
      encoder.values(value.receipts);
    }
    encoder.length(generations.size());
    for (const auto& [inode, versions] : generations) {
      encoder.u64(inode);
      encoder.length(versions.size());
      for (const auto& [generation, value] : versions) {
        encoder.u64(generation);
        encoder.bytes(value.manifest);
        encoder.u64(value.sequence);
      }
    }
    for (int unused_collection = 0; unused_collection != 5;
         ++unused_collection) {
      encoder.length(0);
    }
    return encoder.finish();
  }

  std::uint64_t stage(std::uint64_t inode, publication::Bytes manifest_bytes,
                      std::set<std::uint64_t> required) {
    const auto stage_id = next_stage++;
    staging.emplace(stage_id,
                    ReferenceStage{inode, std::move(manifest_bytes),
                                   std::move(required), {}});
    return stage_id;
  }

  void receipt(std::uint64_t stage_id, std::uint64_t domain) {
    staging.at(stage_id).receipts.insert(domain);
  }

  publication::WriteAuthority acquire(std::uint64_t inode) {
    const auto write_epoch = ++write_epochs[inode];
    return {cluster_epoch, term, inode, write_epoch};
  }

  void publish(std::uint64_t stage_id, std::uint64_t generation) {
    auto stage_value = std::move(staging.at(stage_id));
    staging.erase(stage_id);
    ++sequence;
    generations[stage_value.inode].emplace(
        generation,
        ReferenceGeneration{std::move(stage_value.manifest), sequence});
  }
};

void implementation_trace_matches_publication_reference_model() {
  auto core = new_core();
  PublicationReference reference;
  const auto first_extent = extent(21, 7, 41, bytes(3, 'a'));
  const auto second_extent = extent(22, 8, 42, bytes(3, 'b'));
  expect(static_cast<bool>(core.register_extent(first_extent)) &&
             static_cast<bool>(core.register_extent(second_extent)),
         "reference trace objects register");
  expect(core.canonical_bytes() == reference.canonical(),
         "catalog-only work is absent from reference publication state");

  const auto first_manifest = manifest(91, 3, {leaf(first_extent, 0)});
  const auto second_manifest = manifest(92, 3, {leaf(second_extent, 0)});
  const std::array<std::uint64_t, 2> domains{12, 11};
  auto first = core.stage(5, first_manifest, domains);
  const auto reference_first = reference.stage(
      5, publication::encode_manifest(first_manifest), {11, 12});
  expect(first && first.value().id == reference_first &&
             core.canonical_bytes() == reference.canonical(),
         "stage trace is byte-identical to the independent Rust model encoding");

  expect(static_cast<bool>(core.record_receipt(reference_first, 12)),
         "reference first receipt records");
  reference.receipt(reference_first, 12);
  expect(core.canonical_bytes() == reference.canonical(),
         "partial receipt trace agrees byte-for-byte with the reference");

  auto writer = core.acquire_write(5);
  const auto reference_writer = reference.acquire(5);
  expect(writer && writer.value() == reference_writer &&
             core.canonical_bytes() == reference.canonical(),
         "write fencing trace agrees byte-for-byte with the reference");

  const auto before_failed_publish = reference.canonical();
  expect(!core.publish(reference_first, 0, writer.value()) &&
             core.canonical_bytes() == before_failed_publish,
         "reference and implementation both make failed publish atomic");

  expect(static_cast<bool>(core.record_receipt(reference_first, 11)),
         "reference final receipt records");
  reference.receipt(reference_first, 11);
  expect(core.canonical_bytes() == reference.canonical(),
         "full receipt trace agrees byte-for-byte with the reference");
  expect(static_cast<bool>(core.publish(reference_first, 0, writer.value())),
         "reference first publication succeeds");
  reference.publish(reference_first, 1);
  expect(core.canonical_bytes() == reference.canonical(),
         "first atomic root publication agrees byte-for-byte with the reference");

  auto second = core.stage(5, second_manifest, domains);
  const auto reference_second = reference.stage(
      5, publication::encode_manifest(second_manifest), {11, 12});
  expect(second && second.value().id == reference_second,
         "reference second stage ids agree");
  expect(static_cast<bool>(core.record_receipt(reference_second, 11)) &&
             static_cast<bool>(core.record_receipt(reference_second, 12)),
         "reference second receipts record");
  reference.receipt(reference_second, 11);
  reference.receipt(reference_second, 12);
  expect(static_cast<bool>(core.publish(reference_second, 1, writer.value())),
         "reference second publication succeeds");
  reference.publish(reference_second, 2);
  expect(core.canonical_bytes() == reference.canonical(),
         "complete healthy history is byte-identical to the publication model");

  expect(static_cast<bool>(core.elect(2)), "implementation election advances");
  reference.term = 2;
  expect(core.canonical_bytes() == reference.canonical(),
         "term transition agrees with the publication model");
  expect(static_cast<bool>(core.recover(2)), "implementation recovery advances");
  reference.cluster_epoch = 2;
  expect(core.canonical_bytes() == reference.canonical(),
         "cluster epoch transition agrees with the publication model");
}

void stale_authority_and_generation_cas_do_not_mutate() {
  auto core = new_core();
  const auto object = extent(31, 1, 61, bytes(1, 'x'));
  expect(static_cast<bool>(core.register_extent(object)),
         "fencing object registers");
  const std::array<std::uint64_t, 1> protection{1};
  auto staged = core.stage(3, manifest(101, 1, {leaf(object, 0)}), protection);
  auto old_writer = core.acquire_write(3);
  auto new_writer = core.acquire_write(3);
  expect(staged && old_writer && new_writer &&
             static_cast<bool>(core.record_receipt(staged.value().id, 1)),
         "fencing fixture constructs");
  const auto before_stale = core.canonical_bytes();
  const auto stale = core.publish(staged.value().id, 0, old_writer.value());
  expect(!stale && stale.error().code ==
                       publication::PublicationErrc::stale_write_epoch &&
             core.canonical_bytes() == before_stale,
         "stale writer cannot mutate publication state");
  expect(static_cast<bool>(core.publish(staged.value().id, 0,
                                        new_writer.value())),
         "current writer publishes fixture");

  const auto next_object = extent(32, 2, 62, bytes(1, 'y'));
  expect(static_cast<bool>(core.register_extent(next_object)),
         "CAS object registers");
  auto next = core.stage(3, manifest(102, 1, {leaf(next_object, 0)}), protection);
  expect(next && static_cast<bool>(core.record_receipt(next.value().id, 1)),
         "CAS stage fully protects");
  const auto before_conflict = core.canonical_bytes();
  const auto conflict = core.publish(next.value().id, 0, new_writer.value());
  expect(!conflict && conflict.error().code ==
                          publication::PublicationErrc::generation_conflict &&
             core.canonical_bytes() == before_conflict,
         "wrong expected generation leaves old root and stage unchanged");

  expect(static_cast<bool>(core.elect(2)), "term advances for fencing test");
  const auto before_term_stale = core.canonical_bytes();
  const auto term_stale = core.publish(next.value().id, 1, new_writer.value());
  expect(!term_stale && term_stale.error().code ==
                            publication::PublicationErrc::stale_term &&
             core.canonical_bytes() == before_term_stale,
         "old-term writer cannot publish a protected root");
}

}  // namespace

int main() {
  immutable_objects_and_receipts_gate_reachability();
  every_interruption_cut_exposes_only_one_whole_generation();
  empty_and_sparse_generations_are_complete_manifests();
  implementation_trace_matches_publication_reference_model();
  stale_authority_and_generation_cas_do_not_mutate();
  if (failures != 0) {
    std::cerr << failures << " publication core assertion(s) failed\n";
    return 1;
  }
  std::cout << "publication core contract passed\n";
  return 0;
}
