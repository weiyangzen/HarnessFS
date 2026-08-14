#include <harnessfs/restore/restore.hpp>

#include <algorithm>
#include <array>
#include <cstdint>
#include <map>
#include <optional>
#include <stdexcept>
#include <string>
#include <string_view>
#include <utility>
#include <vector>

namespace restore = harnessfs::restore;
namespace chain = harnessfs::backup::chain;
namespace exporter = harnessfs::backup::exporter;
namespace inventory = harnessfs::backup::inventory;
namespace sink = harnessfs::backup::sink;

namespace {

#define REQUIRE(condition)                                                     \
  do {                                                                         \
    if (!(condition)) {                                                        \
      throw std::runtime_error(std::string("requirement failed: ") +          \
                               #condition + " at line " +                     \
                               std::to_string(__LINE__));                       \
    }                                                                          \
  } while (false)

inventory::Bytes bytes(std::string_view text) {
  return {text.begin(), text.end()};
}

template <class T>
T filled(std::uint8_t seed) {
  T result{};
  for (std::size_t index = 0; index != result.size(); ++index) {
    result[index] = static_cast<std::uint8_t>(seed + index * 7U);
  }
  return result;
}

class Crypto final : public exporter::RootSigner,
                     public exporter::RootVerifier {
 public:
  explicit Crypto(std::uint8_t key = 0x6d) : key_(key) {}

  std::string_view signer_id() const noexcept override {
    return "community-backup-trust-v1";
  }
  exporter::Result<inventory::Bytes> sign(
      std::span<const std::uint8_t> canonical) const override {
    inventory::Bytes input{key_};
    input.insert(input.end(), canonical.begin(), canonical.end());
    const auto digest = inventory::digest(input);
    return exporter::Result<inventory::Bytes>::success(
        {digest.begin(), digest.end()});
  }
  bool verify(std::string_view signer,
              std::span<const std::uint8_t> canonical,
              std::span<const std::uint8_t> signature) const noexcept override {
    auto expected = sign(canonical);
    return signer == signer_id() && expected &&
           signature.size() == expected.value().size() &&
           std::equal(expected.value().begin(), expected.value().end(),
                      signature.begin());
  }

 private:
  std::uint8_t key_;
};

class Repository final : public sink::Protocol {
 public:
  sink::Result<sink::RepositoryStatus> status() const override {
    if (unavailable) {
      return sink::Result<sink::RepositoryStatus>::failure(
          sink::Errc::unavailable);
    }
    return sink::Result<sink::RepositoryStatus>::success(
        {head, objects.size(), manifests.size()});
  }
  sink::Result<std::optional<inventory::Bytes>> get_object(
      const inventory::Digest256& digest) const override {
    if (unavailable) {
      return sink::Result<std::optional<inventory::Bytes>>::failure(
          sink::Errc::unavailable);
    }
    const auto found = objects.find(digest);
    return sink::Result<std::optional<inventory::Bytes>>::success(
        found == objects.end() ? std::optional<inventory::Bytes>{}
                               : std::optional<inventory::Bytes>{found->second});
  }
  sink::Result<std::optional<inventory::Bytes>> get_manifest(
      const inventory::Digest256& digest) const override {
    if (unavailable) {
      return sink::Result<std::optional<inventory::Bytes>>::failure(
          sink::Errc::unavailable);
    }
    const auto found = manifests.find(digest);
    return sink::Result<std::optional<inventory::Bytes>>::success(
        found == manifests.end()
            ? std::optional<inventory::Bytes>{}
            : std::optional<inventory::Bytes>{found->second});
  }
  sink::Result<std::vector<inventory::Digest256>> list_objects()
      const override {
    if (unavailable) {
      return sink::Result<std::vector<inventory::Digest256>>::failure(
          sink::Errc::unavailable);
    }
    std::vector<inventory::Digest256> result;
    for (const auto& [digest, ignored] : objects) {
      (void)ignored;
      result.push_back(digest);
    }
    return sink::Result<std::vector<inventory::Digest256>>::success(
        std::move(result));
  }
  sink::Result<std::vector<inventory::Digest256>> list_manifests()
      const override {
    if (unavailable) {
      return sink::Result<std::vector<inventory::Digest256>>::failure(
          sink::Errc::unavailable);
    }
    std::vector<inventory::Digest256> result;
    for (const auto& [digest, ignored] : manifests) {
      (void)ignored;
      result.push_back(digest);
    }
    return sink::Result<std::vector<inventory::Digest256>>::success(
        std::move(result));
  }
  sink::Result<sink::PutReceipt> put_object(
      const inventory::Digest256& digest,
      std::span<const std::uint8_t> value) override {
    if (inventory::digest(value) != digest) {
      return sink::Result<sink::PutReceipt>::failure(
          sink::Errc::object_digest);
    }
    const auto [found, inserted] = objects.emplace(
        digest, inventory::Bytes(value.begin(), value.end()));
    if (!inserted && found->second != inventory::Bytes(value.begin(), value.end())) {
      return sink::Result<sink::PutReceipt>::failure(
          sink::Errc::immutable_conflict);
    }
    return sink::Result<sink::PutReceipt>::success({digest, inserted});
  }
  sink::Result<sink::CommitReceipt> commit(
      const inventory::Digest256& digest,
      std::span<const std::uint8_t> value) override {
    if (inventory::digest(value) != digest) {
      return sink::Result<sink::CommitReceipt>::failure(
          sink::Errc::object_digest);
    }
    auto decoded = chain::decode(value);
    if (!decoded) {
      return sink::Result<sink::CommitReceipt>::failure(
          sink::Errc::malformed_manifest);
    }
    const auto [found, inserted] = manifests.emplace(
        digest, inventory::Bytes(value.begin(), value.end()));
    if (!inserted && found->second != inventory::Bytes(value.begin(), value.end())) {
      return sink::Result<sink::CommitReceipt>::failure(
          sink::Errc::immutable_conflict);
    }
    head = digest;
    return sink::Result<sink::CommitReceipt>::success(
        {digest, decoded.value().ordinal, inserted});
  }

  void add_object(const inventory::Digest256& digest,
                  const inventory::Bytes& value) {
    REQUIRE(put_object(digest, value));
  }
  void add_manifest(const inventory::Digest256& digest,
                    const inventory::Bytes& value) {
    REQUIRE(commit(digest, value));
  }

  std::map<inventory::Digest256, inventory::Bytes> objects;
  std::map<inventory::Digest256, inventory::Bytes> manifests;
  std::optional<inventory::Digest256> head;
  bool unavailable{};
};

inventory::BoundState state(const inventory::Uuid& cluster,
                            std::uint64_t sequence) {
  inventory::BoundState result;
  result.cluster_uuid = cluster;
  result.boundary = {sequence, sequence, 7, 11, 0, 0};
  result.format_features = {"manifest.v1", "raft.v1"};
  result.policy_catalog = bytes("policy-sequence-" + std::to_string(sequence));
  result.identities = bytes("identities-sequence-" + std::to_string(sequence));
  return result;
}

struct Material {
  inventory::Entry entry;
  inventory::Bytes payload;
};

Material material(inventory::ObjectKind kind, std::uint8_t id_seed,
                  std::uint64_t generation, std::uint64_t extent,
                  std::string_view payload) {
  const auto value = bytes(payload);
  return {{{kind, filled<inventory::Digest256>(id_seed), generation, extent},
           inventory::digest(value), value.size()},
          value};
}

struct Node {
  chain::Snapshot snapshot;
  chain::Manifest manifest;
  inventory::Digest256 manifest_digest{};
};

class Fixture {
 public:
  Fixture() : source_cluster(filled<inventory::Uuid>(0x31)) {
    const auto stable_manifest =
        material(inventory::ObjectKind::manifest_block, 0x41, 1, 0,
                 "manifest-root-one");
    const auto stable_content =
        material(inventory::ObjectKind::content, 0x51, 1, 0,
                 "content-root-one");
    base = add(
        10, nullptr,
        {material(inventory::ObjectKind::metadata_checkpoint, 0x10, 10, 7,
                  "checkpoint-ten"),
         material(inventory::ObjectKind::namespace_metadata, 0x20, 10, 0,
                  "namespace-ten"),
         stable_manifest, stable_content});
    const auto second_content =
        material(inventory::ObjectKind::content, 0x52, 2, 0,
                 "content-root-two");
    middle = add(
        20, &base,
        {material(inventory::ObjectKind::metadata_checkpoint, 0x11, 20, 7,
                  "checkpoint-twenty"),
         material(inventory::ObjectKind::namespace_metadata, 0x21, 20, 0,
                  "namespace-twenty"),
         stable_manifest, stable_content, second_content});
    newest = add(
        30, &middle,
        {material(inventory::ObjectKind::metadata_checkpoint, 0x12, 30, 7,
                  "checkpoint-thirty"),
         material(inventory::ObjectKind::namespace_metadata, 0x22, 30, 0,
                  "namespace-thirty"),
         stable_manifest, stable_content, second_content,
         material(inventory::ObjectKind::content, 0x53, 3, 0,
                  "content-root-three")});
  }

  Node add(std::uint64_t sequence, const Node* parent,
           std::vector<Material> materials) {
    inventory::Inventory document;
    document.state = state(source_cluster, sequence);
    if (parent) document.parent_root = parent->snapshot.root_digest;
    for (const auto& item : materials) {
      repository.add_object(item.entry.content_digest, item.payload);
      document.entries.push_back(item.entry);
    }
    std::sort(document.entries.begin(), document.entries.end());
    const auto inventory_bytes = inventory::encode_inventory(document);
    REQUIRE(inventory_bytes);
    const auto inventory_digest = inventory::digest(inventory_bytes.value());
    repository.add_object(inventory_digest, inventory_bytes.value());

    inventory::BackupRoot root;
    root.state = document.state;
    root.parent_root = document.parent_root;
    root.inventory_digest = inventory_digest;
    root.signature.signer_id = std::string(crypto.signer_id());
    const auto signing = inventory::root_signing_bytes(root);
    REQUIRE(signing);
    root.signature.bytes = crypto.sign(signing.value()).value();
    const auto root_bytes = inventory::encode_root(root);
    REQUIRE(root_bytes);
    const auto root_digest = inventory::digest(root_bytes.value());
    repository.add_object(root_digest, root_bytes.value());

    Node result;
    result.snapshot = {root_digest, root, document};
    auto manifest = parent
                        ? chain::make_incremental(parent->manifest,
                                                  parent->snapshot,
                                                  result.snapshot, crypto)
                        : chain::make_full(result.snapshot, crypto);
    REQUIRE(manifest);
    result.manifest = std::move(manifest).value();
    const auto manifest_bytes = chain::encode(result.manifest);
    REQUIRE(manifest_bytes);
    result.manifest_digest = chain::digest(manifest_bytes.value());
    repository.add_manifest(result.manifest_digest, manifest_bytes.value());
    return result;
  }

  Repository repository;
  Crypto crypto;
  inventory::Uuid source_cluster;
  Node base;
  Node middle;
  Node newest;
};

restore::RecoveryTiming timing() {
  return {1'000'000, 1'003'600, 1'003'900, 1'004'500, 86'400};
}

restore::BootstrapRequest request(std::uint8_t seed = 0x91) {
  return {filled<inventory::Digest256>(seed),
          filled<inventory::Digest256>(static_cast<std::uint8_t>(seed + 1)),
          timing(), false, std::nullopt};
}

restore::Cluster source(const Fixture& fixture, std::uint32_t topology = 3) {
  auto result = restore::Cluster::make_active(
      fixture.source_cluster, 41, filled<inventory::Digest256>(0xa1),
      filled<inventory::Digest256>(0xb1), topology);
  REQUIRE(result);
  return std::move(result).value();
}

restore::Cluster empty(std::uint32_t topology) {
  auto result = restore::Cluster::make_empty(topology);
  REQUIRE(result);
  return std::move(result).value();
}

void newest_chain_restores_every_community_topology() {
  constexpr std::array kinds{
      restore::MutationKind::namespace_update,
      restore::MutationKind::content_write,
      restore::MutationKind::repair,
      restore::MutationKind::deletion,
      restore::MutationKind::publication};
  for (std::uint32_t topology = 2; topology <= 4; ++topology) {
    Fixture fixture;
    auto old_cluster = source(fixture, topology);
    auto replacement = empty(topology);
    const auto old_credential = old_cluster.current_credential();
    REQUIRE(old_credential);
    const auto before = old_cluster.authorize_and_apply(
        {old_credential.value(), filled<inventory::Digest256>(0xc0),
         restore::MutationKind::publication});
    REQUIRE(before && before.value().changed);

    restore::Engine engine;
    auto restored = engine.bootstrap(fixture.repository, fixture.crypto,
                                     request(), old_cluster, replacement);
    REQUIRE(restored);
    REQUIRE(restored.value().changed);
    REQUIRE(restored.value().selection.manifest_digest ==
            fixture.newest.manifest_digest);
    REQUIRE(restored.value().selection.chain_length == 3);
    REQUIRE(restored.value().selection.state.boundary.namespace_sequence == 30);
    REQUIRE(restored.value().topology_nodes == topology);
    REQUIRE(restored.value().objectives.metadata_rpo_seconds == 3'600);
    REQUIRE(restored.value().objectives.restore_rto_seconds == 600);
    REQUIRE(restored.value().objectives.rpo_target_met);
    REQUIRE(old_cluster.status().phase == restore::Phase::fenced);
    REQUIRE(replacement.status().phase == restore::Phase::serving);
    REQUIRE(replacement.status().configuration_epoch == 42);
    REQUIRE(replacement.status().cluster_uuid != fixture.source_cluster);
    REQUIRE(replacement.status().credential_key_id !=
            old_credential.value().credential_key_id);
    REQUIRE(replacement.restored_state() &&
            *replacement.restored_state() == fixture.newest.snapshot.root.state);
    REQUIRE(replacement.restored_entries() ==
            fixture.newest.snapshot.inventory.entries);
    REQUIRE(replacement.status().imported_objects ==
            fixture.newest.snapshot.inventory.entries.size());

    const auto delayed = restore::MutationRequest{
        old_credential.value(), filled<inventory::Digest256>(0xc1),
        restore::MutationKind::content_write};
    REQUIRE(!old_cluster.authorize_and_apply(delayed));
    REQUIRE(!replacement.authorize_and_apply(delayed));
    REQUIRE(old_cluster.status().committed_mutations == 1);
    REQUIRE(replacement.status().committed_mutations == 0);

    const auto fresh = replacement.current_credential();
    REQUIRE(fresh);
    for (std::size_t index = 0; index != kinds.size(); ++index) {
      auto operation = filled<inventory::Digest256>(
          static_cast<std::uint8_t>(0xd0 + index));
      auto applied = replacement.authorize_and_apply(
          {fresh.value(), operation, kinds[index]});
      REQUIRE(applied && applied.value().changed);
      auto retry = replacement.authorize_and_apply(
          {fresh.value(), operation, kinds[index]});
      REQUIRE(retry && !retry.value().changed);
    }
    REQUIRE(replacement.status().committed_mutations == kinds.size());
    REQUIRE(!old_cluster.authorize_and_apply(
        {fresh.value(), filled<inventory::Digest256>(0xe0),
         restore::MutationKind::publication}));
    REQUIRE(old_cluster.status().committed_mutations == 1);
  }
}

void corrupt_incomplete_and_ambiguous_chains_fail_closed() {
  {
    Fixture fixture;
    fixture.repository.objects.erase(
        fixture.base.snapshot.inventory.entries.front().content_digest);
    auto old_cluster = source(fixture);
    auto replacement = empty(3);
    restore::Engine engine;
    const auto result = engine.bootstrap(fixture.repository, fixture.crypto,
                                         request(), old_cluster, replacement);
    REQUIRE(!result && result.error().code == restore::Errc::no_valid_chain);
    REQUIRE(old_cluster.status().phase == restore::Phase::serving);
    REQUIRE(replacement.status().phase == restore::Phase::empty);
  }
  {
    Fixture fixture;
    auto& corrupt =
        fixture.repository.manifests.at(fixture.newest.manifest_digest);
    corrupt.front() ^= 0x80U;
    const auto selected = restore::select_newest_valid(
        fixture.repository, fixture.crypto, fixture.source_cluster);
    REQUIRE(selected);
    REQUIRE(selected.value().manifest_digest == fixture.middle.manifest_digest);
    REQUIRE(selected.value().state.boundary.namespace_sequence == 20);
    REQUIRE(selected.value().invalid_candidates >= 1);
  }
  {
    Fixture fixture;
    const auto newest_content =
        fixture.newest.snapshot.inventory.entries.back().content_digest;
    fixture.repository.objects.at(newest_content).front() ^= 1U;
    const auto selected = restore::select_newest_valid(
        fixture.repository, fixture.crypto, fixture.source_cluster);
    REQUIRE(selected && selected.value().manifest_digest ==
                            fixture.middle.manifest_digest);
  }
  {
    Fixture fixture;
    Crypto untrusted(0x44);
    auto old_cluster = source(fixture);
    auto replacement = empty(3);
    restore::Engine engine;
    const auto result = engine.bootstrap(fixture.repository, untrusted,
                                         request(), old_cluster, replacement);
    REQUIRE(!result && result.error().code == restore::Errc::no_valid_chain);
    REQUIRE(old_cluster.status().phase == restore::Phase::serving);
    REQUIRE(replacement.status().phase == restore::Phase::empty);
  }
  {
    Fixture fixture;
    fixture.add(
        30, nullptr,
        {material(inventory::ObjectKind::metadata_checkpoint, 0x61, 30, 7,
                  "alternate-checkpoint"),
         material(inventory::ObjectKind::namespace_metadata, 0x62, 30, 0,
                  "alternate-namespace"),
         material(inventory::ObjectKind::content, 0x63, 1, 0,
                  "alternate-content")});
    const auto selected = restore::select_newest_valid(
        fixture.repository, fixture.crypto, fixture.source_cluster);
    REQUIRE(!selected &&
            selected.error().code == restore::Errc::ambiguous_chain);
  }
}

void fencing_and_import_interruptions_resume_idempotently() {
  {
    Fixture fixture;
    auto old_cluster = source(fixture);
    auto replacement = empty(4);
    restore::Engine engine;
    auto interrupted_request = request();
    interrupted_request.interrupt_after_source_fence = true;
    const auto interrupted = engine.bootstrap(
        fixture.repository, fixture.crypto, interrupted_request, old_cluster,
        replacement);
    REQUIRE(!interrupted &&
            interrupted.error().code == restore::Errc::interrupted);
    REQUIRE(old_cluster.status().phase == restore::Phase::fenced);
    REQUIRE(replacement.status().phase == restore::Phase::empty);

    auto resumed_request = interrupted_request;
    resumed_request.interrupt_after_source_fence = false;
    const auto resumed = engine.bootstrap(fixture.repository, fixture.crypto,
                                          resumed_request, old_cluster,
                                          replacement);
    REQUIRE(resumed && replacement.status().phase == restore::Phase::serving);
    const auto replacement_credential = replacement.current_credential();
    const auto replacement_key = replacement.status().fencing_key_id;
    const auto retried = engine.bootstrap(fixture.repository, fixture.crypto,
                                          resumed_request, old_cluster,
                                          replacement);
    REQUIRE(retried && !retried.value().changed);
    REQUIRE(replacement.current_credential().value() ==
            replacement_credential.value());
    REQUIRE(replacement.status().fencing_key_id == replacement_key);
  }
  {
    Fixture fixture;
    auto old_cluster = source(fixture);
    auto replacement = empty(2);
    restore::Engine engine;
    auto interrupted_request = request(0x81);
    interrupted_request.interrupt_after_imported_objects = 2;
    const auto interrupted = engine.bootstrap(
        fixture.repository, fixture.crypto, interrupted_request, old_cluster,
        replacement);
    REQUIRE(!interrupted &&
            interrupted.error().code == restore::Errc::interrupted);
    REQUIRE(old_cluster.status().phase == restore::Phase::fenced);
    REQUIRE(replacement.status().phase == restore::Phase::restoring);
    REQUIRE(replacement.status().imported_objects == 2);
    interrupted_request.interrupt_after_imported_objects.reset();
    const auto resumed = engine.bootstrap(fixture.repository, fixture.crypto,
                                          interrupted_request, old_cluster,
                                          replacement);
    REQUIRE(resumed && replacement.status().phase == restore::Phase::serving);
  }
  {
    Fixture fixture;
    auto old_cluster = source(fixture);
    auto replacement = empty(3);
    restore::Engine engine;
    auto first = request(0x71);
    first.interrupt_after_source_fence = true;
    REQUIRE(!engine.bootstrap(fixture.repository, fixture.crypto, first,
                              old_cluster, replacement));
    auto conflicting = request(0x72);
    const auto rejected = engine.bootstrap(fixture.repository, fixture.crypto,
                                           conflicting, old_cluster,
                                           replacement);
    REQUIRE(!rejected && rejected.error().code == restore::Errc::conflict);
    REQUIRE(old_cluster.status().phase == restore::Phase::fenced);
    REQUIRE(replacement.status().phase == restore::Phase::empty);
  }
}

void preflight_guards_preserve_the_live_source() {
  {
    Fixture fixture;
    auto old_cluster = source(fixture);
    auto nonempty = restore::Cluster::make_active(
        filled<inventory::Uuid>(0xf1), 3,
        filled<inventory::Digest256>(0xf2),
        filled<inventory::Digest256>(0xf3), 3);
    REQUIRE(nonempty);
    restore::Engine engine;
    const auto result = engine.bootstrap(
        fixture.repository, fixture.crypto, request(), old_cluster,
        nonempty.value());
    REQUIRE(!result && result.error().code == restore::Errc::target_not_empty);
    REQUIRE(old_cluster.status().phase == restore::Phase::serving);
  }
  {
    Fixture fixture;
    auto old_cluster = source(fixture);
    auto replacement = empty(3);
    auto missed = request();
    missed.timing.maximum_measured_schedule_gap_seconds = 86'401;
    restore::Engine engine;
    const auto result = engine.bootstrap(fixture.repository, fixture.crypto,
                                         missed, old_cluster, replacement);
    REQUIRE(!result && result.error().code == restore::Errc::rpo_exceeded);
    REQUIRE(old_cluster.status().phase == restore::Phase::serving);
    REQUIRE(replacement.status().phase == restore::Phase::empty);
  }
  {
    Fixture fixture;
    auto old_cluster = source(fixture);
    auto replacement = empty(3);
    fixture.repository.unavailable = true;
    restore::Engine engine;
    const auto result = engine.bootstrap(fixture.repository, fixture.crypto,
                                         request(), old_cluster, replacement);
    REQUIRE(!result && result.error().code == restore::Errc::repository_io);
    REQUIRE(old_cluster.status().phase == restore::Phase::serving);
    REQUIRE(replacement.status().phase == restore::Phase::empty);
  }
  REQUIRE(!restore::Cluster::make_empty(1));
  REQUIRE(!restore::Cluster::make_empty(5));
}

}  // namespace

int main() {
  newest_chain_restores_every_community_topology();
  corrupt_incomplete_and_ambiguous_chains_fail_closed();
  fencing_and_import_interruptions_resume_idempotently();
  preflight_guards_preserve_the_live_source();
  return 0;
}
