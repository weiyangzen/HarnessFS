#include <harnessfs/backup/sink/sink.hpp>

#include <algorithm>
#include <array>
#include <cstdint>
#include <exception>
#include <filesystem>
#include <fstream>
#include <iostream>
#include <map>
#include <optional>
#include <stdexcept>
#include <string>
#include <string_view>
#include <unistd.h>
#include <utility>
#include <vector>

namespace chain = harnessfs::backup::chain;
namespace exporter = harnessfs::backup::exporter;
namespace inventory = harnessfs::backup::inventory;
namespace sink = harnessfs::backup::sink;

namespace {

#define REQUIRE(condition)                                                     \
  do {                                                                         \
    if (!(condition)) {                                                        \
      throw std::runtime_error(std::string("requirement failed: ") +          \
                               #condition + " at line " +                    \
                               std::to_string(__LINE__));                       \
    }                                                                          \
  } while (false)

inventory::Bytes bytes(std::string_view text) {
  return {text.begin(), text.end()};
}

inventory::Digest256 identifier(std::uint8_t seed) {
  inventory::Digest256 result{};
  for (std::size_t index = 0; index != result.size(); ++index) {
    result[index] = static_cast<std::uint8_t>(seed + index * 13U);
  }
  return result;
}

inventory::Uuid cluster_id() {
  inventory::Uuid result{};
  for (std::size_t index = 0; index != result.size(); ++index) {
    result[index] = static_cast<std::uint8_t>(0x31U + index);
  }
  return result;
}

class Crypto final : public exporter::RootSigner,
                     public exporter::RootVerifier {
 public:
  Crypto(std::string id = "trusted-backup-key", std::uint8_t key = 0x6d) {
    std::array<inventory::Byte, 32> seed{};
    for (std::size_t i = 0; i != 32; ++i) seed[i] = static_cast<inventory::Byte>((key * 19U) ^ (i * 11U + 7U));
    signer_ = exporter::Ed25519RootSigner::from_seed(id, seed, 1).value();
    REQUIRE(verifier_.trust_signer(id, signer_->public_key(), 1));
  }
  std::string_view signer_id() const noexcept override { return signer_->signer_id(); }
  exporter::Result<inventory::Bytes> sign(std::span<const std::uint8_t> canonical) const override {
    return signer_->sign(canonical);
  }
  bool verify(std::string_view signer, std::span<const std::uint8_t> canonical,
              std::span<const std::uint8_t> signature) const noexcept override {
    return verifier_.verify(signer, canonical, signature);
  }

 private:
  std::unique_ptr<exporter::Ed25519RootSigner> signer_;
  exporter::Ed25519RootVerifier verifier_;
};

inventory::BoundState state(std::uint64_t sequence) {
  inventory::BoundState result;
  result.cluster_uuid = cluster_id();
  result.boundary = {sequence, sequence, 1, 4, 0, 0};
  result.format_features = {"manifest.v1", "raft.v1"};
  result.policy_catalog = bytes("rep3=/hot;raid6=/cold");
  result.identities = bytes("node:1=storage;uid:1000=builder");
  return result;
}

void require_export(bool condition) {
  if (!condition) throw std::runtime_error("fixture export failed");
}

struct RootFixture {
  inventory::Digest256 digest{};
  inventory::Inventory inventory;
};

class LocalRepository {
 public:
  LocalRepository() {
    const auto common = entry(inventory::ObjectKind::content, 0x70, 1, 0,
                              "deduplicated-content");
    const auto duplicate = entry(inventory::ObjectKind::content, 0x71, 1, 1,
                                 "deduplicated-content");
    base = root(10, std::nullopt,
                {entry(inventory::ObjectKind::metadata_checkpoint, 0x10, 10,
                       1, "checkpoint-10"),
                 entry(inventory::ObjectKind::namespace_metadata, 0x20, 10, 0,
                       "namespace-10"),
                 common, duplicate});
    child = root(20, base.digest,
                 {entry(inventory::ObjectKind::metadata_checkpoint, 0x11, 20,
                        1, "checkpoint-20"),
                  entry(inventory::ObjectKind::namespace_metadata, 0x21, 20, 0,
                        "namespace-20"),
                  entry(inventory::ObjectKind::manifest_block, 0x40, 2, 0,
                        "new-manifest"),
                  common, duplicate,
                  entry(inventory::ObjectKind::content, 0x72, 2, 0,
                        "new-content")});
  }

  chain::Snapshot snapshot(const RootFixture& root) const {
    auto loaded = chain::load_snapshot(source, root.digest, crypto);
    REQUIRE(loaded);
    return std::move(loaded).value();
  }

  exporter::MemoryObjectSink source;
  Crypto crypto;
  RootFixture base;
  RootFixture child;

 private:
  inventory::Entry entry(inventory::ObjectKind kind, std::uint8_t id_seed,
                         std::uint64_t generation, std::uint64_t extent,
                         std::string_view text) {
    const auto payload = bytes(text);
    const auto content = inventory::digest(payload);
    auto stored = source.put(content, payload);
    require_export(static_cast<bool>(stored));
    return {{kind, identifier(id_seed), generation, extent}, content,
            payload.size()};
  }

  RootFixture root(std::uint64_t sequence,
                   std::optional<inventory::Digest256> parent,
                   std::vector<inventory::Entry> entries) {
    std::sort(entries.begin(), entries.end());
    inventory::Inventory document;
    document.state = state(sequence);
    document.parent_root = parent;
    document.entries = std::move(entries);
    auto inventory_bytes = inventory::encode_inventory(document);
    require_export(static_cast<bool>(inventory_bytes));
    const auto inventory_digest = inventory::digest(inventory_bytes.value());
    require_export(static_cast<bool>(source.put(inventory_digest,
                                                inventory_bytes.value())));

    inventory::BackupRoot root_document;
    root_document.state = document.state;
    root_document.parent_root = parent;
    root_document.inventory_digest = inventory_digest;
    root_document.signature = {std::string(crypto.signer_id()), {1}};
    auto signing = inventory::root_signing_bytes(root_document);
    require_export(static_cast<bool>(signing));
    auto signature = crypto.sign(signing.value());
    require_export(static_cast<bool>(signature));
    root_document.signature.bytes = std::move(signature).value();
    auto root_bytes = inventory::encode_root(root_document);
    require_export(static_cast<bool>(root_bytes));
    const auto root_digest = inventory::digest(root_bytes.value());
    require_export(static_cast<bool>(source.put(root_digest,
                                                root_bytes.value())));
    require_export(static_cast<bool>(source.publish_root(root_digest, parent)));
    return {root_digest, std::move(document)};
  }
};

struct ChainFixture {
  ChainFixture() {
    base_snapshot = repository.snapshot(repository.base);
    child_snapshot = repository.snapshot(repository.child);
    auto made_full = chain::make_full(base_snapshot, repository.crypto);
    REQUIRE(made_full);
    full = std::move(made_full).value();
    auto made_incremental = chain::make_incremental(
        full, base_snapshot, child_snapshot, repository.crypto);
    REQUIRE(made_incremental);
    incremental = std::move(made_incremental).value();
    auto full_encoded = chain::encode(full);
    auto incremental_encoded = chain::encode(incremental);
    REQUIRE(full_encoded && incremental_encoded);
    full_bytes = std::move(full_encoded).value();
    incremental_bytes = std::move(incremental_encoded).value();
  }

  LocalRepository repository;
  chain::Snapshot base_snapshot;
  chain::Snapshot child_snapshot;
  chain::Manifest full;
  chain::Manifest incremental;
  inventory::Bytes full_bytes;
  inventory::Bytes incremental_bytes;
};

chain::Manifest resign(chain::Manifest manifest, const Crypto& signer) {
  manifest.signature.signer_id = std::string(signer.signer_id());
  manifest.signature.bytes.clear();
  auto canonical = chain::signing_bytes(manifest);
  REQUIRE(canonical);
  auto signature = signer.sign(canonical.value());
  REQUIRE(signature);
  manifest.signature.bytes = std::move(signature).value();
  return manifest;
}

inventory::Bytes encoded(const chain::Manifest& manifest) {
  auto result = chain::encode(manifest);
  REQUIRE(result);
  return std::move(result).value();
}

class LostReplyProtocol final : public sink::Protocol {
 public:
  enum class Operation { put, commit };
  LostReplyProtocol(sink::Protocol& target, Operation operation)
      : target_(target), operation_(operation) {}

  sink::Result<sink::RepositoryStatus> status() const override {
    return target_.status();
  }
  sink::Result<std::optional<inventory::Bytes>> get_object(
      const inventory::Digest256& digest) const override {
    return target_.get_object(digest);
  }
  sink::Result<std::optional<inventory::Bytes>> get_manifest(
      const inventory::Digest256& digest) const override {
    return target_.get_manifest(digest);
  }
  sink::Result<std::vector<inventory::Digest256>> list_objects()
      const override {
    return target_.list_objects();
  }
  sink::Result<std::vector<inventory::Digest256>> list_manifests()
      const override {
    return target_.list_manifests();
  }
  sink::Result<sink::PutReceipt> put_object(
      const inventory::Digest256& digest,
      std::span<const std::uint8_t> value) override {
    auto result = target_.put_object(digest, value);
    if (result && !failed_ && operation_ == Operation::put) {
      failed_ = true;
      return sink::Result<sink::PutReceipt>::failure(sink::Errc::lost_reply);
    }
    return result;
  }
  sink::Result<sink::CommitReceipt> commit(
      const inventory::Digest256& digest,
      std::span<const std::uint8_t> value) override {
    auto result = target_.commit(digest, value);
    if (result && !failed_ && operation_ == Operation::commit) {
      failed_ = true;
      return sink::Result<sink::CommitReceipt>::failure(
          sink::Errc::lost_reply);
    }
    return result;
  }

 private:
  sink::Protocol& target_;
  Operation operation_;
  bool failed_{};
};

void canonical_full_and_incremental_manifests() {
  ChainFixture fixture;
  REQUIRE(fixture.full.kind == chain::ManifestKind::full);
  REQUIRE(fixture.full.ordinal == 0 && !fixture.full.parent_manifest);
  REQUIRE(fixture.full.upserts == fixture.base_snapshot.inventory.entries);
  REQUIRE(fixture.incremental.kind == chain::ManifestKind::incremental);
  REQUIRE(fixture.incremental.ordinal == 1);
  REQUIRE(fixture.incremental.parent_manifest ==
          chain::digest(fixture.full_bytes));
  REQUIRE(!fixture.incremental.upserts.empty());
  REQUIRE(!fixture.incremental.removals.empty());
  auto decoded = chain::decode(fixture.incremental_bytes);
  REQUIRE(decoded && decoded.value() == fixture.incremental);

  auto unordered = fixture.incremental;
  std::swap(unordered.upserts.front(), unordered.upserts.back());
  REQUIRE(!chain::encode(unordered));
  auto empty = fixture.incremental;
  empty.upserts.clear();
  empty.removals.clear();
  REQUIRE(chain::validate(empty) == chain::Errc::empty_incremental);
}

void lost_replies_resume_and_every_root_reconstructs() {
  ChainFixture fixture;
  sink::MemorySink remote(fixture.repository.crypto);
  sink::Uploader uploader;

  LostReplyProtocol lost_put(remote, LostReplyProtocol::Operation::put);
  auto interrupted = uploader.upload(fixture.full_bytes,
                                     fixture.repository.source, lost_put);
  REQUIRE(!interrupted && interrupted.error().code == sink::Errc::lost_reply);
  REQUIRE(!remote.status().value().head);
  auto resumed = uploader.upload(fixture.full_bytes,
                                 fixture.repository.source, remote);
  REQUIRE(resumed && resumed.value().objects_resumed >= 1);
  REQUIRE(resumed.value().committed);

  LostReplyProtocol lost_commit(remote, LostReplyProtocol::Operation::commit);
  auto uncertain = uploader.upload(fixture.incremental_bytes,
                                   fixture.repository.source, lost_commit);
  REQUIRE(!uncertain && uncertain.error().code == sink::Errc::lost_reply);
  REQUIRE(remote.status().value().head ==
          chain::digest(fixture.incremental_bytes));
  auto idempotent = uploader.upload(fixture.incremental_bytes,
                                    fixture.repository.source, remote);
  REQUIRE(idempotent && !idempotent.value().committed);
  REQUIRE(idempotent.value().objects_resumed > 0);

  auto verified = sink::verify_repository(remote, fixture.repository.crypto);
  REQUIRE(verified);
  REQUIRE(verified.value().roots.size() == 2);
  REQUIRE(verified.value().roots[0].selected_root == fixture.repository.base.digest);
  REQUIRE(verified.value().roots[0].entries ==
          fixture.base_snapshot.inventory.entries);
  REQUIRE(verified.value().roots[1].selected_root == fixture.repository.child.digest);
  REQUIRE(verified.value().roots[1].entries ==
          fixture.child_snapshot.inventory.entries);
  REQUIRE(verified.value().deduplicated_references > 0);
  REQUIRE(verified.value().unique_objects <
          verified.value().object_references);
}

void object_integrity_completeness_and_deduplication() {
  ChainFixture fixture;
  sink::MemorySink remote(fixture.repository.crypto);
  const auto payload = bytes("one-address");
  const auto address = inventory::digest(payload);
  auto first = remote.put_object(address, payload);
  auto second = remote.put_object(address, payload);
  REQUIRE(first && first.value().stored);
  REQUIRE(second && !second.value().stored);
  auto wrong = payload;
  wrong.front() ^= 1U;
  auto rejected = remote.put_object(address, wrong);
  REQUIRE(!rejected && rejected.error().code == sink::Errc::object_digest);

  sink::MemorySink incomplete(fixture.repository.crypto);
  for (const auto& required : {fixture.full.selected_root,
                               fixture.full.inventory_digest}) {
    auto local = fixture.repository.source.get(required);
    REQUIRE(local && local.value());
    REQUIRE(incomplete.put_object(required, *local.value()));
  }
  auto commit = incomplete.commit(chain::digest(fixture.full_bytes),
                                  fixture.full_bytes);
  REQUIRE(!commit && commit.error().code == sink::Errc::missing_object);
}

void gaps_forks_substitutions_rollback_and_signers_are_rejected() {
  ChainFixture fixture;
  sink::Uploader uploader;

  {
    sink::MemorySink empty(fixture.repository.crypto);
    auto gap = uploader.upload(fixture.incremental_bytes,
                               fixture.repository.source, empty);
    REQUIRE(!gap && gap.error().code == sink::Errc::gap);
  }
  {
    sink::MemorySink remote(fixture.repository.crypto);
    REQUIRE(uploader.upload(fixture.full_bytes, fixture.repository.source,
                            remote));
    auto gap = fixture.incremental;
    gap.ordinal = 3;
    gap = resign(std::move(gap), fixture.repository.crypto);
    auto result = uploader.upload(encoded(gap), fixture.repository.source,
                                  remote);
    REQUIRE(!result && result.error().code == sink::Errc::gap);
  }
  {
    sink::MemorySink remote(fixture.repository.crypto);
    REQUIRE(uploader.upload(fixture.full_bytes, fixture.repository.source,
                            remote));
    REQUIRE(uploader.upload(fixture.incremental_bytes,
                            fixture.repository.source, remote));
    auto rollback = uploader.upload(fixture.full_bytes,
                                    fixture.repository.source, remote);
    REQUIRE(!rollback && rollback.error().code == sink::Errc::rollback);

    auto fork = fixture.incremental;
    ++fork.namespace_sequence;
    fork = resign(std::move(fork), fixture.repository.crypto);
    auto forked = uploader.upload(encoded(fork), fixture.repository.source,
                                  remote);
    REQUIRE(!forked && forked.error().code == sink::Errc::fork);
    // Rejected transfers remain staged and cannot contaminate the published
    // inventory or prevent independent verification of the accepted head.
    REQUIRE(sink::verify_repository(remote, fixture.repository.crypto));
  }
  {
    sink::MemorySink remote(fixture.repository.crypto);
    REQUIRE(uploader.upload(fixture.full_bytes, fixture.repository.source,
                            remote));
    auto substitute = fixture.incremental;
    substitute.inventory_digest =
        fixture.child_snapshot.inventory.entries.front().content_digest;
    substitute = resign(std::move(substitute), fixture.repository.crypto);
    auto result = uploader.upload(encoded(substitute),
                                  fixture.repository.source, remote);
    REQUIRE(!result && result.error().code == sink::Errc::substitution);

    auto reused_identity = fixture.incremental;
    reused_identity.upserts.push_back(
        fixture.base_snapshot.inventory.entries[2]);
    std::sort(reused_identity.upserts.begin(), reused_identity.upserts.end());
    reused_identity = resign(std::move(reused_identity),
                             fixture.repository.crypto);
    auto duplicate = uploader.upload(encoded(reused_identity),
                                     fixture.repository.source, remote);
    REQUIRE(!duplicate &&
            duplicate.error().code == sink::Errc::substitution);
    REQUIRE(sink::verify_repository(remote, fixture.repository.crypto));
  }
  {
    sink::MemorySink remote(fixture.repository.crypto);
    REQUIRE(uploader.upload(fixture.full_bytes, fixture.repository.source,
                            remote));
    Crypto untrusted("untrusted-key", 0x44);
    auto hostile = resign(fixture.incremental, untrusted);
    auto result = uploader.upload(encoded(hostile), fixture.repository.source,
                                  remote);
    REQUIRE(!result && result.error().code == sink::Errc::invalid_signature);
    REQUIRE(sink::verify_repository(remote, fixture.repository.crypto));

    auto corrupted_signature = fixture.incremental_bytes;
    corrupted_signature.back() ^= 0x40U;
    auto corrupt = uploader.upload(corrupted_signature,
                                   fixture.repository.source, remote);
    REQUIRE(!corrupt &&
            corrupt.error().code == sink::Errc::invalid_signature);
  }
}

void independent_verifier_rejects_missing_and_corrupt_objects() {
  ChainFixture fixture;
  sink::Uploader uploader;
  {
    sink::MemorySink remote(fixture.repository.crypto);
    REQUIRE(uploader.upload(fixture.full_bytes, fixture.repository.source,
                            remote));
    REQUIRE(uploader.upload(fixture.incremental_bytes,
                            fixture.repository.source, remote));
    remote.corrupt_object_for_test(
        fixture.base_snapshot.inventory.entries.back().content_digest);
    auto result = sink::verify_repository(remote, fixture.repository.crypto);
    REQUIRE(!result && result.error().code == sink::Errc::corrupt_object);
  }
  {
    sink::MemorySink remote(fixture.repository.crypto);
    REQUIRE(uploader.upload(fixture.full_bytes, fixture.repository.source,
                            remote));
    remote.erase_object_for_test(
        fixture.base_snapshot.inventory.entries.back().content_digest);
    auto result = sink::verify_repository(remote, fixture.repository.crypto);
    REQUIRE(!result && result.error().code == sink::Errc::missing_object);
  }
}

void durable_directory_sink_and_staging_sweep() {
  ChainFixture fixture;
  const auto dir = std::filesystem::temp_directory_path() /
                   ("hfs-dir-sink-" + std::to_string(static_cast<long long>(::getpid())));
  std::error_code ec;
  std::filesystem::remove_all(dir, ec);
  {
    auto dsink = sink::DirectorySink::open(dir / "repo", fixture.repository.crypto, true);
    REQUIRE(dsink);
    sink::Uploader uploader;
    REQUIRE(uploader.upload(fixture.full_bytes, fixture.repository.source, *dsink.value()));
    REQUIRE(uploader.upload(fixture.incremental_bytes, fixture.repository.source, *dsink.value()));
    std::ofstream(dsink.value()->staging_directory() / ".tmp-crash") << "leftover";
    auto ver = sink::verify_repository(*dsink.value(), fixture.repository.crypto);
    REQUIRE(ver && ver.value().roots.size() == 2);
  }
  auto reopened = sink::DirectorySink::open(dir / "repo", fixture.repository.crypto, false);
  REQUIRE(reopened && reopened.value()->swept_orphans_on_open() == 1);
  REQUIRE(sink::verify_repository(*reopened.value(), fixture.repository.crypto));
  reopened.value().reset();
  std::filesystem::remove_all(dir, ec);
}

using Test = std::pair<const char*, void (*)()>;

}  // namespace

int main() {
  const std::vector<Test> tests{
      {"canonical manifests", canonical_full_and_incremental_manifests},
      {"resumable protocol", lost_replies_resume_and_every_root_reconstructs},
      {"durable directory sink", durable_directory_sink_and_staging_sweep},
      {"sink object contract", object_integrity_completeness_and_deduplication},
      {"chain rejection matrix",
       gaps_forks_substitutions_rollback_and_signers_are_rejected},
      {"independent verification",
       independent_verifier_rejects_missing_and_corrupt_objects},
  };
  for (const auto& [name, test] : tests) {
    try {
      test();
    } catch (const std::exception& exception) {
      std::cerr << name << ": " << exception.what() << '\n';
      return 1;
    }
  }
  std::cout << tests.size() << " backup chain/sink contract tests passed\n";
  return 0;
}
