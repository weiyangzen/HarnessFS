#include <harnessfs/backup/sink/sink.hpp>

#include <algorithm>
#include <map>
#include <mutex>
#include <set>

namespace harnessfs::backup::sink {
namespace {

constexpr std::size_t kMaximumChainLength = 4096;

Errc mapped(chain::Errc error) noexcept {
  switch (error) {
    case chain::Errc::none: return Errc::none;
    case chain::Errc::invalid_signature: return Errc::invalid_signature;
    case chain::Errc::object_digest: return Errc::object_digest;
    case chain::Errc::missing_object: return Errc::missing_object;
    case chain::Errc::resource_limit: return Errc::resource_limit;
    case chain::Errc::ordering:
    case chain::Errc::empty_incremental:
    case chain::Errc::noncanonical: return Errc::ordering;
    case chain::Errc::parent_mismatch: return Errc::parent_mismatch;
    case chain::Errc::gap: return Errc::gap;
    case chain::Errc::fork: return Errc::fork;
    case chain::Errc::rollback: return Errc::rollback;
    case chain::Errc::substitution: return Errc::substitution;
    case chain::Errc::incomplete: return Errc::incomplete;
    case chain::Errc::invalid_argument:
    case chain::Errc::unsupported_version:
    case chain::Errc::malformed:
    case chain::Errc::invalid_root:
    case chain::Errc::wrong_cluster: return Errc::substitution;
  }
  return Errc::malformed_manifest;
}

Result<Bytes> load(const Protocol& repository, const Digest256& address,
                   bool manifest) {
  auto result = manifest ? repository.get_manifest(address)
                         : repository.get_object(address);
  if (!result) return Result<Bytes>::failure(result.error().code);
  if (!result.value()) {
    return Result<Bytes>::failure(Errc::missing_object, 0,
                                  inventory::digest_hex(address));
  }
  if (inventory::digest(*result.value()) != address) {
    return Result<Bytes>::failure(Errc::corrupt_object, 0,
                                  inventory::digest_hex(address));
  }
  return Result<Bytes>::success(std::move(*result.value()));
}

Result<chain::Snapshot> verify_selected(
    const Protocol& repository, const chain::Manifest& manifest,
    const exporter::RootVerifier& trust,
    const std::optional<Digest256>& expected_parent_root) {
  auto root_bytes = load(repository, manifest.selected_root, false);
  if (!root_bytes) {
    return Result<chain::Snapshot>::failure(root_bytes.error().code);
  }
  auto root = inventory::decode_root(root_bytes.value());
  if (!root || root.value().state.cluster_uuid != manifest.cluster_uuid ||
      root.value().state.boundary.namespace_sequence !=
          manifest.namespace_sequence ||
      root.value().inventory_digest != manifest.inventory_digest ||
      root.value().parent_root != expected_parent_root) {
    return Result<chain::Snapshot>::failure(Errc::substitution);
  }
  auto signing = inventory::root_signing_bytes(root.value());
  if (!signing ||
      !trust.verify(root.value().signature.signer_id, signing.value(),
                    root.value().signature.bytes)) {
    return Result<chain::Snapshot>::failure(Errc::invalid_signature);
  }
  auto inventory_bytes = load(repository, manifest.inventory_digest, false);
  if (!inventory_bytes) {
    return Result<chain::Snapshot>::failure(inventory_bytes.error().code);
  }
  auto document = inventory::decode_inventory(inventory_bytes.value());
  if (!document || document.value().state != root.value().state ||
      document.value().parent_root != expected_parent_root) {
    return Result<chain::Snapshot>::failure(Errc::substitution);
  }
  return Result<chain::Snapshot>::success(
      {manifest.selected_root, std::move(root).value(),
       std::move(document).value()});
}

}  // namespace

Result<VerificationReport> verify_repository(
    const Protocol& repository, const exporter::RootVerifier& trust,
    bool reject_extra_objects) {
  auto status = repository.status();
  if (!status) return Result<VerificationReport>::failure(status.error().code);
  if (!status.value().head) {
    return Result<VerificationReport>::failure(Errc::missing_object);
  }

  struct LoadedManifest {
    Digest256 digest{};
    chain::Manifest manifest;
  };
  std::vector<LoadedManifest> reversed;
  std::set<Digest256> manifest_digests;
  std::optional<Digest256> current = status.value().head;
  while (current) {
    if (reversed.size() == kMaximumChainLength) {
      return Result<VerificationReport>::failure(Errc::resource_limit);
    }
    if (!manifest_digests.insert(*current).second) {
      return Result<VerificationReport>::failure(Errc::fork);
    }
    auto bytes = load(repository, *current, true);
    if (!bytes) return Result<VerificationReport>::failure(bytes.error().code);
    auto decoded = chain::decode(bytes.value());
    if (!decoded) {
      return Result<VerificationReport>::failure(mapped(decoded.error().code));
    }
    auto signing = chain::signing_bytes(decoded.value());
    if (!signing ||
        !trust.verify(decoded.value().signature.signer_id, signing.value(),
                      decoded.value().signature.bytes)) {
      return Result<VerificationReport>::failure(Errc::invalid_signature);
    }
    reversed.push_back({*current, std::move(decoded).value()});
    current = reversed.back().manifest.parent_manifest;
  }
  std::reverse(reversed.begin(), reversed.end());
  if (reversed.empty() ||
      reversed.front().manifest.kind != chain::ManifestKind::full) {
    return Result<VerificationReport>::failure(Errc::gap);
  }

  VerificationReport report;
  report.head = *status.value().head;
  std::map<inventory::LogicalObjectId, inventory::Entry> catalog;
  std::set<Digest256> allowed_objects;
  std::set<Digest256> unique_content;
  std::optional<Digest256> previous_manifest;
  std::optional<Digest256> previous_root;
  std::optional<inventory::Uuid> cluster;
  std::uint64_t sequence = 0;
  for (std::size_t index = 0; index != reversed.size(); ++index) {
    const auto& item = reversed[index];
    const auto& value = item.manifest;
    if (value.ordinal != index) {
      return Result<VerificationReport>::failure(Errc::gap, index);
    }
    if (value.parent_manifest != previous_manifest) {
      return Result<VerificationReport>::failure(Errc::parent_mismatch,
                                                  index);
    }
    if ((index == 0 && value.kind != chain::ManifestKind::full) ||
        (index != 0 && value.kind != chain::ManifestKind::incremental)) {
      return Result<VerificationReport>::failure(Errc::ordering, index);
    }
    if (cluster && *cluster != value.cluster_uuid) {
      return Result<VerificationReport>::failure(Errc::substitution, index);
    }
    if (index != 0 && value.namespace_sequence <= sequence) {
      return Result<VerificationReport>::failure(Errc::rollback, index);
    }
    auto snapshot = verify_selected(repository, value, trust, previous_root);
    if (!snapshot) {
      return Result<VerificationReport>::failure(snapshot.error().code, index);
    }
    for (const auto& id : value.removals) {
      if (catalog.erase(id) != 1) {
        return Result<VerificationReport>::failure(Errc::substitution, index);
      }
    }
    for (const auto& entry : value.upserts) {
      if (!catalog.emplace(entry.logical_id, entry).second) {
        return Result<VerificationReport>::failure(Errc::substitution, index);
      }
    }
    std::vector<inventory::Entry> reconstructed;
    reconstructed.reserve(catalog.size());
    for (const auto& [ignored, entry] : catalog) {
      (void)ignored;
      reconstructed.push_back(entry);
    }
    if (reconstructed != snapshot.value().inventory.entries) {
      return Result<VerificationReport>::failure(Errc::incomplete, index);
    }
    allowed_objects.insert(value.selected_root);
    allowed_objects.insert(value.inventory_digest);
    report.object_references += 2;
    std::map<Digest256, Bytes> step_payloads;
    for (const auto& entry : reconstructed) {
      auto object = load(repository, entry.content_digest, false);
      if (!object) {
        return Result<VerificationReport>::failure(object.error().code, index);
      }
      if (object.value().size() != entry.byte_length) {
        return Result<VerificationReport>::failure(Errc::corrupt_object,
                                                   index);
      }
      allowed_objects.insert(entry.content_digest);
      unique_content.insert(entry.content_digest);
      ++report.object_references;
      report.bytes_verified += object.value().size();
      step_payloads.emplace(entry.content_digest, std::move(object).value());
    }
    auto dag_ok = exporter::verify_structural_dag(
        snapshot.value().root.state, reconstructed,
        [&](const Digest256& d) -> exporter::Result<Bytes> {
          const auto it = step_payloads.find(d);
          if (it == step_payloads.end()) {
            return exporter::Result<Bytes>::failure(
                exporter::Errc::missing_object);
          }
          return exporter::Result<Bytes>::success(it->second);
        });
    if (!dag_ok) {
      return Result<VerificationReport>::failure(
          Errc::corrupt_object, index, dag_ok.error().detail);
    }
    report.roots.push_back({item.digest,
                            value.selected_root,
                            value.inventory_digest,
                            value.ordinal,
                            value.namespace_sequence,
                            std::move(reconstructed)});
    previous_manifest = item.digest;
    previous_root = value.selected_root;
    cluster = value.cluster_uuid;
    sequence = value.namespace_sequence;
  }
  report.unique_objects = allowed_objects.size();
  report.deduplicated_references =
      report.object_references - allowed_objects.size();
  if (reject_extra_objects) {
    auto objects = repository.list_objects();
    if (!objects) {
      return Result<VerificationReport>::failure(objects.error().code);
    }
    if (objects.value().size() != allowed_objects.size() ||
        !std::equal(objects.value().begin(), objects.value().end(),
                    allowed_objects.begin(), allowed_objects.end())) {
      return Result<VerificationReport>::failure(Errc::extra_object);
    }
    auto manifests = repository.list_manifests();
    if (!manifests) {
      return Result<VerificationReport>::failure(manifests.error().code);
    }
    if (manifests.value().size() != manifest_digests.size() ||
        !std::equal(manifests.value().begin(), manifests.value().end(),
                    manifest_digests.begin(), manifest_digests.end())) {
      return Result<VerificationReport>::failure(Errc::extra_object);
    }
  }
  (void)unique_content;
  return Result<VerificationReport>::success(std::move(report));
}

struct MemorySink::Impl {
  explicit Impl(const exporter::RootVerifier& value) : trust(value) {}
  const exporter::RootVerifier& trust;
  mutable std::recursive_mutex mutex;
  std::map<Digest256, Bytes> objects;
  // Uploaded bytes are a resumable staging area until a verified manifest
  // makes their addresses part of the published repository inventory.
  std::set<Digest256> committed_objects;
  std::map<Digest256, Bytes> manifests;
  std::optional<Digest256> head;
};

MemorySink::MemorySink(const exporter::RootVerifier& trust)
    : impl_(std::make_unique<Impl>(trust)) {}
MemorySink::~MemorySink() = default;

Result<RepositoryStatus> MemorySink::status() const {
  std::lock_guard lock(impl_->mutex);
  return Result<RepositoryStatus>::success(
      {impl_->head, impl_->objects.size(), impl_->manifests.size()});
}

Result<std::optional<Bytes>> MemorySink::get_object(
    const Digest256& address) const {
  std::lock_guard lock(impl_->mutex);
  const auto found = impl_->objects.find(address);
  if (found == impl_->objects.end()) {
    return Result<std::optional<Bytes>>::success(std::nullopt);
  }
  return Result<std::optional<Bytes>>::success(found->second);
}

Result<std::optional<Bytes>> MemorySink::get_manifest(
    const Digest256& address) const {
  std::lock_guard lock(impl_->mutex);
  const auto found = impl_->manifests.find(address);
  if (found == impl_->manifests.end()) {
    return Result<std::optional<Bytes>>::success(std::nullopt);
  }
  return Result<std::optional<Bytes>>::success(found->second);
}

Result<std::vector<Digest256>> MemorySink::list_objects() const {
  std::lock_guard lock(impl_->mutex);
  std::vector<Digest256> result(impl_->committed_objects.begin(),
                                impl_->committed_objects.end());
  return Result<std::vector<Digest256>>::success(std::move(result));
}

Result<std::vector<Digest256>> MemorySink::list_manifests() const {
  std::lock_guard lock(impl_->mutex);
  std::vector<Digest256> result;
  result.reserve(impl_->manifests.size());
  for (const auto& [address, ignored] : impl_->manifests) {
    (void)ignored;
    result.push_back(address);
  }
  return Result<std::vector<Digest256>>::success(std::move(result));
}

Result<PutReceipt> MemorySink::put_object(
    const Digest256& address, std::span<const std::uint8_t> bytes) {
  if (inventory::digest(bytes) != address) {
    return Result<PutReceipt>::failure(Errc::object_digest);
  }
  std::lock_guard lock(impl_->mutex);
  const auto found = impl_->objects.find(address);
  if (found != impl_->objects.end()) {
    if (found->second.size() != bytes.size() ||
        !std::equal(found->second.begin(), found->second.end(), bytes.begin())) {
      return Result<PutReceipt>::failure(Errc::immutable_conflict);
    }
    return Result<PutReceipt>::success({address, false});
  }
  impl_->objects.emplace(address, Bytes(bytes.begin(), bytes.end()));
  return Result<PutReceipt>::success({address, true});
}

Result<CommitReceipt> MemorySink::commit(
    const Digest256& address, std::span<const std::uint8_t> bytes) {
  if (chain::digest(bytes) != address) {
    return Result<CommitReceipt>::failure(Errc::object_digest);
  }
  auto decoded = chain::decode(bytes);
  if (!decoded) {
    return Result<CommitReceipt>::failure(mapped(decoded.error().code));
  }
  std::lock_guard lock(impl_->mutex);
  if (impl_->head == address) {
    const auto found = impl_->manifests.find(address);
    if (found == impl_->manifests.end() || found->second.size() != bytes.size() ||
        !std::equal(found->second.begin(), found->second.end(), bytes.begin())) {
      return Result<CommitReceipt>::failure(Errc::immutable_conflict);
    }
    auto verified = verify_repository(*this, impl_->trust, false);
    if (!verified) {
      return Result<CommitReceipt>::failure(verified.error().code,
                                            verified.error().index);
    }
    std::set<Digest256> committed;
    for (const auto& root : verified.value().roots) {
      committed.insert(root.selected_root);
      committed.insert(root.inventory_digest);
      for (const auto& entry : root.entries) {
        committed.insert(entry.content_digest);
      }
    }
    impl_->committed_objects = std::move(committed);
    return Result<CommitReceipt>::success(
        {address, decoded.value().ordinal, false});
  }
  if (decoded.value().parent_manifest != impl_->head) {
    if (!impl_->head && decoded.value().parent_manifest) {
      return Result<CommitReceipt>::failure(Errc::gap);
    }
    if (impl_->head && !decoded.value().parent_manifest) {
      return Result<CommitReceipt>::failure(Errc::rollback);
    }
    return Result<CommitReceipt>::failure(Errc::fork);
  }
  if ((!impl_->head && decoded.value().ordinal != 0) ||
      (impl_->head && decoded.value().ordinal == 0)) {
    return Result<CommitReceipt>::failure(Errc::gap);
  }
  const auto previous_head = impl_->head;
  const bool inserted = impl_->manifests
                            .emplace(address, Bytes(bytes.begin(), bytes.end()))
                            .second;
  if (!inserted) {
    return Result<CommitReceipt>::failure(Errc::immutable_conflict);
  }
  impl_->head = address;
  auto verified = verify_repository(*this, impl_->trust, false);
  if (!verified) {
    impl_->head = previous_head;
    impl_->manifests.erase(address);
    return Result<CommitReceipt>::failure(verified.error().code,
                                          verified.error().index,
                                          verified.error().detail);
  }
  std::set<Digest256> committed;
  for (const auto& root : verified.value().roots) {
    committed.insert(root.selected_root);
    committed.insert(root.inventory_digest);
    for (const auto& entry : root.entries) {
      committed.insert(entry.content_digest);
    }
  }
  impl_->committed_objects = std::move(committed);
  return Result<CommitReceipt>::success(
      {address, decoded.value().ordinal, true});
}

void MemorySink::erase_object_for_test(const Digest256& address) {
  std::lock_guard lock(impl_->mutex);
  impl_->objects.erase(address);
  impl_->committed_objects.erase(address);
}

void MemorySink::corrupt_object_for_test(const Digest256& address) {
  std::lock_guard lock(impl_->mutex);
  const auto found = impl_->objects.find(address);
  if (found != impl_->objects.end() && !found->second.empty()) {
    found->second.front() ^= 0x80U;
  }
}

Result<UploadReport> Uploader::upload(
    std::span<const std::uint8_t> manifest_bytes,
    const exporter::ObjectSink& source, Protocol& remote) const {
  auto manifest = chain::decode(manifest_bytes);
  if (!manifest) {
    return Result<UploadReport>::failure(mapped(manifest.error().code));
  }
  const auto manifest_digest = chain::digest(manifest_bytes);
  std::set<Digest256> required{manifest.value().selected_root,
                               manifest.value().inventory_digest};
  for (const auto& entry : manifest.value().upserts) {
    required.insert(entry.content_digest);
  }
  UploadReport report;
  report.manifest_digest = manifest_digest;
  for (const auto& address : required) {
    auto local = source.get(address);
    if (!local || !local.value()) {
      return Result<UploadReport>::failure(Errc::missing_object);
    }
    if (inventory::digest(*local.value()) != address) {
      return Result<UploadReport>::failure(Errc::corrupt_object);
    }
    report.bytes_checked += local.value()->size();
    auto existing = remote.get_object(address);
    if (!existing) {
      return Result<UploadReport>::failure(existing.error().code);
    }
    if (existing.value()) {
      if (inventory::digest(*existing.value()) != address) {
        return Result<UploadReport>::failure(Errc::corrupt_object);
      }
      ++report.objects_resumed;
      continue;
    }
    auto stored = remote.put_object(address, *local.value());
    if (!stored) {
      return Result<UploadReport>::failure(stored.error().code);
    }
    if (stored.value().stored) {
      ++report.objects_written;
    } else {
      ++report.objects_resumed;
    }
  }
  auto committed = remote.commit(manifest_digest, manifest_bytes);
  if (!committed) {
    return Result<UploadReport>::failure(committed.error().code,
                                         committed.error().index,
                                         committed.error().detail);
  }
  report.committed = committed.value().committed;
  return Result<UploadReport>::success(report);
}

}  // namespace harnessfs::backup::sink
