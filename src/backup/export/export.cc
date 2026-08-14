#include <harnessfs/backup/export/export.hpp>

#include <harnessfs/codec/codec.hpp>

#include <algorithm>
#include <map>
#include <mutex>
#include <set>

namespace harnessfs::backup::exporter {
namespace {

template <std::size_t Size>
bool zero(const std::array<std::uint8_t, Size>& value) noexcept {
  return std::all_of(value.begin(), value.end(),
                     [](std::uint8_t byte) { return byte == 0; });
}

Errc verification_error(repair::verify::VerificationErrc error) noexcept {
  switch (error) {
    case repair::verify::VerificationErrc::none: return Errc::none;
    case repair::verify::VerificationErrc::invalid_expectation:
    case repair::verify::VerificationErrc::candidate_count_mismatch:
    case repair::verify::VerificationErrc::invalid_repair_shard:
      return Errc::invalid_record;
    case repair::verify::VerificationErrc::insufficient_verified_sources:
      return Errc::insufficient_verified_sources;
    case repair::verify::VerificationErrc::reconstruction_failed:
    case repair::verify::VerificationErrc::repaired_shard_checksum_mismatch:
      return Errc::reconstruction_failed;
    case repair::verify::VerificationErrc::content_root_mismatch:
      return Errc::content_mismatch;
  }
  return Errc::invalid_record;
}

Result<Bytes> recover(const ReachableObject& object, std::size_t index) {
  const auto verified = repair::verify::verify_record(
      object.expectation, object.candidates);
  if (!verified) {
    return Result<Bytes>::failure(verification_error(verified.error), index,
                                  std::string(repair::verify::to_string(
                                      verified.error)));
  }
  std::vector<std::optional<codec::Shard>> shards(
      object.expectation.shards.size());
  for (const auto& source : verified.sources) {
    if (source.shard_index >= object.candidates.size() ||
        !object.candidates[source.shard_index]) {
      return Result<Bytes>::failure(Errc::invalid_record, index);
    }
    shards[source.shard_index] =
        object.candidates[source.shard_index]->payload;
  }
  auto decoded = codec::decode(object.expectation.matrix_id,
                               object.expectation.logical_length, shards);
  if (!decoded) {
    return Result<Bytes>::failure(Errc::reconstruction_failed, index,
                                  std::string(codec::to_string(
                                      decoded.error().code)));
  }
  if (inventory::digest(decoded.value()) != object.expectation.content_root) {
    return Result<Bytes>::failure(Errc::content_mismatch, index);
  }
  return Result<Bytes>::success(std::move(decoded).value());
}

bool valid_object_contract(const ReachableObject& object,
                           const inventory::BoundState& state) noexcept {
  return object.logical_id.object_id == object.expectation.record.object_id &&
         object.logical_id.generation ==
             object.expectation.record.data_generation &&
         object.logical_id.extent_index ==
             object.expectation.record.extent_index &&
         object.expectation.cluster_uuid == state.cluster_uuid &&
         repair::verify::validate_expectation(object.expectation) ==
             repair::verify::VerificationErrc::none &&
         object.candidates.size() == object.expectation.shards.size();
}

Result<bool> store_verified(ObjectSink& sink, const Digest256& address,
                            std::span<const std::uint8_t> bytes,
                            std::size_t index) {
  auto present = sink.get(address);
  if (!present) return Result<bool>::failure(present.error().code, index);
  if (present.value()) {
    if (present.value()->size() != bytes.size() ||
        inventory::digest(*present.value()) != address ||
        !std::equal(present.value()->begin(), present.value()->end(),
                    bytes.begin(), bytes.end())) {
      return Result<bool>::failure(Errc::corrupt_object, index,
                                   inventory::digest_hex(address));
    }
    return Result<bool>::success(false);
  }
  auto written = sink.put(address, bytes);
  if (!written) return Result<bool>::failure(written.error().code, index);
  auto reread = sink.get(address);
  if (!reread || !reread.value() || reread.value()->size() != bytes.size() ||
      inventory::digest(*reread.value()) != address ||
      !std::equal(reread.value()->begin(), reread.value()->end(),
                  bytes.begin(), bytes.end())) {
    return Result<bool>::failure(Errc::corrupt_object, index,
                                 inventory::digest_hex(address));
  }
  return Result<bool>::success(true);
}

Result<inventory::BackupRoot> load_root(const ObjectSink& sink,
                                        const Digest256& address) {
  auto bytes = sink.get(address);
  if (!bytes) return Result<inventory::BackupRoot>::failure(bytes.error().code);
  if (!bytes.value()) {
    return Result<inventory::BackupRoot>::failure(
        Errc::missing_object, 0, inventory::digest_hex(address));
  }
  if (inventory::digest(*bytes.value()) != address) {
    return Result<inventory::BackupRoot>::failure(
        Errc::corrupt_object, 0, inventory::digest_hex(address));
  }
  auto root = inventory::decode_root(*bytes.value());
  if (!root) {
    return Result<inventory::BackupRoot>::failure(Errc::malformed_inventory);
  }
  return Result<inventory::BackupRoot>::success(std::move(root).value());
}

}  // namespace

struct MemoryObjectSink::Impl {
  mutable std::mutex mutex;
  std::map<Digest256, Bytes> objects;
  std::optional<Digest256> root;
};

MemoryObjectSink::MemoryObjectSink() : impl_(std::make_unique<Impl>()) {}
MemoryObjectSink::~MemoryObjectSink() = default;

Result<std::optional<Bytes>> MemoryObjectSink::get(
    const Digest256& address) const {
  std::lock_guard lock(impl_->mutex);
  const auto found = impl_->objects.find(address);
  return Result<std::optional<Bytes>>::success(
      found == impl_->objects.end() ? std::nullopt
                                    : std::optional<Bytes>(found->second));
}

Result<bool> MemoryObjectSink::put(
    const Digest256& address, std::span<const std::uint8_t> bytes) {
  if (zero(address) || inventory::digest(bytes) != address) {
    return Result<bool>::failure(Errc::content_mismatch);
  }
  std::lock_guard lock(impl_->mutex);
  auto [found, inserted] = impl_->objects.emplace(
      address, Bytes(bytes.begin(), bytes.end()));
  if (!inserted && (found->second.size() != bytes.size() ||
                    !std::equal(found->second.begin(), found->second.end(),
                                bytes.begin(), bytes.end()))) {
    return Result<bool>::failure(Errc::immutable_conflict);
  }
  return Result<bool>::success(inserted);
}

Result<std::vector<Digest256>> MemoryObjectSink::list() const {
  std::lock_guard lock(impl_->mutex);
  std::vector<Digest256> result;
  result.reserve(impl_->objects.size());
  for (const auto& [address, ignored] : impl_->objects) {
    (void)ignored;
    result.push_back(address);
  }
  return Result<std::vector<Digest256>>::success(std::move(result));
}

Result<std::optional<Digest256>> MemoryObjectSink::published_root() const {
  std::lock_guard lock(impl_->mutex);
  return Result<std::optional<Digest256>>::success(impl_->root);
}

Result<bool> MemoryObjectSink::publish_root(
    const Digest256& address, const std::optional<Digest256>& parent) {
  std::lock_guard lock(impl_->mutex);
  if (!impl_->objects.contains(address)) {
    return Result<bool>::failure(Errc::missing_object);
  }
  if (impl_->root == address) return Result<bool>::success(false);
  if (impl_->root != parent) {
    return Result<bool>::failure(Errc::parent_mismatch);
  }
  impl_->root = address;
  return Result<bool>::success(true);
}

void MemoryObjectSink::erase_for_test(const Digest256& address) {
  std::lock_guard lock(impl_->mutex);
  impl_->objects.erase(address);
}

void MemoryObjectSink::corrupt_for_test(const Digest256& address) {
  std::lock_guard lock(impl_->mutex);
  auto found = impl_->objects.find(address);
  if (found != impl_->objects.end() && !found->second.empty()) {
    found->second.front() ^= 0x80U;
  }
}

Result<std::optional<ProgressState>> MemoryProgressStore::load() const {
  return Result<std::optional<ProgressState>>::success(state_);
}
Result<bool> MemoryProgressStore::store(const ProgressState& state) {
  state_ = state;
  return Result<bool>::success(true);
}
Result<bool> MemoryProgressStore::clear() {
  const bool changed = state_.has_value();
  state_.reset();
  return Result<bool>::success(changed);
}

Result<ExportReport> Exporter::run(
    const ExportRequest& request, Source& source, ObjectSink& sink,
    ProgressStore& progress_store, const RootSigner& signer) const {
  if (request.expected_namespace_sequence == 0 || signer.signer_id().empty()) {
    return Result<ExportReport>::failure(Errc::invalid_argument);
  }
  auto pinned = source.pin(request.expected_namespace_sequence);
  if (!pinned) return Result<ExportReport>::failure(pinned.error().code);
  if (pinned.value().state.boundary.namespace_sequence !=
      request.expected_namespace_sequence) {
    return Result<ExportReport>::failure(Errc::boundary_mismatch);
  }
  if (const auto error = inventory::validate_state(pinned.value().state);
      error != inventory::Errc::none) {
    return Result<ExportReport>::failure(Errc::invalid_boundary);
  }
  if (pinned.value().reachable_objects.empty()) {
    return Result<ExportReport>::failure(Errc::empty_backup);
  }

  std::sort(pinned.value().reachable_objects.begin(),
            pinned.value().reachable_objects.end(),
            [](const ReachableObject& left, const ReachableObject& right) {
              return left.logical_id < right.logical_id;
            });
  std::sort(pinned.value().roots.begin(), pinned.value().roots.end());
  if (pinned.value().roots.size() != 1 ||
      pinned.value().roots.front().kind !=
          inventory::ObjectKind::metadata_checkpoint ||
      std::adjacent_find(pinned.value().roots.begin(),
                         pinned.value().roots.end()) !=
          pinned.value().roots.end()) {
    return Result<ExportReport>::failure(Errc::duplicate_object);
  }
  std::map<LogicalObjectId, std::size_t> object_indices;
  for (std::size_t index = 0;
       index != pinned.value().reachable_objects.size(); ++index) {
    if (!object_indices.emplace(
            pinned.value().reachable_objects[index].logical_id, index)
             .second) {
      return Result<ExportReport>::failure(Errc::duplicate_object, index);
    }
  }
  std::set<LogicalObjectId> reachable;
  std::vector<LogicalObjectId> pending = pinned.value().roots;
  while (!pending.empty()) {
    const auto current = pending.back();
    pending.pop_back();
    if (!reachable.insert(current).second) continue;
    const auto found = object_indices.find(current);
    if (found == object_indices.end()) {
      return Result<ExportReport>::failure(Errc::invalid_record, 0,
                                           "missing reachable object");
    }
    const auto& references =
        pinned.value().reachable_objects[found->second].references;
    pending.insert(pending.end(), references.begin(), references.end());
  }
  if (reachable.size() != pinned.value().reachable_objects.size()) {
    return Result<ExportReport>::failure(Errc::invalid_record, 0,
                                         "unreachable inventory object");
  }
  std::map<LogicalObjectId, std::size_t> indegree;
  for (const auto& [identity, ignored] : object_indices) {
    (void)ignored;
    indegree.emplace(identity, 0);
  }
  for (const auto& object : pinned.value().reachable_objects) {
    for (const auto& reference : object.references) {
      auto found = indegree.find(reference);
      if (found == indegree.end()) {
        return Result<ExportReport>::failure(Errc::invalid_record, 0,
                                             "missing reachable object");
      }
      ++found->second;
    }
  }
  std::vector<LogicalObjectId> acyclic;
  for (const auto& [identity, count] : indegree) {
    if (count == 0) acyclic.push_back(identity);
  }
  std::size_t graph_objects = 0;
  while (!acyclic.empty()) {
    const auto current = acyclic.back();
    acyclic.pop_back();
    ++graph_objects;
    const auto& object =
        pinned.value().reachable_objects[object_indices.at(current)];
    for (const auto& reference : object.references) {
      auto& count = indegree.at(reference);
      if (--count == 0) acyclic.push_back(reference);
    }
  }
  if (graph_objects != pinned.value().reachable_objects.size()) {
    return Result<ExportReport>::failure(Errc::invalid_record, 0,
                                         "cyclic reachable graph");
  }
  inventory::Inventory document;
  document.state = pinned.value().state;
  document.parent_root = request.parent_root;
  document.entries.reserve(pinned.value().reachable_objects.size());
  for (std::size_t index = 0;
       index != pinned.value().reachable_objects.size(); ++index) {
    const auto& object = pinned.value().reachable_objects[index];
    if (!valid_object_contract(object, document.state)) {
      return Result<ExportReport>::failure(Errc::invalid_record, index);
    }
    if (index != 0 && object.logical_id ==
                          pinned.value().reachable_objects[index - 1].logical_id) {
      return Result<ExportReport>::failure(Errc::duplicate_object, index);
    }
    document.entries.push_back(
        {object.logical_id, object.expectation.content_root,
         object.expectation.logical_length});
  }
  auto inventory_bytes = inventory::encode_inventory(document);
  if (!inventory_bytes) {
    const auto code = inventory_bytes.error().code ==
                              inventory::Errc::duplicate_object
                          ? Errc::duplicate_object
                          : Errc::invalid_boundary;
    return Result<ExportReport>::failure(code);
  }
  const Digest256 inventory_digest =
      inventory::digest(inventory_bytes.value());

  if (request.parent_root) {
    auto parent = load_root(sink, *request.parent_root);
    if (!parent || parent.value().state.cluster_uuid != document.state.cluster_uuid ||
        parent.value().state.boundary.namespace_sequence >=
            document.state.boundary.namespace_sequence) {
      return Result<ExportReport>::failure(Errc::parent_mismatch);
    }
  }
  auto published = sink.published_root();
  if (!published) return Result<ExportReport>::failure(published.error().code);
  if (published.value() != request.parent_root) {
    return Result<ExportReport>::failure(Errc::parent_mismatch);
  }

  auto progress = progress_store.load();
  if (!progress) return Result<ExportReport>::failure(Errc::progress_io);
  ProgressState state{inventory_digest, {}};
  if (progress.value()) {
    if (progress.value()->session != inventory_digest ||
        !std::is_sorted(progress.value()->completed.begin(),
                        progress.value()->completed.end()) ||
        std::adjacent_find(progress.value()->completed.begin(),
                           progress.value()->completed.end()) !=
            progress.value()->completed.end()) {
      return Result<ExportReport>::failure(Errc::progress_conflict);
    }
    state = *progress.value();
    for (const auto& completed : state.completed) {
      if (!object_indices.contains(completed)) {
        return Result<ExportReport>::failure(Errc::progress_conflict);
      }
    }
  }
  const std::set<LogicalObjectId> resumed(state.completed.begin(),
                                          state.completed.end());

  ExportReport report;
  report.inventory_digest = inventory_digest;
  report.logical_objects = document.entries.size();
  for (std::size_t index = 0; index != document.entries.size(); ++index) {
    const auto& object = pinned.value().reachable_objects[index];
    auto bytes = recover(object, index);
    if (!bytes) return Result<ExportReport>::failure(
        bytes.error().code, index, bytes.error().detail);
    if (bytes.value().size() != document.entries[index].byte_length) {
      return Result<ExportReport>::failure(Errc::content_mismatch, index);
    }
    auto stored = store_verified(sink, document.entries[index].content_digest,
                                 bytes.value(), index);
    if (!stored) return Result<ExportReport>::failure(
        stored.error().code, index, stored.error().detail);
    report.bytes_verified += bytes.value().size();
    if (stored.value()) ++report.objects_written;
    if (resumed.contains(object.logical_id) || !stored.value()) {
      ++report.objects_resumed;
    }
    if (!std::binary_search(state.completed.begin(), state.completed.end(),
                            object.logical_id)) {
      state.completed.insert(
          std::lower_bound(state.completed.begin(), state.completed.end(),
                           object.logical_id),
          object.logical_id);
      auto saved = progress_store.store(state);
      if (!saved) return Result<ExportReport>::failure(Errc::progress_io,
                                                       index);
    }
  }

  auto inventory_stored = store_verified(sink, inventory_digest,
                                          inventory_bytes.value(),
                                          document.entries.size());
  if (!inventory_stored) {
    return Result<ExportReport>::failure(inventory_stored.error().code);
  }
  inventory::BackupRoot root;
  root.state = document.state;
  root.parent_root = request.parent_root;
  root.inventory_digest = inventory_digest;
  root.signature.signer_id = std::string(signer.signer_id());
  root.signature.bytes = {1};
  auto signing_bytes = inventory::root_signing_bytes(root);
  if (!signing_bytes) {
    return Result<ExportReport>::failure(Errc::invalid_argument);
  }
  auto signature = signer.sign(signing_bytes.value());
  if (!signature || signature.value().empty()) {
    return Result<ExportReport>::failure(Errc::invalid_signature);
  }
  root.signature.bytes = std::move(signature).value();
  auto root_bytes = inventory::encode_root(root);
  if (!root_bytes) return Result<ExportReport>::failure(Errc::invalid_signature);
  report.root_digest = inventory::digest(root_bytes.value());
  auto root_stored = store_verified(sink, report.root_digest,
                                    root_bytes.value(),
                                    document.entries.size() + 1);
  if (!root_stored) {
    return Result<ExportReport>::failure(root_stored.error().code);
  }
  auto made_current = sink.publish_root(report.root_digest, request.parent_root);
  if (!made_current) {
    return Result<ExportReport>::failure(made_current.error().code);
  }
  auto cleared = progress_store.clear();
  if (!cleared) return Result<ExportReport>::failure(Errc::progress_io);
  return Result<ExportReport>::success(report);
}

Result<VerificationReport> verify_repository(
    const ObjectSink& sink, const VerificationExpectation& expectation,
    const RootVerifier& verifier) {
  if (zero(expectation.cluster_uuid)) {
    return Result<VerificationReport>::failure(Errc::invalid_argument);
  }
  auto published = sink.published_root();
  if (!published) return Result<VerificationReport>::failure(
      published.error().code);
  if (!published.value()) {
    return Result<VerificationReport>::failure(Errc::missing_object);
  }
  VerificationReport report;
  report.root_digest = *published.value();
  std::set<Digest256> allowed;
  std::set<Digest256> roots;
  std::set<Digest256> content;
  std::optional<inventory::BackupRoot> child;
  std::optional<Digest256> current = published.value();
  while (current) {
    if (roots.size() >= 1024) {
      return Result<VerificationReport>::failure(Errc::resource_limit);
    }
    if (!roots.insert(*current).second) {
      return Result<VerificationReport>::failure(Errc::chain_cycle);
    }
    auto root_bytes = sink.get(*current);
    if (!root_bytes) return Result<VerificationReport>::failure(
        root_bytes.error().code);
    if (!root_bytes.value()) {
      return Result<VerificationReport>::failure(
          Errc::missing_object, 0, inventory::digest_hex(*current));
    }
    if (inventory::digest(*root_bytes.value()) != *current) {
      return Result<VerificationReport>::failure(
          Errc::corrupt_object, 0, inventory::digest_hex(*current));
    }
    auto root = inventory::decode_root(*root_bytes.value());
    if (!root) {
      return Result<VerificationReport>::failure(Errc::malformed_inventory);
    }
    if (root.value().state.cluster_uuid != expectation.cluster_uuid) {
      return Result<VerificationReport>::failure(Errc::wrong_cluster);
    }
    if (!child && expectation.boundary &&
        root.value().state.boundary != *expectation.boundary) {
      return Result<VerificationReport>::failure(Errc::boundary_mismatch);
    }
    if (child &&
        (child->parent_root != current ||
         child->state.cluster_uuid != root.value().state.cluster_uuid ||
         child->state.boundary.namespace_sequence <=
             root.value().state.boundary.namespace_sequence)) {
      return Result<VerificationReport>::failure(Errc::parent_mismatch);
    }
    auto signing = inventory::root_signing_bytes(root.value());
    if (!signing ||
        !verifier.verify(root.value().signature.signer_id, signing.value(),
                         root.value().signature.bytes)) {
      return Result<VerificationReport>::failure(Errc::invalid_signature);
    }
    auto inventory_bytes = sink.get(root.value().inventory_digest);
    if (!inventory_bytes) return Result<VerificationReport>::failure(
        inventory_bytes.error().code);
    if (!inventory_bytes.value()) {
      return Result<VerificationReport>::failure(
          Errc::missing_object, 0,
          inventory::digest_hex(root.value().inventory_digest));
    }
    if (inventory::digest(*inventory_bytes.value()) !=
        root.value().inventory_digest) {
      return Result<VerificationReport>::failure(Errc::corrupt_object);
    }
    auto document = inventory::decode_inventory(*inventory_bytes.value());
    if (!document || document.value().state != root.value().state ||
        document.value().parent_root != root.value().parent_root) {
      return Result<VerificationReport>::failure(Errc::boundary_mismatch);
    }
    allowed.insert(*current);
    allowed.insert(root.value().inventory_digest);
    for (const auto& entry : document.value().entries) {
      auto object = sink.get(entry.content_digest);
      if (!object) return Result<VerificationReport>::failure(
          object.error().code);
      if (!object.value()) {
        return Result<VerificationReport>::failure(
            Errc::missing_object, report.logical_objects,
            inventory::digest_hex(entry.content_digest));
      }
      if (object.value()->size() != entry.byte_length ||
          inventory::digest(*object.value()) != entry.content_digest) {
        return Result<VerificationReport>::failure(
            Errc::corrupt_object, report.logical_objects,
            inventory::digest_hex(entry.content_digest));
      }
      allowed.insert(entry.content_digest);
      content.insert(entry.content_digest);
      ++report.logical_objects;
      report.bytes_verified += object.value()->size();
    }
    ++report.roots_verified;
    child = std::move(root).value();
    current = child->parent_root;
  }
  report.unique_content_objects = content.size();
  if (expectation.reject_extra_objects) {
    auto listed = sink.list();
    if (!listed) return Result<VerificationReport>::failure(
        listed.error().code);
    for (const auto& object : listed.value()) {
      if (!allowed.contains(object)) {
        return Result<VerificationReport>::failure(
            Errc::extra_object, 0, inventory::digest_hex(object));
      }
    }
  }
  return Result<VerificationReport>::success(report);
}

}  // namespace harnessfs::backup::exporter
