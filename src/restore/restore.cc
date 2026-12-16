#include <harnessfs/restore/restore.hpp>

#include <algorithm>
#include <array>
#include <limits>

namespace harnessfs::restore {
namespace {

template <class T>
bool zero(const T& value) noexcept {
  return std::all_of(value.begin(), value.end(),
                     [](auto byte) { return byte == 0; });
}

bool valid_topology(std::uint32_t nodes) noexcept {
  return nodes >= kMinimumCommunityTopology &&
         nodes <= kMaximumCommunityTopology;
}

bool known(MutationKind kind) noexcept {
  return kind >= MutationKind::namespace_update &&
         kind <= MutationKind::publication;
}

class CandidateView final : public backup::sink::Protocol {
 public:
  CandidateView(const backup::sink::Protocol& repository, Digest256 head)
      : repository_(repository), head_(head) {}

  backup::sink::Result<backup::sink::RepositoryStatus> status()
      const override {
    auto status = repository_.status();
    if (!status) return status;
    status.value().head = head_;
    return status;
  }
  backup::sink::Result<std::optional<Bytes>> get_object(
      const Digest256& digest) const override {
    return repository_.get_object(digest);
  }
  backup::sink::Result<std::optional<Bytes>> get_manifest(
      const Digest256& digest) const override {
    return repository_.get_manifest(digest);
  }
  backup::sink::Result<std::vector<Digest256>> list_objects() const override {
    return repository_.list_objects();
  }
  backup::sink::Result<std::vector<Digest256>> list_manifests() const override {
    return repository_.list_manifests();
  }
  backup::sink::Result<backup::sink::PutReceipt> put_object(
      const Digest256&, std::span<const std::uint8_t>) override {
    return backup::sink::Result<backup::sink::PutReceipt>::failure(
        backup::sink::Errc::invalid_argument);
  }
  backup::sink::Result<backup::sink::CommitReceipt> commit(
      const Digest256&, std::span<const std::uint8_t>) override {
    return backup::sink::Result<backup::sink::CommitReceipt>::failure(
        backup::sink::Errc::invalid_argument);
  }

 private:
  const backup::sink::Protocol& repository_;
  Digest256 head_;
};

bool transient(backup::sink::Errc error) noexcept {
  return error == backup::sink::Errc::unavailable ||
         error == backup::sink::Errc::lost_reply;
}

Result<Bytes> load_object(const backup::sink::Protocol& repository,
                          const Digest256& digest) {
  auto loaded = repository.get_object(digest);
  if (!loaded) {
    return Result<Bytes>::failure(
        transient(loaded.error().code) ? Errc::repository_io
                                       : Errc::corrupt_repository,
        0, std::string(backup::sink::to_string(loaded.error().code)));
  }
  if (!loaded.value() || backup::inventory::digest(*loaded.value()) != digest) {
    return Result<Bytes>::failure(Errc::corrupt_repository, 0,
                                  backup::inventory::digest_hex(digest));
  }
  return Result<Bytes>::success(std::move(*loaded.value()));
}

void append(Bytes& output, std::string_view text) {
  output.insert(output.end(), text.begin(), text.end());
}

template <std::size_t Size>
void append(Bytes& output, const std::array<std::uint8_t, Size>& bytes) {
  output.insert(output.end(), bytes.begin(), bytes.end());
}

Digest256 derive(std::string_view domain, const BootstrapRequest& request,
                 const ClusterStatus& source, const Selection& selection) {
  Bytes input;
  input.reserve(domain.size() + 1 + 32 * 5 + 16 + 8);
  append(input, domain);
  input.push_back(0);
  append(input, request.operation_id);
  append(input, request.rotation_entropy);
  append(input, source.cluster_uuid);
  append(input, source.credential_key_id);
  append(input, source.fencing_key_id);
  append(input, selection.manifest_digest);
  for (int shift = 56; shift >= 0; shift -= 8) {
    input.push_back(
        static_cast<std::uint8_t>(source.configuration_epoch >> shift));
  }
  return backup::inventory::digest(input);
}

Uuid uuid_from(const Digest256& digest) {
  Uuid result{};
  std::copy_n(digest.begin(), result.size(), result.begin());
  return result;
}

bool same_restore(const ClusterStatus& target, const Selection& selection,
                  const Digest256& restoration_id, const Uuid& cluster,
                  std::uint64_t epoch, const Digest256& credential,
                  const Digest256& fencing) noexcept {
  return target.restoration_id == restoration_id &&
         target.restored_source_cluster == selection.state.cluster_uuid &&
         target.selected_manifest == selection.manifest_digest &&
         target.selected_root == selection.selected_root &&
         target.cluster_uuid == cluster &&
         target.configuration_epoch == epoch &&
         target.credential_key_id == credential &&
         target.fencing_key_id == fencing;
}

}  // namespace

Result<RecoveryObjectives> evaluate_objectives(const RecoveryTiming& value) {
  if (value.maximum_measured_schedule_gap_seconds == 0 ||
      value.selected_backup_completed_unix_seconds >
          value.disaster_declared_unix_seconds ||
      value.disaster_declared_unix_seconds >
          value.restore_started_unix_seconds ||
      value.restore_started_unix_seconds > value.serving_unix_seconds) {
    return Result<RecoveryObjectives>::failure(Errc::invalid_argument);
  }
  RecoveryObjectives result;
  result.metadata_rpo_seconds = value.disaster_declared_unix_seconds -
                                value.selected_backup_completed_unix_seconds;
  result.restore_rto_seconds =
      value.serving_unix_seconds - value.restore_started_unix_seconds;
  result.maximum_schedule_gap_seconds =
      value.maximum_measured_schedule_gap_seconds;
  result.rpo_target_met =
      result.metadata_rpo_seconds <= kMetadataRpoTargetSeconds &&
      result.maximum_schedule_gap_seconds <= kMetadataRpoTargetSeconds;
  return Result<RecoveryObjectives>::success(result);
}

Result<Selection> select_newest_valid(
    const backup::sink::Protocol& repository,
    const backup::exporter::RootVerifier& trust,
    const Uuid& expected_source_cluster) {
  if (zero(expected_source_cluster)) {
    return Result<Selection>::failure(Errc::invalid_argument);
  }
  auto listed = repository.list_manifests();
  if (!listed) {
    return Result<Selection>::failure(
        transient(listed.error().code) ? Errc::repository_io
                                       : Errc::corrupt_repository,
        0, std::string(backup::sink::to_string(listed.error().code)));
  }
  auto candidates = std::move(listed).value();
  if (candidates.empty()) {
    return Result<Selection>::failure(Errc::no_valid_chain);
  }
  if (!std::is_sorted(candidates.begin(), candidates.end()) ||
      std::adjacent_find(candidates.begin(), candidates.end()) !=
          candidates.end() ||
      std::any_of(candidates.begin(), candidates.end(),
                  [](const Digest256& value) { return zero(value); })) {
    return Result<Selection>::failure(Errc::corrupt_repository);
  }

  std::optional<Selection> selected;
  bool selected_ambiguous = false;
  std::size_t invalid = 0;
  for (const auto& candidate : candidates) {
    CandidateView view(repository, candidate);
    auto verified = backup::sink::verify_repository(view, trust, false);
    if (!verified) {
      if (transient(verified.error().code)) {
        return Result<Selection>::failure(
            Errc::repository_io, 0,
            std::string(backup::sink::to_string(verified.error().code)));
      }
      ++invalid;
      continue;
    }
    if (verified.value().roots.empty()) {
      ++invalid;
      continue;
    }
    const auto& newest = verified.value().roots.back();
    auto root_bytes = load_object(repository, newest.selected_root);
    if (!root_bytes) {
      if (root_bytes.error().code == Errc::repository_io) {
        return Result<Selection>::failure(Errc::repository_io, 0,
                                          root_bytes.error().detail);
      }
      ++invalid;
      continue;
    }
    auto root = backup::inventory::decode_root(root_bytes.value());
    if (!root || root.value().state.cluster_uuid != expected_source_cluster ||
        root.value().state.boundary.namespace_sequence !=
            newest.namespace_sequence) {
      ++invalid;
      continue;
    }
    Selection current{candidate,
                      newest.selected_root,
                      root.value().state,
                      newest.entries,
                      verified.value().roots.size(),
                      0,
                      verified.value().bytes_verified};
    if (!selected || current.state.boundary.namespace_sequence >
                         selected->state.boundary.namespace_sequence) {
      selected = std::move(current);
      selected_ambiguous = false;
    } else if (current.state.boundary.namespace_sequence ==
                   selected->state.boundary.namespace_sequence &&
               current.manifest_digest != selected->manifest_digest) {
      selected_ambiguous = true;
    }
  }
  if (!selected) {
    return Result<Selection>::failure(Errc::no_valid_chain, invalid);
  }
  if (selected_ambiguous) {
    return Result<Selection>::failure(Errc::ambiguous_chain);
  }
  selected->invalid_candidates = invalid;
  return Result<Selection>::success(std::move(*selected));
}

Result<Cluster> Cluster::make_active(Uuid cluster_uuid,
                                     std::uint64_t configuration_epoch,
                                     Digest256 credential_key_id,
                                     Digest256 fencing_key_id,
                                     std::uint32_t topology_nodes) {
  if (!valid_topology(topology_nodes)) {
    return Result<Cluster>::failure(Errc::unsupported_topology);
  }
  if (zero(cluster_uuid) || configuration_epoch == 0 ||
      zero(credential_key_id) || zero(fencing_key_id) ||
      credential_key_id == fencing_key_id) {
    return Result<Cluster>::failure(Errc::invalid_argument);
  }
  Cluster result;
  result.phase_ = Phase::serving;
  result.topology_nodes_ = topology_nodes;
  result.cluster_uuid_ = cluster_uuid;
  result.configuration_epoch_ = configuration_epoch;
  result.credential_key_id_ = credential_key_id;
  result.fencing_key_id_ = fencing_key_id;
  return Result<Cluster>::success(std::move(result));
}

Result<Cluster> Cluster::make_empty(std::uint32_t topology_nodes) {
  if (!valid_topology(topology_nodes)) {
    return Result<Cluster>::failure(Errc::unsupported_topology);
  }
  Cluster result;
  result.topology_nodes_ = topology_nodes;
  return Result<Cluster>::success(std::move(result));
}

ClusterStatus Cluster::status() const {
  return {phase_,
          topology_nodes_,
          cluster_uuid_,
          restored_source_cluster_,
          configuration_epoch_,
          credential_key_id_,
          fencing_key_id_,
          selected_manifest_,
          selected_root_,
          restoration_id_,
          restored_state_
              ? restored_state_->boundary.namespace_sequence
              : 0,
          imported_.size(),
          restored_entries_.size(),
          committed_mutations_};
}

Result<Credential> Cluster::current_credential() const {
  if (phase_ != Phase::serving) {
    return Result<Credential>::failure(Errc::not_serving);
  }
  return Result<Credential>::success(
      {cluster_uuid_, configuration_epoch_, credential_key_id_});
}

Result<MutationReceipt> Cluster::authorize_and_apply(
    const MutationRequest& request) {
  if (!known(request.kind) || zero(request.operation_id)) {
    return Result<MutationReceipt>::failure(Errc::invalid_argument);
  }
  if (phase_ != Phase::serving) {
    return Result<MutationReceipt>::failure(Errc::not_serving);
  }
  const Credential current{cluster_uuid_, configuration_epoch_,
                           credential_key_id_};
  if (request.credential != current) {
    return Result<MutationReceipt>::failure(Errc::stale_credential);
  }
  if (!applied_operations_.insert(request.operation_id).second) {
    return Result<MutationReceipt>::success(
        {false, committed_mutations_});
  }
  if (committed_mutations_ == std::numeric_limits<std::uint64_t>::max()) {
    applied_operations_.erase(request.operation_id);
    return Result<MutationReceipt>::failure(Errc::epoch_exhausted);
  }
  ++committed_mutations_;
  return Result<MutationReceipt>::success({true, committed_mutations_});
}

const std::optional<BoundState>& Cluster::restored_state() const noexcept {
  return restored_state_;
}

const std::vector<Entry>& Cluster::restored_entries() const noexcept {
  return restored_entries_;
}

Result<bool> Cluster::fence(const Digest256& restoration_id) {
  if (zero(restoration_id)) {
    return Result<bool>::failure(Errc::invalid_argument);
  }
  if (phase_ == Phase::fenced) {
    return restoration_id_ == restoration_id
               ? Result<bool>::success(false)
               : Result<bool>::failure(Errc::conflict);
  }
  if (phase_ != Phase::serving || zero(cluster_uuid_) ||
      configuration_epoch_ == 0) {
    return Result<bool>::failure(Errc::not_serving);
  }
  phase_ = Phase::fenced;
  restoration_id_ = restoration_id;
  return Result<bool>::success(true);
}

Result<bool> Cluster::begin_restore(
    const Selection& selection, const Digest256& restoration_id,
    const Uuid& new_cluster_uuid, std::uint64_t new_epoch,
    const Digest256& new_credential_key, const Digest256& new_fencing_key) {
  if (phase_ != Phase::empty) {
    return same_restore(status(), selection, restoration_id, new_cluster_uuid,
                        new_epoch, new_credential_key, new_fencing_key)
               ? Result<bool>::success(false)
               : Result<bool>::failure(Errc::target_not_empty);
  }
  if (!imported_.empty() || restored_state_ || !restored_entries_.empty() ||
      !zero(cluster_uuid_) || configuration_epoch_ != 0 ||
      zero(new_cluster_uuid) || new_epoch == 0 ||
      zero(new_credential_key) || zero(new_fencing_key) ||
      new_credential_key == new_fencing_key) {
    return Result<bool>::failure(Errc::target_not_empty);
  }
  phase_ = Phase::restoring;
  cluster_uuid_ = new_cluster_uuid;
  restored_source_cluster_ = selection.state.cluster_uuid;
  configuration_epoch_ = new_epoch;
  credential_key_id_ = new_credential_key;
  fencing_key_id_ = new_fencing_key;
  selected_manifest_ = selection.manifest_digest;
  selected_root_ = selection.selected_root;
  restoration_id_ = restoration_id;
  restored_state_ = selection.state;
  restored_entries_ = selection.entries;
  return Result<bool>::success(true);
}

Result<bool> Cluster::import_object(
    const Entry& entry, std::span<const std::uint8_t> bytes) {
  if (phase_ != Phase::restoring && phase_ != Phase::read_only &&
      phase_ != Phase::serving) {
    return Result<bool>::failure(Errc::not_serving);
  }
  if (bytes.size() != entry.byte_length ||
      backup::inventory::digest(bytes) != entry.content_digest) {
    return Result<bool>::failure(Errc::incomplete);
  }
  const auto found = imported_.find(entry.logical_id);
  if (found != imported_.end()) {
    return found->second == entry ? Result<bool>::success(false)
                                  : Result<bool>::failure(Errc::conflict);
  }
  if (phase_ != Phase::restoring) {
    return Result<bool>::failure(Errc::incomplete);
  }
  imported_.emplace(entry.logical_id, entry);
  return Result<bool>::success(true);
}

Result<bool> Cluster::reconcile(const Selection& selection) {
  if (!same_restore(status(), selection, restoration_id_, cluster_uuid_,
                    configuration_epoch_, credential_key_id_,
                    fencing_key_id_) ||
      !restored_state_ || *restored_state_ != selection.state ||
      backup::inventory::validate_state(*restored_state_) !=
          backup::inventory::Errc::none) {
    return Result<bool>::failure(Errc::conflict);
  }
  if (phase_ == Phase::read_only || phase_ == Phase::serving) {
    return Result<bool>::success(false);
  }
  if (phase_ != Phase::restoring || imported_.size() != selection.entries.size()) {
    return Result<bool>::failure(Errc::incomplete);
  }
  for (const auto& entry : selection.entries) {
    const auto found = imported_.find(entry.logical_id);
    if (found == imported_.end() || found->second != entry) {
      return Result<bool>::failure(Errc::incomplete);
    }
  }
  phase_ = Phase::read_only;
  return Result<bool>::success(true);
}

Result<bool> Cluster::activate(const Selection& selection) {
  if (!same_restore(status(), selection, restoration_id_, cluster_uuid_,
                    configuration_epoch_, credential_key_id_,
                    fencing_key_id_)) {
    return Result<bool>::failure(Errc::conflict);
  }
  if (phase_ == Phase::serving) return Result<bool>::success(false);
  if (phase_ != Phase::read_only || imported_.size() != selection.entries.size()) {
    return Result<bool>::failure(Errc::incomplete);
  }
  phase_ = Phase::serving;
  return Result<bool>::success(true);
}

Result<BootstrapReport> Engine::bootstrap(
    const backup::sink::Protocol& repository,
    const backup::exporter::RootVerifier& trust,
    const BootstrapRequest& request, Cluster& source,
    Cluster& replacement) const {
  if (zero(request.operation_id) || zero(request.rotation_entropy)) {
    return Result<BootstrapReport>::failure(Errc::invalid_argument);
  }
  const auto source_status = source.status();
  if (!valid_topology(source_status.topology_nodes) ||
      !valid_topology(replacement.status().topology_nodes) ||
      zero(source_status.cluster_uuid) || source_status.configuration_epoch == 0 ||
      zero(source_status.credential_key_id) ||
      zero(source_status.fencing_key_id)) {
    return Result<BootstrapReport>::failure(Errc::source_mismatch);
  }
  auto objectives = evaluate_objectives(request.timing);
  if (!objectives) {
    return Result<BootstrapReport>::failure(objectives.error().code);
  }
  if (!objectives.value().rpo_target_met) {
    return Result<BootstrapReport>::failure(Errc::rpo_exceeded);
  }
  auto selection =
      select_newest_valid(repository, trust, source_status.cluster_uuid);
  if (!selection) {
    return Result<BootstrapReport>::failure(
        selection.error().code, selection.error().index,
        selection.error().detail);
  }
  if (source_status.configuration_epoch ==
      std::numeric_limits<std::uint64_t>::max()) {
    return Result<BootstrapReport>::failure(Errc::epoch_exhausted);
  }
  const std::uint64_t new_epoch = source_status.configuration_epoch + 1;
  const auto restoration_id =
      derive("harnessfs.restore.operation.v1", request, source_status,
             selection.value());
  const auto cluster_material =
      derive("harnessfs.restore.cluster.v1", request, source_status,
             selection.value());
  const auto new_cluster = uuid_from(cluster_material);
  const auto new_credential =
      derive("harnessfs.restore.credentials.v1", request, source_status,
             selection.value());
  const auto new_fencing =
      derive("harnessfs.restore.fencing.v1", request, source_status,
             selection.value());
  if (zero(restoration_id) || zero(new_cluster) ||
      new_cluster == source_status.cluster_uuid || zero(new_credential) ||
      zero(new_fencing) || new_credential == new_fencing ||
      new_credential == source_status.credential_key_id ||
      new_credential == source_status.fencing_key_id ||
      new_fencing == source_status.credential_key_id ||
      new_fencing == source_status.fencing_key_id) {
    return Result<BootstrapReport>::failure(Errc::key_reuse);
  }

  const auto target_status = replacement.status();
  if (target_status.phase != Phase::empty &&
      !same_restore(target_status, selection.value(), restoration_id,
                    new_cluster, new_epoch, new_credential, new_fencing)) {
    return Result<BootstrapReport>::failure(Errc::target_not_empty);
  }
  if (source_status.phase != Phase::serving &&
      !(source_status.phase == Phase::fenced &&
        source_status.restoration_id == restoration_id)) {
    return Result<BootstrapReport>::failure(Errc::conflict);
  }

  bool changed = false;
  auto fenced = source.fence(restoration_id);
  if (!fenced) {
    return Result<BootstrapReport>::failure(fenced.error().code);
  }
  changed = changed || fenced.value();
  if (request.interrupt_after_source_fence) {
    return Result<BootstrapReport>::failure(Errc::interrupted);
  }
  auto begun = replacement.begin_restore(
      selection.value(), restoration_id, new_cluster, new_epoch,
      new_credential, new_fencing);
  if (!begun) {
    return Result<BootstrapReport>::failure(begun.error().code);
  }
  changed = changed || begun.value();

  std::size_t imported_this_attempt = 0;
  for (std::size_t index = 0; index != selection.value().entries.size();
       ++index) {
    const auto& entry = selection.value().entries[index];
    auto object = load_object(repository, entry.content_digest);
    if (!object) {
      return Result<BootstrapReport>::failure(object.error().code, index,
                                               object.error().detail);
    }
    auto imported = replacement.import_object(entry, object.value());
    if (!imported) {
      return Result<BootstrapReport>::failure(imported.error().code, index);
    }
    changed = changed || imported.value();
    if (imported.value()) ++imported_this_attempt;
    if (request.interrupt_after_imported_objects &&
        imported_this_attempt >= *request.interrupt_after_imported_objects) {
      return Result<BootstrapReport>::failure(Errc::interrupted, index);
    }
  }
  auto reconciled = replacement.reconcile(selection.value());
  if (!reconciled) {
    return Result<BootstrapReport>::failure(reconciled.error().code);
  }
  changed = changed || reconciled.value();
  auto activated = replacement.activate(selection.value());
  if (!activated) {
    return Result<BootstrapReport>::failure(activated.error().code);
  }
  changed = changed || activated.value();

  return Result<BootstrapReport>::success(
      {changed,
       std::move(selection).value(),
       objectives.value(),
       {new_cluster, new_epoch, new_credential},
       new_fencing,
       restoration_id,
       replacement.status().imported_objects,
       replacement.status().topology_nodes});
}

bool unified_restore_engines_contract() noexcept {
  return backup_restore::kMinimumCommunityTopology ==
             kMinimumCommunityTopology &&
         backup_restore::kMaximumCommunityTopology ==
             kMaximumCommunityTopology &&
         backup_restore::kMetadataRpoTargetSeconds ==
             kMetadataRpoTargetSeconds &&
         quorum_salvage::to_errno(quorum_salvage::Errc::read_only_recovery) ==
             EROFS &&
         quorum_salvage::to_errno(quorum_salvage::Errc::epoch_fenced) == ESTALE;
}

}  // namespace harnessfs::restore
