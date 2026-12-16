#include <harnessfs/git/views/repository_workspace_v2.hpp>

#include <harnessfs/platform/crypto/blake3.hpp>
#include <harnessfs/platform/crypto/ed25519.hpp>

#include <algorithm>
#include <cerrno>
#include <chrono>
#include <cstring>
#include <set>
#include <sstream>

namespace harnessfs::git::views {
namespace {

constexpr std::size_t kWorkspaceCmdBodyFixedBytes =
    16U + 16U + 4U + 8U + 1U + 2U + 32U + 32U + 8U + 17U;

using WsPairResult =
    ViewsResult<std::pair<OverlayWorkspaceDescriptorV21, std::string>>;

[[nodiscard]] Bytes to_bytes(std::string_view sv) {
  return Bytes(reinterpret_cast<const Byte*>(sv.data()),
               reinterpret_cast<const Byte*>(sv.data()) + sv.size());
}

[[nodiscard]] std::optional<Bytes> parse_hex_bytes(std::string_view hex) {
  if ((hex.size() % 2U) != 0U) return std::nullopt;
  auto nib = [](char c) -> int {
    if (c >= '0' && c <= '9') return c - '0';
    if (c >= 'a' && c <= 'f') return 10 + (c - 'a');
    if (c >= 'A' && c <= 'F') return 10 + (c - 'A');
    return -1;
  };
  Bytes out;
  out.reserve(hex.size() / 2U);
  for (std::size_t i = 0U; i < hex.size(); i += 2U) {
    const int hi = nib(hex[i]), lo = nib(hex[i + 1U]);
    if (hi < 0 || lo < 0) return std::nullopt;
    out.push_back(static_cast<Byte>((hi << 4) | lo));
  }
  return out;
}

[[nodiscard]] std::optional<Digest256> parse_digest_hex(std::string_view hex) {
  if (hex.size() != 64U) return std::nullopt;
  const auto b = parse_hex_bytes(hex);
  if (!b.has_value() || b->size() != 32U) return std::nullopt;
  Digest256 d{};
  std::copy(b->begin(), b->end(), d.begin());
  return d;
}

[[nodiscard]] std::optional<Uuid> parse_uuid_canonical(std::string_view s) {
  std::string compact;
  compact.reserve(32U);
  for (const char c : s) {
    if (c != '-') compact.push_back(c);
  }
  if (compact.size() != 32U) return std::nullopt;
  const auto b = parse_hex_bytes(compact);
  if (!b.has_value() || b->size() != 16U) return std::nullopt;
  Uuid u{};
  std::copy(b->begin(), b->end(), u.begin());
  return u;
}

[[nodiscard]] std::string entry_kind_str(format::w6::HfdtEntryKind k) noexcept {
  switch (k) {
    case format::w6::HfdtEntryKind::file: return "file";
    case format::w6::HfdtEntryKind::symlink: return "symlink";
    case format::w6::HfdtEntryKind::dir: return "dir";
    case format::w6::HfdtEntryKind::gitlink: return "gitlink";
  }
  return "unknown";
}

[[nodiscard]] std::string diff_kind_str(tree::HfdtDiffKind k) noexcept {
  switch (k) {
    case tree::HfdtDiffKind::added: return "added";
    case tree::HfdtDiffKind::removed: return "removed";
    case tree::HfdtDiffKind::modified: return "modified";
  }
  return "modified";
}

[[nodiscard]] ViewsResult<format::w6::CollabEventV21> sign_hfev_event_helper(
    format::w6::CollabEventUnsignedV21 body, format::w6::HfevSigAlg sig_alg,
    std::span<const Byte, 32> seed) {
  if (sig_alg == format::w6::HfevSigAlg::ed25519) {
    auto res = format::w6::sign_hfev_ed25519_v21(std::move(body), seed);
    if (!res) {
      return ViewsResult<format::w6::CollabEventV21>::failure(
          ViewsErrc::format_invalid, "Ed25519 HFEV signing failed");
    }
    return ViewsResult<format::w6::CollabEventV21>::success(std::move(res.value()));
  }
  const auto kp = platform::crypto::ed25519_from_seed(seed);
  if (!kp) {
    return ViewsResult<format::w6::CollabEventV21>::failure(
        ViewsErrc::invalid_argument, "invalid Ed25519 seed for SSHSIG");
  }
  auto res =
      review::sign_hfev_sshsig_v21(std::move(body), seed, kp.value().public_key);
  if (!res) {
    return ViewsResult<format::w6::CollabEventV21>::failure(
        ViewsErrc::format_invalid, res.error().detail);
  }
  return ViewsResult<format::w6::CollabEventV21>::success(std::move(res.value()));
}

[[nodiscard]] std::uint64_t elapsed_ms_since(
    std::chrono::steady_clock::time_point t0) noexcept {
  const auto dt = std::chrono::duration_cast<std::chrono::milliseconds>(
      std::chrono::steady_clock::now() - t0);
  return dt.count() < 0 ? 0ULL : static_cast<std::uint64_t>(dt.count());
}

[[nodiscard]] CliActionResult make_cli_failure(
    std::string command, const AuthorityScope& scope,
    std::chrono::steady_clock::time_point t0, ViewsErrc code, std::string msg,
    std::string data_json = "{}") {
  CliActionResult out;
  out.error = {code, 0, std::move(msg)};
  out.envelope.command = std::move(command);
  out.envelope.ok = false;
  out.envelope.exit_code = views_errc_to_cli_exit(code);
  out.envelope.error_code = views_errc_name(code);
  out.envelope.authority_scope = scope;
  out.envelope.cluster_epoch = scope.authority_epoch;
  out.envelope.elapsed_ms = elapsed_ms_since(t0);
  out.envelope.data_json = std::move(data_json);
  out.json = encode_cli_v21_envelope_json(out.envelope);
  return out;
}

}  // namespace

std::uint64_t VirtualRepositoryViewTable::intern_virtual_ino_locked(
    const Uuid& repository_id, std::string_view virtual_rel_path) {
  const std::pair<Uuid, std::string> key{repository_id, std::string(virtual_rel_path)};
  if (const auto it = path_to_vino_.find(key); it != path_to_vino_.end()) {
    return it->second;
  }
  if (path_to_vino_.size() >= max_cached_nodes_ && !insertion_fifo_.empty()) {
    path_to_vino_.erase(insertion_fifo_.front());
    insertion_fifo_.erase(insertion_fifo_.begin());
  }
  const std::uint64_t vino = make_virtual_ino(next_virtual_id_++);
  path_to_vino_[key] = vino;
  insertion_fifo_.push_back(key);
  return vino;
}

std::size_t VirtualRepositoryViewTable::cached_node_count() const noexcept {
  std::lock_guard<std::mutex> lock(mu_);
  return path_to_vino_.size();
}

ViewsError VirtualRepositoryViewTable::attempt_write_or_mutate(
    std::string_view virtual_rel_path) const noexcept {
  if (virtual_rel_path.starts_with(".hfs/") || virtual_rel_path == ".hfs") {
    return {ViewsErrc::read_only_virtual_view, EROFS,
            ".hfs/repository/* virtual namespace is strictly read-only (EROFS)"};
  }
  return {ViewsErrc::invalid_argument, EINVAL, "not a .hfs virtual path"};
}

ViewsResult<VirtualRepoNodeView> VirtualRepositoryViewTable::lookup_and_read(
    const Uuid& repository_id, std::string_view virtual_rel_path,
    const publication::RepositoryTxnStateMachine& state_machine,
    const tree::HfcmCommitDag& commit_dag,
    const review::HfevEventLogEngine& hfev_engine,
    const checks::HfgpD4ArtifactPinTracker& d4_pins,
    const train::MergeTrainCoordinatorV21* train_coord) {
  std::string_view norm = virtual_rel_path;
  while (!norm.empty() && norm.front() == '/') norm.remove_prefix(1U);
  while (!norm.empty() && norm.back() == '/') norm.remove_suffix(1U);
  if (norm != ".hfs/repository" && !norm.starts_with(".hfs/repository/")) {
    return ViewsResult<VirtualRepoNodeView>::failure(
        ViewsErrc::not_found, "unknown virtual repository path", ENOENT);
  }

  VirtualRepoNodeView node;
  {
    std::lock_guard<std::mutex> lock(mu_);
    node.virtual_ino = intern_virtual_ino_locked(repository_id, norm);
  }
  node.virtual_path = to_bytes(norm);

  if (norm == ".hfs/repository") {
    node.kind = VirtualRepoEntryKind::directory;
    node.mode = 0555U;
    node.children = {to_bytes("artifacts"), to_bytes("checks"),
                     to_bytes("commits"), to_bytes("merge-requests"),
                     to_bytes("refs")};
    return ViewsResult<VirtualRepoNodeView>::success(std::move(node));
  }

  const std::string_view sub = norm.substr(16U);
  if (sub == "refs") {
    node.kind = VirtualRepoEntryKind::directory;
    node.mode = 0555U;
    std::ostringstream js;
    js << "{\"refs\":[";
    const auto refs = state_machine.list_refs(repository_id);
    for (std::size_t i = 0U; i < refs.size(); ++i) {
      node.children.push_back(refs[i].ref_name);
      if (i > 0U) js << ",";
      js << "{\"path_b64\":" << json_quote_string(encode_base64(refs[i].ref_name))
         << ",\"commit_id\":" << json_quote_string(format_hex_lower(refs[i].commit_id))
         << ",\"ref_generation\":" << json_u64_decimal_string(refs[i].ref_generation) << "}";
    }
    js << "]}";
    node.payload = to_bytes(js.str());
    return ViewsResult<VirtualRepoNodeView>::success(std::move(node));
  }
  if (sub.starts_with("refs/")) {
    const auto r = state_machine.get_ref(repository_id, to_bytes(sub.substr(5U)));
    if (!r.has_value()) {
      return ViewsResult<VirtualRepoNodeView>::failure(ViewsErrc::not_found, "ref not found", ENOENT);
    }
    node.kind = VirtualRepoEntryKind::regular_file;
    node.mode = 0444U;
    std::ostringstream js;
    js << "{\"path_b64\":" << json_quote_string(encode_base64(r->ref_name))
       << ",\"commit_id\":" << json_quote_string(format_hex_lower(r->commit_id))
       << ",\"ref_generation\":" << json_u64_decimal_string(r->ref_generation) << "}";
    node.payload = to_bytes(js.str());
    return ViewsResult<VirtualRepoNodeView>::success(std::move(node));
  }
  if (sub == "commits") {
    node.kind = VirtualRepoEntryKind::directory;
    node.mode = 0555U;
    std::set<Digest256> seen;
    for (const auto& r : state_machine.list_refs(repository_id)) {
      if (const auto anc = commit_dag.topological_ancestors(r.commit_id); anc) {
        for (const auto& cid : anc.value()) seen.insert(cid);
      }
    }
    for (const auto& cid : seen) node.children.push_back(to_bytes(format_hex_lower(cid)));
    return ViewsResult<VirtualRepoNodeView>::success(std::move(node));
  }
  if (sub.starts_with("commits/")) {
    const auto cid = parse_digest_hex(sub.substr(8U));
    if (!cid.has_value()) {
      return ViewsResult<VirtualRepoNodeView>::failure(ViewsErrc::not_found, "bad commit hex", ENOENT);
    }
    const auto crec = commit_dag.get_commit(*cid);
    if (!crec || crec.value().repository_id != repository_id) {
      return ViewsResult<VirtualRepoNodeView>::failure(ViewsErrc::not_found, "commit not found", ENOENT);
    }
    node.kind = VirtualRepoEntryKind::regular_file;
    node.mode = 0444U;
    const auto& c = crec.value();
    std::ostringstream js;
    js << "{\"commit_id\":" << json_quote_string(format_hex_lower(*cid))
       << ",\"tree_root\":" << json_quote_string(format_hex_lower(c.tree_root))
       << ",\"scope_kind\":"
       << json_quote_string(c.scope_kind == format::w6::HfcmScopeKind::subtree ? "subtree" : "repository")
       << ",\"scope_path_b64\":" << json_quote_string(encode_base64(c.scope_path))
       << ",\"parents\":[";
    for (std::size_t i = 0U; i < c.parents.size(); ++i) {
      if (i > 0U) js << ",";
      js << json_quote_string(format_hex_lower(c.parents[i]));
    }
    js << "]}";
    node.payload = to_bytes(js.str());
    return ViewsResult<VirtualRepoNodeView>::success(std::move(node));
  }
  if (sub == "merge-requests") {
    node.kind = VirtualRepoEntryKind::directory;
    node.mode = 0555U;
    for (const auto& [k, v] : hfev_engine.materialized_cf_kv()) {
      (void)v;
      if (k.size() == 33U && k[0] == Byte{0x44U} &&
          std::memcmp(k.data() + 1U, repository_id.data(), 16U) == 0) {
        Uuid mrid{};
        std::copy_n(k.data() + 17U, 16U, mrid.begin());
        node.children.push_back(to_bytes(format_uuid_canonical(mrid)));
      }
    }
    return ViewsResult<VirtualRepoNodeView>::success(std::move(node));
  }
  if (sub.starts_with("merge-requests/")) {
    const auto mrid = parse_uuid_canonical(sub.substr(15U));
    if (!mrid.has_value()) {
      return ViewsResult<VirtualRepoNodeView>::failure(ViewsErrc::not_found, "bad MR uuid", ENOENT);
    }
    const auto mr = hfev_engine.get_merge_request(repository_id, *mrid);
    if (!mr.has_value()) {
      return ViewsResult<VirtualRepoNodeView>::failure(ViewsErrc::not_found, "MR not found", ENOENT);
    }
    const auto threads = hfev_engine.list_review_threads(repository_id, *mrid);
    const auto approvals = hfev_engine.list_approvals(repository_id, *mrid);
    node.kind = VirtualRepoEntryKind::regular_file;
    node.mode = 0444U;
    std::ostringstream js;
    js << "{\"mr_id\":" << json_quote_string(format_uuid_canonical(*mrid))
       << ",\"src_ref_b64\":" << json_quote_string(encode_base64(mr->source_ref))
       << ",\"dst_ref_b64\":" << json_quote_string(encode_base64(mr->target_ref))
       << ",\"head_commit\":" << json_quote_string(format_hex_lower(mr->current_head_commit))
       << ",\"revision\":" << json_u64_decimal_string(mr->revision)
       << ",\"thread_count\":" << json_u64_decimal_string(threads.size())
       << ",\"approval_count\":" << json_u64_decimal_string(approvals.size()) << "}";
    node.payload = to_bytes(js.str());
    return ViewsResult<VirtualRepoNodeView>::success(std::move(node));
  }
  if (sub == "checks") {
    node.kind = VirtualRepoEntryKind::directory;
    node.mode = 0555U;
    const auto checks = hfev_engine.list_checks(repository_id);
    std::ostringstream js;
    js << "{\"checks\":[";
    for (std::size_t i = 0U; i < checks.size(); ++i) {
      const std::string jid = format_uuid_canonical(checks[i].job_id);
      node.children.push_back(to_bytes(jid));
      if (i > 0U) js << ",";
      js << "{\"job_id\":" << json_quote_string(jid)
         << ",\"attempt\":" << json_u64_decimal_string(checks[i].attempt)
         << ",\"train_gen\":" << json_u64_decimal_string(checks[i].train_gen)
         << ",\"exit_status\":" << checks[i].exit_status << "}";
    }
    js << "]";
    if (train_coord != nullptr) {
      if (const auto mt = train_coord->get_train_state(repository_id, to_bytes("refs/heads/main")); mt) {
        js << ",\"main_train_generation\":" << json_u64_decimal_string(mt->train_generation)
           << ",\"main_train_depth\":" << json_u64_decimal_string(mt->queue.size());
      }
    }
    js << "}";
    node.payload = to_bytes(js.str());
    return ViewsResult<VirtualRepoNodeView>::success(std::move(node));
  }
  if (sub == "artifacts") {
    node.kind = VirtualRepoEntryKind::directory;
    node.mode = 0555U;
    node.children = {to_bytes("inventory.json")};
    return ViewsResult<VirtualRepoNodeView>::success(std::move(node));
  }
  if (sub == "artifacts/inventory.json") {
    node.kind = VirtualRepoEntryKind::regular_file;
    node.mode = 0444U;
    std::ostringstream js;
    js << "{\"pinned_manifest_count\":" << json_u64_decimal_string(d4_pins.pinned_manifest_count())
       << ",\"d4_inventory_merkle_root\":"
       << json_quote_string(format_hex_lower(d4_pins.compute_d4_inventory_merkle_root())) << "}";
    node.payload = to_bytes(js.str());
    return ViewsResult<VirtualRepoNodeView>::success(std::move(node));
  }
  return ViewsResult<VirtualRepoNodeView>::failure(ViewsErrc::not_found, "virtual entry not found", ENOENT);
}

RepositoryWorkspaceV2Service::RepositoryWorkspaceV2Service(
    const AuthorityScope& scope, tree::HfdtTreeStore& tree_store,
    tree::HfcmCommitDag& commit_dag, merge::MergeBlobStorePort& blob_store,
    publication::RepositoryTxnStateMachine& state_machine,
    publication::PublicationCoordinatorV2& publication_coordinator,
    review::HfevEventLogEngine& hfev_engine,
    checks::HfgpD4ArtifactPinTracker& d4_pins,
    train::MergeTrainCoordinatorV21* train_coordinator) noexcept
    : scope_(scope), tree_store_(tree_store), commit_dag_(commit_dag),
      blob_store_(blob_store), state_machine_(state_machine),
      publication_coordinator_(publication_coordinator),
      hfev_engine_(hfev_engine), d4_pins_(d4_pins),
      train_coordinator_(train_coordinator) {}

platform::ports::w6::GitLimitsV21 RepositoryWorkspaceV2Service::active_limits()
    const noexcept {
  return platform::ports::w6::GitLimitsV21{};
}

platform::ports::Result<platform::ports::w6::RepositoryWorkspaceDescriptorV21>
RepositoryWorkspaceV2Service::create_workspace(const AuthorityScope& scope,
                                               const Uuid& repository_id,
                                               const Digest256& base_commit_id) {
  using R = platform::ports::Result<platform::ports::w6::RepositoryWorkspaceDescriptorV21>;
  if (scope != scope_) return R::failure(platform::ports::PortErrc::stale_epoch, "scope mismatch");
  const auto res = workspace_create(repository_id, base_commit_id);
  if (!res) {
    return R::failure(res.error().code == ViewsErrc::not_found
                          ? platform::ports::PortErrc::not_found
                          : platform::ports::PortErrc::invalid_argument,
                      res.error().detail);
  }
  const auto& d = res.value().first;
  return R::success({d.repository_id, d.workspace_uuid, d.slot_id,
                     d.slot_generation, d.base_commit_id, d.base_tree_id});
}

platform::ports::Result<Digest256> RepositoryWorkspaceV2Service::commit_tree(
    const AuthorityScope& scope, const format::w6::CommitRecordV21& commit) {
  if (scope != scope_) {
    return platform::ports::Result<Digest256>::failure(platform::ports::PortErrc::stale_epoch);
  }
  const auto res = commit_dag_.ingest_commit(commit, true, &tree_store_);
  if (!res) {
    return platform::ports::Result<Digest256>::failure(platform::ports::PortErrc::invalid_argument);
  }
  return platform::ports::Result<Digest256>::success(res.value());
}

platform::ports::Result<Digest256>
RepositoryWorkspaceV2Service::append_collab_event(
    const AuthorityScope& scope, const format::w6::CollabEventV21& event) {
  if (scope != scope_) {
    return platform::ports::Result<Digest256>::failure(platform::ports::PortErrc::stale_epoch);
  }
  const auto eid = format::w6::compute_hfev_event_id_v21(event);
  if (!eid) {
    return platform::ports::Result<Digest256>::failure(platform::ports::PortErrc::corrupt_data);
  }
  return platform::ports::Result<Digest256>::success(eid.value());
}

std::uint64_t RepositoryWorkspaceV2Service::bump_exposed_generation_locked(
    std::uint64_t exposed_ino) {
  return ++exposed_generations_[exposed_ino];
}

ViewsResult<std::uint32_t>
RepositoryWorkspaceV2Service::allocate_overlay_slot_locked() {
  if (!recycled_slots_.empty()) {
    const std::uint32_t slot = recycled_slots_.back();
    recycled_slots_.pop_back();
    return ViewsResult<std::uint32_t>::success(slot);
  }
  if (next_fresh_slot_ > kMaxOverlaySlotId) {
    return ViewsResult<std::uint32_t>::failure(
        ViewsErrc::overlay_slots_exhausted, "20-bit overlay slot pool exhausted", ENOSPC);
  }
  return ViewsResult<std::uint32_t>::success(next_fresh_slot_++);
}

Digest256 RepositoryWorkspaceV2Service::make_mr_stream_id(
    const Uuid& repository_id, const Uuid& mr_id) const noexcept {
  platform::crypto::Blake3Hasher h;
  h.update("HFS-MR-STREAM-v2.1");
  h.update(repository_id);
  h.update(mr_id);
  return h.finalize();
}

std::uint64_t RepositoryWorkspaceV2Service::next_mr_stream_seq_locked(
    const Digest256& stream_id, std::optional<Digest256>& prev_out) const {
  const auto it = mr_stream_tips_.find(stream_id);
  if (it == mr_stream_tips_.end()) {
    prev_out = std::nullopt;
    return 0ULL;
  }
  prev_out = it->second.second;
  return it->second.first + 1ULL;
}

void RepositoryWorkspaceV2Service::record_mr_stream_tip_locked(
    const Digest256& stream_id, std::uint64_t seq, const Digest256& event_id) {
  mr_stream_tips_[stream_id] = {seq, event_id};
}

WsPairResult RepositoryWorkspaceV2Service::workspace_create(
    const Uuid& repository_id, const Digest256& base_commit_id,
    std::span<const Byte> active_ref_name) {
  const auto t0 = std::chrono::steady_clock::now();
  const auto crec = commit_dag_.get_commit(base_commit_id);
  if (!crec || crec.value().repository_id != repository_id) {
    return WsPairResult::failure(ViewsErrc::not_found, "base commit not found", ENOENT);
  }
  const Digest256 base_tree = crec.value().tree_root;
  const auto root_node = tree_store_.get_node(base_tree);
  if (!root_node) {
    return WsPairResult::failure(ViewsErrc::not_found, "base HFDT tree missing", ENOENT);
  }
  if (root_node.value().subtree_entries > kMaxLowerIdentity42) {
    return WsPairResult::failure(ViewsErrc::overflow_42bit_rank, "42-bit rank overflow", EOVERFLOW);
  }
  const std::size_t cmd_bytes = kWorkspaceCmdBodyFixedBytes + active_ref_name.size();
  if (cmd_bytes > kMaxWorkspaceCommandBodyBytes) {
    return WsPairResult::failure(ViewsErrc::command_body_too_large, "cmd body > 512 B");
  }

  OverlayWorkspaceDescriptorV21 desc;
  {
    std::lock_guard<std::mutex> lock(mu_);
    const auto slot_res = allocate_overlay_slot_locked();
    if (!slot_res) return WsPairResult::failure(slot_res.error());
    const std::uint32_t slot = slot_res.value();
    const std::uint64_t slot_gen = ++slot_generations_[slot];
    const std::uint64_t seq = next_ws_seq_++;

    platform::crypto::Blake3Hasher wh;
    wh.update("HFS-WS-UUID-v2.1");
    wh.update(repository_id);
    wh.update(base_commit_id);
    wh.update_le64(seq);
    const Digest256 wd = wh.finalize();
    std::copy_n(wd.begin(), 16U, desc.workspace_uuid.begin());

    desc.repository_id = repository_id;
    desc.slot_id = slot;
    desc.slot_generation = slot_gen;
    desc.base_commit_id = base_commit_id;
    desc.base_tree_id = base_tree;
    desc.lower_identity_count = root_node.value().subtree_entries;
    desc.active_ref_name.assign(active_ref_name.begin(), active_ref_name.end());
    desc.encoded_command_body_bytes = cmd_bytes;
    workspaces_[desc.workspace_uuid] = WorkspaceRecord{desc, {}};
  }

  std::ostringstream dj;
  dj << "{\"workspace_uuid\":" << json_quote_string(format_uuid_canonical(desc.workspace_uuid))
     << ",\"repository_id\":" << json_quote_string(format_uuid_canonical(desc.repository_id))
     << ",\"overlay_slot_id\":" << json_u64_decimal_string(desc.slot_id)
     << ",\"slot_generation\":" << json_u64_decimal_string(desc.slot_generation)
     << ",\"base_commit_id\":" << json_quote_string(format_hex_lower(desc.base_commit_id))
     << ",\"base_tree_id\":" << json_quote_string(format_hex_lower(desc.base_tree_id))
     << ",\"lower_identity_count\":" << json_u64_decimal_string(desc.lower_identity_count)
     << ",\"command_body_bytes\":" << json_u64_decimal_string(desc.encoded_command_body_bytes)
     << ",\"payload_bytes_copied\":\"0\"}";

  CliV21Envelope env{"workspace.create", true, CliV21ExitCode::ok, {}, scope_,
                     scope_.authority_epoch, 0ULL, elapsed_ms_since(t0), dj.str()};
  return WsPairResult::success({desc, encode_cli_v21_envelope_json(env)});
}

WsPairResult RepositoryWorkspaceV2Service::workspace_fork(
    const Uuid& source_workspace_uuid) {
  const auto t0 = std::chrono::steady_clock::now();
  OverlayWorkspaceDescriptorV21 desc;
  {
    std::lock_guard<std::mutex> lock(mu_);
    const auto it = workspaces_.find(source_workspace_uuid);
    if (it == workspaces_.end()) {
      return WsPairResult::failure(ViewsErrc::not_found, "source workspace not found", ENOENT);
    }
    const auto slot_res = allocate_overlay_slot_locked();
    if (!slot_res) return WsPairResult::failure(slot_res.error());
    const std::uint32_t slot = slot_res.value();
    const std::uint64_t slot_gen = ++slot_generations_[slot];
    const std::uint64_t seq = next_ws_seq_++;

    const auto& src = it->second;
    desc = src.desc;
    platform::crypto::Blake3Hasher wh;
    wh.update("HFS-WS-FORK-v2.1");
    wh.update(source_workspace_uuid);
    wh.update_le64(seq);
    const Digest256 wd = wh.finalize();
    std::copy_n(wd.begin(), 16U, desc.workspace_uuid.begin());
    desc.slot_id = slot;
    desc.slot_generation = slot_gen;
    desc.forked_from_workspace = source_workspace_uuid;

    WorkspaceRecord child{desc, {}};
    for (const auto& [path, mut] : src.staged) {
      WorkspaceStagedMutation cm = mut;
      if (is_overlay_exposed_ino(cm.exposed_ino)) {
        cm.exposed_ino = make_overlay_exposed_ino(slot, lower_identity_from_ino(cm.exposed_ino));
        cm.exposed_generation = bump_exposed_generation_locked(cm.exposed_ino);
      }
      child.staged.emplace(path, std::move(cm));
    }
    workspaces_.emplace(desc.workspace_uuid, std::move(child));
  }

  std::ostringstream dj;
  dj << "{\"workspace_uuid\":" << json_quote_string(format_uuid_canonical(desc.workspace_uuid))
     << ",\"forked_from\":" << json_quote_string(format_uuid_canonical(source_workspace_uuid))
     << ",\"overlay_slot_id\":" << json_u64_decimal_string(desc.slot_id)
     << ",\"slot_generation\":" << json_u64_decimal_string(desc.slot_generation)
     << ",\"base_commit_id\":" << json_quote_string(format_hex_lower(desc.base_commit_id))
     << ",\"payload_bytes_copied\":\"0\"}";

  CliV21Envelope env{"workspace.fork", true, CliV21ExitCode::ok, {}, scope_,
                     scope_.authority_epoch, 0ULL, elapsed_ms_since(t0), dj.str()};
  return WsPairResult::success({desc, encode_cli_v21_envelope_json(env)});
}

ViewsError RepositoryWorkspaceV2Service::workspace_drop(const Uuid& workspace_uuid) {
  std::lock_guard<std::mutex> lock(mu_);
  const auto it = workspaces_.find(workspace_uuid);
  if (it == workspaces_.end()) return {ViewsErrc::not_found, ENOENT, "workspace not found"};
  recycled_slots_.push_back(it->second.desc.slot_id);
  workspaces_.erase(it);
  return {};
}

std::optional<OverlayWorkspaceDescriptorV21>
RepositoryWorkspaceV2Service::get_workspace(const Uuid& workspace_uuid) const {
  std::lock_guard<std::mutex> lock(mu_);
  const auto it = workspaces_.find(workspace_uuid);
  return it == workspaces_.end() ? std::nullopt : std::optional(it->second.desc);
}

ViewsResult<WorkspaceLookupView>
RepositoryWorkspaceV2Service::lookup_workspace_path(
    const Uuid& workspace_uuid, std::span<const Byte> repo_path) const {
  if (const auto chk = split_and_validate_contained_path(repo_path); !chk) {
    return ViewsResult<WorkspaceLookupView>::failure(chk.error());
  }
  const Bytes path_key(repo_path.begin(), repo_path.end());
  OverlayWorkspaceDescriptorV21 desc;
  std::optional<WorkspaceStagedMutation> staged_opt;
  {
    std::lock_guard<std::mutex> lock(mu_);
    const auto it = workspaces_.find(workspace_uuid);
    if (it == workspaces_.end()) {
      return ViewsResult<WorkspaceLookupView>::failure(ViewsErrc::not_found, "workspace not found", ENOENT);
    }
    desc = it->second.desc;
    if (const auto mit = it->second.staged.find(path_key); mit != it->second.staged.end()) {
      staged_opt = mit->second;
    }
  }
  if (staged_opt.has_value()) {
    if (staged_opt->deleted) {
      return ViewsResult<WorkspaceLookupView>::failure(ViewsErrc::not_found, "deleted in overlay", ENOENT);
    }
    return ViewsResult<WorkspaceLookupView>::success(
        {path_key, staged_opt->entry_kind, staged_opt->executable, staged_opt->blob_cid,
         staged_opt->exposed_ino, staged_opt->exposed_generation, staged_opt->backing_ino, true});
  }

  const auto lower_opt = tree_store_.lookup_path(desc.base_tree_id, repo_path);
  if (!lower_opt || !lower_opt.value().has_value()) {
    return ViewsResult<WorkspaceLookupView>::failure(ViewsErrc::not_found, "path not in lower tree", ENOENT);
  }
  const auto rank_res = tree_store_.resolve_preorder_rank(desc.base_tree_id, repo_path);
  if (!rank_res || rank_res.value() > kMaxLowerIdentity42) {
    return ViewsResult<WorkspaceLookupView>::failure(ViewsErrc::overflow_42bit_rank, "42-bit rank error", EOVERFLOW);
  }
  const std::uint64_t exposed_ino = make_overlay_exposed_ino(desc.slot_id, rank_res.value());
  std::uint64_t persisted_gen = desc.slot_generation;
  {
    std::lock_guard<std::mutex> lock(mu_);
    if (const auto git = exposed_generations_.find(exposed_ino); git != exposed_generations_.end()) {
      persisted_gen = git->second;
    }
  }
  const auto& ev = lower_opt.value().value();
  return ViewsResult<WorkspaceLookupView>::success(
      {path_key, ev.entry_kind, ev.executable, ev.target_digest, exposed_ino,
       persisted_gen, std::nullopt, false});
}

ViewsResult<std::vector<Bytes>>
RepositoryWorkspaceV2Service::readdir_workspace_dir(
    const Uuid& workspace_uuid, std::span<const Byte> dir_rel_path) const {
  if (!dir_rel_path.empty()) {
    if (const auto chk = split_and_validate_contained_path(dir_rel_path); !chk) {
      return ViewsResult<std::vector<Bytes>>::failure(chk.error());
    }
  }
  OverlayWorkspaceDescriptorV21 desc;
  std::map<Bytes, WorkspaceStagedMutation> staged_copy;
  {
    std::lock_guard<std::mutex> lock(mu_);
    const auto it = workspaces_.find(workspace_uuid);
    if (it == workspaces_.end()) {
      return ViewsResult<std::vector<Bytes>>::failure(ViewsErrc::not_found, "workspace not found", ENOENT);
    }
    desc = it->second.desc;
    staged_copy = it->second.staged;
  }

  std::set<Bytes> names;
  Digest256 dir_id = desc.base_tree_id;
  bool lower_ok = true;
  if (!dir_rel_path.empty()) {
    const auto sub = tree_store_.extract_subtree(desc.base_tree_id, dir_rel_path);
    if (!sub) lower_ok = false;
    else dir_id = sub.value();
  }
  if (lower_ok) {
    if (const auto ents = tree_store_.list_entries(dir_id); ents) {
      for (const auto& ev : ents.value()) {
        if (!is_forbidden_git_or_hfs_segment(ev.name)) names.insert(ev.name);
      }
    }
  }
  Bytes pfx(dir_rel_path.begin(), dir_rel_path.end());
  if (!pfx.empty()) pfx.push_back(Byte{'/'});
  for (const auto& [full_p, mut] : staged_copy) {
    if (full_p.size() <= pfx.size() || !std::equal(pfx.begin(), pfx.end(), full_p.begin())) continue;
    const auto slash_it = std::find(full_p.begin() + static_cast<std::ptrdiff_t>(pfx.size()),
                                    full_p.end(), Byte{'/'});
    const Bytes child(full_p.begin() + static_cast<std::ptrdiff_t>(pfx.size()), slash_it);
    if (slash_it == full_p.end() && mut.deleted) names.erase(child);
    else if (!mut.deleted && !is_forbidden_git_or_hfs_segment(child)) names.insert(child);
  }
  names.erase(to_bytes(".hfs"));
  return ViewsResult<std::vector<Bytes>>::success(std::vector<Bytes>(names.begin(), names.end()));
}

ViewsResult<WorkspaceLookupView> RepositoryWorkspaceV2Service::stage_write_file(
    const Uuid& workspace_uuid, std::span<const Byte> repo_path,
    std::span<const Byte> logical_bytes, std::uint8_t executable) {
  if (const auto chk = split_and_validate_contained_path(repo_path); !chk) {
    return ViewsResult<WorkspaceLookupView>::failure(chk.error());
  }
  const auto cid_res = blob_store_.store_merged_blob(logical_bytes);
  if (!cid_res) return ViewsResult<WorkspaceLookupView>::failure(ViewsErrc::io_error, cid_res.error().detail);
  const Bytes path_key(repo_path.begin(), repo_path.end());

  std::lock_guard<std::mutex> lock(mu_);
  const auto it = workspaces_.find(workspace_uuid);
  if (it == workspaces_.end()) {
    return ViewsResult<WorkspaceLookupView>::failure(ViewsErrc::not_found, "workspace not found", ENOENT);
  }
  auto& ws = it->second;
  std::uint64_t exposed_ino = 0ULL, backing_ino = 0ULL;
  if (const auto prev = ws.staged.find(path_key);
      prev != ws.staged.end() && prev->second.exposed_ino != 0ULL) {
    exposed_ino = prev->second.exposed_ino;
    backing_ino = prev->second.backing_ino ? prev->second.backing_ino : next_canonical_ino_++;
  } else {
    backing_ino = next_canonical_ino_++;
    const auto lr = tree_store_.resolve_preorder_rank(ws.desc.base_tree_id, repo_path);
    exposed_ino = (lr && lr.value() <= kMaxLowerIdentity42)
                      ? make_overlay_exposed_ino(ws.desc.slot_id, lr.value())
                      : backing_ino;
  }
  const std::uint64_t exposed_gen = bump_exposed_generation_locked(exposed_ino);
  WorkspaceStagedMutation mut{false, format::w6::HfdtEntryKind::file,
                              static_cast<std::uint8_t>(executable ? 1U : 0U),
                              cid_res.value(), {}, logical_bytes.size(),
                              exposed_ino, exposed_gen, backing_ino};
  ws.staged[path_key] = mut;
  return ViewsResult<WorkspaceLookupView>::success(
      {path_key, mut.entry_kind, mut.executable, mut.blob_cid, exposed_ino,
       exposed_gen, backing_ino, true});
}

ViewsResult<WorkspaceLookupView> RepositoryWorkspaceV2Service::stage_write_symlink(
    const Uuid& workspace_uuid, std::span<const Byte> repo_path,
    std::span<const Byte> raw_target_bytes) {
  if (const auto chk = split_and_validate_contained_path(repo_path); !chk) {
    return ViewsResult<WorkspaceLookupView>::failure(chk.error());
  }
  if (raw_target_bytes.empty()) {
    return ViewsResult<WorkspaceLookupView>::failure(ViewsErrc::invalid_argument, "empty symlink target");
  }
  const auto cid_res = blob_store_.store_merged_blob(raw_target_bytes);
  if (!cid_res) return ViewsResult<WorkspaceLookupView>::failure(ViewsErrc::io_error, cid_res.error().detail);
  const Bytes path_key(repo_path.begin(), repo_path.end());

  std::lock_guard<std::mutex> lock(mu_);
  const auto it = workspaces_.find(workspace_uuid);
  if (it == workspaces_.end()) {
    return ViewsResult<WorkspaceLookupView>::failure(ViewsErrc::not_found, "workspace not found", ENOENT);
  }
  auto& ws = it->second;
  const std::uint64_t backing_ino = next_canonical_ino_++;
  const auto lr = tree_store_.resolve_preorder_rank(ws.desc.base_tree_id, repo_path);
  const std::uint64_t exposed_ino =
      (lr && lr.value() <= kMaxLowerIdentity42)
          ? make_overlay_exposed_ino(ws.desc.slot_id, lr.value())
          : backing_ino;
  const std::uint64_t exposed_gen = bump_exposed_generation_locked(exposed_ino);
  WorkspaceStagedMutation mut{false, format::w6::HfdtEntryKind::symlink, 0U,
                              cid_res.value(), {}, raw_target_bytes.size(),
                              exposed_ino, exposed_gen, backing_ino};
  ws.staged[path_key] = mut;
  return ViewsResult<WorkspaceLookupView>::success(
      {path_key, mut.entry_kind, 0U, mut.blob_cid, exposed_ino, exposed_gen,
       backing_ino, true});
}

ViewsError RepositoryWorkspaceV2Service::stage_delete_path(
    const Uuid& workspace_uuid, std::span<const Byte> repo_path) {
  if (const auto chk = split_and_validate_contained_path(repo_path); !chk) return chk.error();
  std::lock_guard<std::mutex> lock(mu_);
  const auto it = workspaces_.find(workspace_uuid);
  if (it == workspaces_.end()) return {ViewsErrc::not_found, ENOENT, "workspace not found"};
  WorkspaceStagedMutation del;
  del.deleted = true;
  it->second.staged[Bytes(repo_path.begin(), repo_path.end())] = del;
  return {};
}

ViewsResult<std::string> RepositoryWorkspaceV2Service::repo_status_json(
    const Uuid& workspace_uuid) const {
  const auto t0 = std::chrono::steady_clock::now();
  OverlayWorkspaceDescriptorV21 desc;
  std::map<Bytes, WorkspaceStagedMutation> staged_copy;
  {
    std::lock_guard<std::mutex> lock(mu_);
    const auto it = workspaces_.find(workspace_uuid);
    if (it == workspaces_.end()) {
      return ViewsResult<std::string>::failure(ViewsErrc::not_found, "workspace not found", ENOENT);
    }
    desc = it->second.desc;
    staged_copy = it->second.staged;
  }

  std::ostringstream dj;
  dj << "{\"workspace_uuid\":" << json_quote_string(format_uuid_canonical(desc.workspace_uuid))
     << ",\"base_commit_id\":" << json_quote_string(format_hex_lower(desc.base_commit_id))
     << ",\"staged_count\":" << json_u64_decimal_string(staged_copy.size())
     << ",\"changes\":[";
  std::size_t idx = 0U;
  for (const auto& [path, mut] : staged_copy) {
    if (idx++ > 0U) dj << ",";
    const auto lower = tree_store_.lookup_path(desc.base_tree_id, path);
    const char* st = mut.deleted ? "deleted"
                                 : ((lower && lower.value().has_value()) ? "modified" : "added");
    dj << "{\"path_b64\":" << json_quote_string(encode_base64(path))
       << ",\"status\":" << json_quote_string(st)
       << ",\"entry_kind\":" << json_quote_string(entry_kind_str(mut.entry_kind))
       << ",\"exposed_ino\":" << json_u64_decimal_string(mut.exposed_ino)
       << ",\"exposed_generation\":" << json_u64_decimal_string(mut.exposed_generation)
       << ",\"logical_bytes\":" << json_u64_decimal_string(mut.logical_bytes)
       << ",\"blob_cid\":" << json_quote_string(format_hex_lower(mut.blob_cid)) << "}";
  }
  dj << "]}";
  CliV21Envelope env{"repo.status", true, CliV21ExitCode::ok, {}, scope_,
                     scope_.authority_epoch, 0ULL, elapsed_ms_since(t0), dj.str()};
  return ViewsResult<std::string>::success(encode_cli_v21_envelope_json(env));
}

ViewsResult<WorkspaceCommitResult> RepositoryWorkspaceV2Service::repo_commit(
    const WorkspaceCommitRequest& req) {
  const auto t0 = std::chrono::steady_clock::now();
  if (req.target_ref_name.empty()) {
    return ViewsResult<WorkspaceCommitResult>::failure(ViewsErrc::invalid_argument, "target_ref_name required");
  }
  OverlayWorkspaceDescriptorV21 desc;
  std::map<Bytes, WorkspaceStagedMutation> staged_copy;
  std::uint64_t pub_seq = 0ULL;
  {
    std::lock_guard<std::mutex> lock(mu_);
    const auto it = workspaces_.find(req.workspace_uuid);
    if (it == workspaces_.end()) {
      return ViewsResult<WorkspaceCommitResult>::failure(ViewsErrc::not_found, "workspace not found", ENOENT);
    }
    desc = it->second.desc;
    staged_copy = it->second.staged;
    pub_seq = next_pub_req_seq_++;
  }

  Digest256 new_tree = desc.base_tree_id;
  for (const auto& [path, mut] : staged_copy) {
    if (mut.deleted) {
      const auto er = tree_store_.erase_path(new_tree, path, false);
      if (!er) return ViewsResult<WorkspaceCommitResult>::failure(ViewsErrc::format_invalid, "HFDT erase failed");
      new_tree = er.value();
    } else {
      tree::HfdtEntrySpec spec{
          {}, mut.entry_kind,
          static_cast<std::uint8_t>(mut.entry_kind == format::w6::HfdtEntryKind::file ? mut.executable : 0U),
          mut.blob_cid, mut.gitlink_oid};
      const auto ur = tree_store_.upsert_path(new_tree, path, spec);
      if (!ur) return ViewsResult<WorkspaceCommitResult>::failure(ViewsErrc::format_invalid, "HFDT upsert failed");
      new_tree = ur.value();
    }
  }

  const auto cur_ref = state_machine_.get_ref(desc.repository_id, req.target_ref_name);
  format::w6::CommitRecordV21 rec;
  rec.required_features = format::w6::kForgeDagMask;
  rec.repository_id = desc.repository_id;
  rec.tree_root = new_tree;
  rec.parents = {desc.base_commit_id};
  rec.scope_kind = req.scope_kind;
  rec.scope_path = req.scope_path;
  rec.author_record = req.author_record;
  rec.committer_record = req.committer_record;
  rec.authored_s = req.authored_s;
  rec.authored_off_m = req.authored_off_m;
  rec.committed_s = req.committed_s;
  rec.committed_off_m = req.committed_off_m;
  rec.message_object = req.message_object;

  bool did_subtree_rebase = false;
  Digest256 commit_id{}, final_tree = new_tree;
  publication::PublicationRequestV2 pub_req;
  pub_req.repository_id = desc.repository_id;
  pub_req.authority_scope = scope_;
  pub_req.principal_id = req.principal_id;
  pub_req.session_incarnation = req.session_incarnation;
  pub_req.client_uuid = req.client_uuid;
  pub_req.request_sequence = pub_seq;
  pub_req.capability_token = req.capability_token;
  pub_req.now_unix_s = req.now_unix_s;
  pub_req.flush_filewrite_leases = req.flush_filewrite_leases;
  pub_req.expected_policy_root = req.expected_policy_root;
  pub_req.expected_security_root = req.expected_security_root;

  if (req.scope_kind == format::w6::HfcmScopeKind::subtree) {
    const auto base_sub = tree_store_.extract_subtree(desc.base_tree_id, req.scope_path);
    if (!base_sub) {
      return ViewsResult<WorkspaceCommitResult>::failure(ViewsErrc::invalid_argument, "base subtree missing");
    }
    rec.base_subtree = base_sub.value();
    if (cur_ref.has_value() && cur_ref->commit_id != desc.base_commit_id) {
      const auto head_crec = commit_dag_.get_commit(cur_ref->commit_id);
      if (!head_crec) {
        return ViewsResult<WorkspaceCommitResult>::failure(ViewsErrc::not_found, "head commit missing");
      }
      pub_req.subtree_auto_rebase = publication::SubtreeAutoRebaseSpec{
          req.target_ref_name, cur_ref->ref_generation, rec, desc.base_commit_id,
          cur_ref->commit_id, head_crec.value().tree_root,
          req.expected_policy_root, req.expected_policy_root};
      did_subtree_rebase = true;
    }
  }

  if (!did_subtree_rebase) {
    const auto cid_res = commit_dag_.ingest_commit(rec, true, &tree_store_);
    if (!cid_res) return ViewsResult<WorkspaceCommitResult>::failure(ViewsErrc::format_invalid, "commit ingest failed");
    commit_id = cid_res.value();
    pub_req.commits_to_stage.push_back(rec);
    if (const auto nodes = tree_store_.export_reachable_nodes(new_tree, true); nodes) {
      pub_req.hfdt_nodes_to_stage = nodes.value();
    }
    format::w6::RefUpdateV2 ru;
    ru.ref_name = req.target_ref_name;
    ru.op = cur_ref.has_value() ? format::w6::RefUpdateOp::cas : format::w6::RefUpdateOp::create;
    if (cur_ref.has_value()) {
      ru.expected_old_commit = cur_ref->commit_id;
      ru.expected_ref_gen = cur_ref->ref_generation;
    }
    ru.new_commit = commit_id;
    ru.expected_policy_root = req.expected_policy_root;
    pub_req.ref_updates.push_back(std::move(ru));
  }

  const auto pub_res = publication_coordinator_.publish(pub_req);
  if (!pub_res) {
    const auto perr = pub_res.error().code;
    const ViewsErrc mapped =
        (perr == publication::PublicationErrc::cas_conflict)
            ? ViewsErrc::cas_or_merge_conflict
            : ((perr == publication::PublicationErrc::unauthenticated ||
                perr == publication::PublicationErrc::permission_denied)
                   ? ViewsErrc::permission_denied
                   : ViewsErrc::format_invalid);
    return ViewsResult<WorkspaceCommitResult>::failure(mapped, pub_res.error().detail);
  }

  const auto& po = pub_res.value();
  if (po.subtree_rebase.has_value()) {
    commit_id = po.subtree_rebase->rebased_commit_id;
    final_tree = po.subtree_rebase->rebased_repo_tree_root;
  }
  const std::uint64_t new_ref_gen =
      po.commit_result.ref_generations.empty() ? 0ULL : po.commit_result.ref_generations.front();
  {
    std::lock_guard<std::mutex> lock(mu_);
    if (auto it = workspaces_.find(req.workspace_uuid); it != workspaces_.end()) {
      it->second.desc.base_commit_id = commit_id;
      it->second.desc.base_tree_id = final_tree;
      if (const auto rn = tree_store_.get_node(final_tree); rn) {
        it->second.desc.lower_identity_count = rn.value().subtree_entries;
      }
      it->second.staged.clear();
    }
  }

  std::ostringstream dj;
  dj << "{\"workspace_uuid\":" << json_quote_string(format_uuid_canonical(req.workspace_uuid))
     << ",\"ref_path_b64\":" << json_quote_string(encode_base64(req.target_ref_name))
     << ",\"commit_id\":" << json_quote_string(format_hex_lower(commit_id))
     << ",\"tree_id\":" << json_quote_string(format_hex_lower(final_tree))
     << ",\"ref_generation\":" << json_u64_decimal_string(new_ref_gen)
     << ",\"subtree_auto_rebased\":" << (did_subtree_rebase ? "true" : "false") << "}";
  CliV21Envelope env{"repo.commit", true, CliV21ExitCode::ok, {}, scope_,
                     scope_.authority_epoch, po.commit_result.committed_index,
                     elapsed_ms_since(t0), dj.str()};
  return ViewsResult<WorkspaceCommitResult>::success(
      {commit_id, final_tree, new_ref_gen, po.commit_result.committed_index,
       did_subtree_rebase, encode_cli_v21_envelope_json(env)});
}

ViewsResult<std::pair<tree::HfdtDiffReport, std::string>>
RepositoryWorkspaceV2Service::repo_diff_commits(
    const Uuid& repository_id, const Digest256& old_commit_id,
    const Digest256& new_commit_id) const {
  const auto t0 = std::chrono::steady_clock::now();
  const auto old_c = commit_dag_.get_commit(old_commit_id);
  const auto new_c = commit_dag_.get_commit(new_commit_id);
  if (!old_c || !new_c || old_c.value().repository_id != repository_id ||
      new_c.value().repository_id != repository_id) {
    return ViewsResult<std::pair<tree::HfdtDiffReport, std::string>>::failure(
        ViewsErrc::not_found, "diff commit not found", ENOENT);
  }
  const auto diff_res =
      tree_store_.diff_trees(old_c.value().tree_root, new_c.value().tree_root);
  if (!diff_res) {
    return ViewsResult<std::pair<tree::HfdtDiffReport, std::string>>::failure(
        ViewsErrc::format_invalid, "HFDT tree diff failed");
  }
  const auto& rep = diff_res.value();
  std::ostringstream dj;
  dj << "{\"old_commit_id\":" << json_quote_string(format_hex_lower(old_commit_id))
     << ",\"new_commit_id\":" << json_quote_string(format_hex_lower(new_commit_id))
     << ",\"visited_nodes\":" << json_u64_decimal_string(rep.visited_nodes)
     << ",\"skipped_identical_subtrees\":" << json_u64_decimal_string(rep.skipped_identical_subtrees)
     << ",\"changes\":[";
  for (std::size_t i = 0U; i < rep.changes.size(); ++i) {
    if (i > 0U) dj << ",";
    dj << "{\"path_b64\":" << json_quote_string(encode_base64(rep.changes[i].path))
       << ",\"kind\":" << json_quote_string(diff_kind_str(rep.changes[i].kind)) << "}";
  }
  dj << "]}";
  CliV21Envelope env{"repo.diff", true, CliV21ExitCode::ok, {}, scope_,
                     scope_.authority_epoch, 0ULL, elapsed_ms_since(t0), dj.str()};
  return ViewsResult<std::pair<tree::HfdtDiffReport, std::string>>::success(
      {rep, encode_cli_v21_envelope_json(env)});
}

namespace {

[[nodiscard]] ViewsResult<review::AppendedHfevOutcome> sign_and_append_mr_event(
    const AuthorityScope& scope, review::HfevEventLogEngine& hfev,
    const Uuid& repo_id, const Digest256& stream_id, std::uint64_t seq,
    const std::optional<Digest256>& prev_ev, const Digest256& actor_key_id,
    std::uint64_t actor_key_epoch, std::span<const Byte, 32> seed,
    format::w6::HfevSigAlg sig_alg, const Digest256& policy_root,
    std::uint64_t issued_ns, const review::HfevTypedPayloadV21& payload) {
  const auto enc_p = review::encode_typed_hfev_payload(payload);
  if (!enc_p) {
    return ViewsResult<review::AppendedHfevOutcome>::failure(
        ViewsErrc::format_invalid, enc_p.error().detail);
  }
  format::w6::CollabEventUnsignedV21 body;
  body.event_kind = review::payload_event_kind(payload);
  body.origin_cluster_uuid = scope.cluster_uuid;
  body.repository_id = repo_id;
  body.authority_scope = scope.authority_scope_id;
  body.authority_epoch = scope.authority_epoch;
  body.stream_id = stream_id;
  body.stream_sequence = seq;
  body.previous_event = prev_ev;
  body.actor_key_id = actor_key_id;
  body.actor_key_epoch = actor_key_epoch;
  body.payload_digest = format::w6::compute_hfev_payload_digest_v21(body.event_kind, enc_p.value());
  body.policy_root = policy_root;
  body.issued_ns = issued_ns;

  const auto signed_ev = sign_hfev_event_helper(body, sig_alg, seed);
  if (!signed_ev) return ViewsResult<review::AppendedHfevOutcome>::failure(signed_ev.error());
  const auto app = hfev.append_event(signed_ev.value(), payload);
  if (!app) {
    return ViewsResult<review::AppendedHfevOutcome>::failure(
        ViewsErrc::permission_denied, app.error().detail);
  }
  return ViewsResult<review::AppendedHfevOutcome>::success(app.value());
}

}  // namespace

CliActionResult RepositoryWorkspaceV2Service::mr_create(const MrCreateCliRequest& req) {
  const auto t0 = std::chrono::steady_clock::now();
  const Digest256 stream_id = make_mr_stream_id(req.repository_id, req.mr_id);
  std::optional<Digest256> prev_ev;
  std::uint64_t seq = 0ULL;
  {
    std::lock_guard<std::mutex> lock(mu_);
    seq = next_mr_stream_seq_locked(stream_id, prev_ev);
  }
  format::w6::HfevMrCreatedPayload payload{
      req.mr_id, req.source_ref, req.target_ref, req.head_commit_id, req.title_digest};
  const auto app = sign_and_append_mr_event(
      scope_, hfev_engine_, req.repository_id, stream_id, seq, prev_ev,
      req.actor_key_id, req.actor_key_epoch, req.actor_ed25519_seed,
      req.sig_alg, req.policy_root, req.issued_ns, payload);
  if (!app) return make_cli_failure("mr.create", scope_, t0, app.error().code, app.error().detail);
  {
    std::lock_guard<std::mutex> lock(mu_);
    record_mr_stream_tip_locked(stream_id, app.value().stream_sequence, app.value().event_id);
  }
  std::ostringstream dj;
  dj << "{\"mr_id\":" << json_quote_string(format_uuid_canonical(req.mr_id))
     << ",\"event_id\":" << json_quote_string(format_hex_lower(app.value().event_id))
     << ",\"stream_sequence\":" << json_u64_decimal_string(app.value().stream_sequence)
     << ",\"src_ref_b64\":" << json_quote_string(encode_base64(req.source_ref))
     << ",\"dst_ref_b64\":" << json_quote_string(encode_base64(req.target_ref)) << "}";
  CliActionResult out;
  out.primary_digest = app.value().event_id;
  out.envelope = {"mr.create", true, CliV21ExitCode::ok, {}, scope_,
                  scope_.authority_epoch, 0ULL, elapsed_ms_since(t0), dj.str()};
  out.json = encode_cli_v21_envelope_json(out.envelope);
  return out;
}

CliActionResult RepositoryWorkspaceV2Service::mr_review(const MrReviewCliRequest& req) {
  const auto t0 = std::chrono::steady_clock::now();
  if (const auto chk = split_and_validate_contained_path(req.new_path); !chk) {
    return make_cli_failure("mr.review", scope_, t0, chk.error().code, chk.error().detail);
  }
  const auto blob_res = blob_store_.read_blob(req.blob_id);
  if (!blob_res) return make_cli_failure("mr.review", scope_, t0, ViewsErrc::not_found, "missing blob");

  const Digest256 stream_id = make_mr_stream_id(req.repository_id, req.mr_id);
  std::optional<Digest256> prev_ev;
  std::uint64_t seq = 0ULL;
  {
    std::lock_guard<std::mutex> lock(mu_);
    seq = next_mr_stream_seq_locked(stream_id, prev_ev);
  }
  format::w6::HfevReviewCommentPayload payload{
      req.mr_id, req.new_path, req.head_commit_id, req.line_start, req.body_digest};
  const auto app = sign_and_append_mr_event(
      scope_, hfev_engine_, req.repository_id, stream_id, seq, prev_ev,
      req.actor_key_id, req.actor_key_epoch, req.actor_ed25519_seed,
      req.sig_alg, req.policy_root, req.issued_ns, payload);
  if (!app) return make_cli_failure("mr.review", scope_, t0, app.error().code, app.error().detail);
  {
    std::lock_guard<std::mutex> lock(mu_);
    record_mr_stream_tip_locked(stream_id, app.value().stream_sequence, app.value().event_id);
  }
  const auto anchor = review::create_review_anchor_v2(
      req.repository_id, req.mr_id, app.value().event_id, req.base_commit_id,
      req.start_commit_id, req.head_commit_id, req.old_path, req.new_path,
      req.line_start, req.line_end, std::nullopt, req.blob_id, blob_res.value());
  if (!anchor) return make_cli_failure("mr.review", scope_, t0, ViewsErrc::invalid_argument, anchor.error().detail);

  std::ostringstream dj;
  dj << "{\"mr_id\":" << json_quote_string(format_uuid_canonical(req.mr_id))
     << ",\"comment_event_id\":" << json_quote_string(format_hex_lower(app.value().event_id))
     << ",\"path_b64\":" << json_quote_string(encode_base64(req.new_path))
     << ",\"line_start\":" << json_u64_decimal_string(req.line_start)
     << ",\"line_end\":" << json_u64_decimal_string(req.line_end)
     << ",\"context_digest\":" << json_quote_string(format_hex_lower(anchor.value().context_digest)) << "}";
  CliActionResult out;
  out.primary_digest = app.value().event_id;
  out.review_anchor = anchor.value();
  out.envelope = {"mr.review", true, CliV21ExitCode::ok, {}, scope_,
                  scope_.authority_epoch, 0ULL, elapsed_ms_since(t0), dj.str()};
  out.json = encode_cli_v21_envelope_json(out.envelope);
  return out;
}

CliActionResult RepositoryWorkspaceV2Service::mr_approve(const MrApproveCliRequest& req) {
  const auto t0 = std::chrono::steady_clock::now();
  const auto kp = platform::crypto::ed25519_from_seed(req.actor_ed25519_seed);
  if (!kp) return make_cli_failure("mr.approve", scope_, t0, ViewsErrc::invalid_argument, "bad seed");

  policy::ApprovalBindingClaimsV21 claims{
      scope_.cluster_uuid, req.repository_id, req.mr_id, req.mr_revision,
      req.base_commit_id, req.head_commit_id, req.candidate_tree_id,
      req.policy_root, scope_.authority_scope_id, scope_.authority_epoch,
      req.approver_principal_id, req.actor_key_id, req.actor_key_epoch,
      req.issued_ns / 1000000000ULL};
  const auto att = policy::sign_approval_attestation_v21(
      claims, req.sig_alg, req.actor_ed25519_seed, kp.value().public_key);
  if (!att) return make_cli_failure("mr.approve", scope_, t0, ViewsErrc::format_invalid, att.error().detail);

  const Digest256 stream_id = make_mr_stream_id(req.repository_id, req.mr_id);
  std::optional<Digest256> prev_ev;
  std::uint64_t seq = 0ULL;
  {
    std::lock_guard<std::mutex> lock(mu_);
    seq = next_mr_stream_seq_locked(stream_id, prev_ev);
  }
  format::w6::HfevApprovalGrantedPayload payload{
      req.mr_id, req.head_commit_id, req.candidate_tree_id, req.codeowners_epoch};
  const auto app = sign_and_append_mr_event(
      scope_, hfev_engine_, req.repository_id, stream_id, seq, prev_ev,
      req.actor_key_id, req.actor_key_epoch, req.actor_ed25519_seed,
      req.sig_alg, req.policy_root, req.issued_ns, payload);
  if (!app) return make_cli_failure("mr.approve", scope_, t0, app.error().code, app.error().detail);
  {
    std::lock_guard<std::mutex> lock(mu_);
    record_mr_stream_tip_locked(stream_id, app.value().stream_sequence, app.value().event_id);
  }

  std::ostringstream dj;
  dj << "{\"mr_id\":" << json_quote_string(format_uuid_canonical(req.mr_id))
     << ",\"approval_event_id\":" << json_quote_string(format_hex_lower(app.value().event_id))
     << ",\"mr_revision\":" << json_u64_decimal_string(req.mr_revision)
     << ",\"codeowners_epoch\":" << json_u64_decimal_string(req.codeowners_epoch) << "}";
  CliActionResult out;
  out.primary_digest = app.value().event_id;
  out.signed_approval = att.value();
  out.envelope = {"mr.approve", true, CliV21ExitCode::ok, {}, scope_,
                  scope_.authority_epoch, 0ULL, elapsed_ms_since(t0), dj.str()};
  out.json = encode_cli_v21_envelope_json(out.envelope);
  return out;
}

CliActionResult RepositoryWorkspaceV2Service::mr_merge(const MrMergeCliRequest& req) {
  const auto t0 = std::chrono::steady_clock::now();
  if (req.use_merge_train && train_coordinator_ != nullptr) {
    train::TrainEnqueueRequestV21 enq{
        req.repository_id, req.target_ref, req.mr_id, req.mr_revision,
        req.mr_author_principal_id, req.mr_base_commit_id, req.mr_head_commit_id,
        req.mr_candidate_tree_id, req.approvals};
    const auto step = train_coordinator_->enqueue_merge_request(enq, req.creds, req.now_unix_s);
    if (!step) {
      return make_cli_failure(
          "mr.merge", scope_, t0,
          step.error().code == train::TrainErrc::policy_rejected
              ? ViewsErrc::permission_denied : ViewsErrc::cas_or_merge_conflict,
          step.error().detail);
    }
    std::ostringstream dj;
    dj << "{\"mr_id\":" << json_quote_string(format_uuid_canonical(req.mr_id))
       << ",\"mode\":\"merge_train\",\"train_generation\":"
       << json_u64_decimal_string(step.value().train_generation)
       << ",\"active_queue_depth\":" << json_u64_decimal_string(step.value().active_queue_depth)
       << ",\"promotions\":" << json_u64_decimal_string(step.value().promotions.size())
       << ",\"evictions\":" << json_u64_decimal_string(step.value().evictions.size()) << "}";
    CliActionResult out;
    out.train_report = step.value();
    std::uint64_t ridx = 0ULL;
    if (!step.value().promotions.empty()) {
      out.primary_digest = step.value().promotions.front().promoted_commit_id;
      ridx = step.value().promotions.front().committed_raft_index;
    }
    out.envelope = {"mr.merge", true, CliV21ExitCode::ok, {}, scope_,
                    scope_.authority_epoch, ridx, elapsed_ms_since(t0), dj.str()};
    out.json = encode_cli_v21_envelope_json(out.envelope);
    return out;
  }

  const auto cur_ref = state_machine_.get_ref(req.repository_id, req.target_ref);
  if (!cur_ref.has_value()) {
    return make_cli_failure("mr.merge", scope_, t0, ViewsErrc::not_found, "target ref missing");
  }
  merge::TreeMergeOptionsV21 mopts;
  mopts.repository_id = req.repository_id;
  const auto mres = merge::merge_hfcm_commits_3way_v21(
      tree_store_, commit_dag_, blob_store_, cur_ref->commit_id, req.mr_head_commit_id, mopts);
  if (!mres) return make_cli_failure("mr.merge", scope_, t0, ViewsErrc::format_invalid, mres.error().detail);
  if (!mres.value().clean) {
    std::ostringstream cj;
    cj << "{\"mr_id\":" << json_quote_string(format_uuid_canonical(req.mr_id))
       << ",\"conflict_count\":"
       << json_u64_decimal_string(mres.value().conflict.has_value()
                                      ? mres.value().conflict->conflicts.size() : 0ULL) << "}";
    auto fail = make_cli_failure("mr.merge", scope_, t0, ViewsErrc::cas_or_merge_conflict,
                                 "deterministic Merkle 3-way merge conflict", cj.str());
    fail.merge_conflict = mres.value().conflict;
    return fail;
  }

  format::w6::CommitRecordV21 mrec;
  mrec.required_features = format::w6::kForgeDagMask;
  mrec.repository_id = req.repository_id;
  mrec.tree_root = mres.value().merged_tree_id;
  mrec.parents = {cur_ref->commit_id, req.mr_head_commit_id};
  mrec.author_record = req.mr_author_principal_id;
  mrec.committer_record = req.creds.principal_id;
  mrec.authored_s = static_cast<std::int64_t>(req.now_unix_s);
  mrec.committed_s = static_cast<std::int64_t>(req.now_unix_s);
  mrec.message_object = platform::crypto::blake3_256("merge MR " + format_uuid_canonical(req.mr_id));
  const auto mcid = commit_dag_.ingest_commit(mrec, true, &tree_store_);
  if (!mcid) return make_cli_failure("mr.merge", scope_, t0, ViewsErrc::format_invalid, "merge commit failed");

  std::uint64_t pub_seq = 0ULL;
  {
    std::lock_guard<std::mutex> lock(mu_);
    pub_seq = next_pub_req_seq_++;
  }
  publication::PublicationRequestV2 pub_req;
  pub_req.repository_id = req.repository_id;
  pub_req.authority_scope = scope_;
  pub_req.principal_id = req.creds.principal_id;
  pub_req.session_incarnation = req.creds.session_incarnation;
  pub_req.client_uuid = req.creds.client_uuid;
  pub_req.request_sequence = pub_seq;
  pub_req.capability_token = req.creds.capability_token;
  pub_req.now_unix_s = req.now_unix_s;
  pub_req.expected_policy_root = req.creds.expected_policy_root;
  pub_req.expected_security_root = req.creds.expected_security_root;
  pub_req.commits_to_stage.push_back(mrec);
  if (const auto nodes = tree_store_.export_reachable_nodes(mrec.tree_root, true); nodes) {
    pub_req.hfdt_nodes_to_stage = nodes.value();
  }
  format::w6::RefUpdateV2 ru{req.target_ref, format::w6::RefUpdateOp::cas,
                             cur_ref->commit_id, cur_ref->ref_generation,
                             mcid.value(), req.creds.expected_policy_root};
  pub_req.ref_updates.push_back(std::move(ru));
  const auto pub = publication_coordinator_.publish(pub_req);
  if (!pub) return make_cli_failure("mr.merge", scope_, t0, ViewsErrc::cas_or_merge_conflict, pub.error().detail);

  std::ostringstream dj;
  dj << "{\"mr_id\":" << json_quote_string(format_uuid_canonical(req.mr_id))
     << ",\"mode\":\"direct_merkle_3way\",\"merged_commit_id\":"
     << json_quote_string(format_hex_lower(mcid.value()))
     << ",\"merged_tree_id\":" << json_quote_string(format_hex_lower(mrec.tree_root))
     << ",\"skipped_identical_subtrees\":"
     << json_u64_decimal_string(mres.value().skipped_identical_subtrees) << "}";
  CliActionResult out;
  out.primary_digest = mcid.value();
  out.envelope = {"mr.merge", true, CliV21ExitCode::ok, {}, scope_,
                  scope_.authority_epoch, pub.value().commit_result.committed_index,
                  elapsed_ms_since(t0), dj.str()};
  out.json = encode_cli_v21_envelope_json(out.envelope);
  return out;
}

ViewsResult<VirtualRepoNodeView>
RepositoryWorkspaceV2Service::read_virtual_repository_view(
    const Uuid& repository_id, std::string_view virtual_rel_path) {
  return virtual_views_.lookup_and_read(repository_id, virtual_rel_path,
                                        state_machine_, commit_dag_,
                                        hfev_engine_, d4_pins_,
                                        train_coordinator_);
}

ViewsError RepositoryWorkspaceV2Service::write_virtual_repository_view(
    std::string_view virtual_rel_path) const noexcept {
  return virtual_views_.attempt_write_or_mutate(virtual_rel_path);
}

}  // namespace harnessfs::git::views
