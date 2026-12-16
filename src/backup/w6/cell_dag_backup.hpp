#pragma once

#include <harnessfs/format/v2.hpp>
#include <harnessfs/format/w6/w6.hpp>
#include <harnessfs/platform/crypto/ed25519.hpp>
#include <harnessfs/platform/ports/w6/ports_w6.hpp>

#include <cstdint>
#include <filesystem>
#include <map>
#include <span>
#include <string>
#include <string_view>
#include <utility>
#include <vector>

namespace harnessfs::backup::w6 {

struct PackedBlobRecordV22 {
  format::Digest256 blob_cid{};
  std::uint64_t logical_bytes{};
  bool payload_present{true};
  format::Bytes logical_payload{};
};

struct PackedPathRecordV22 {
  std::string canonical_path{};
  format::VersionRecordV2 version_record{};
  format::Digest256 blob_cid{};
  std::uint64_t object_generation{1};
};

struct PackedRefRecordV22 {
  format::Uuid repository_id{};
  std::string ref_name{};
  std::uint64_t ref_generation{1};
  format::Digest256 head_commit_id{};
};

struct CellDagBackupBundleV22 {
  format::Uuid origin_cluster_uuid{};
  format::Uuid source_cluster_uuid{};
  format::Uuid source_cell_uuid{};
  format::Digest256 source_authority_scope_id{};
  std::uint64_t source_authority_epoch{1};
  std::string source_fault_domain_id{};
  std::uint64_t exported_at_unix_s{1};

  format::w6::ProductRaidGeometryV22 source_geometry{};
  format::Digest256 source_geometry_id{};
  std::vector<format::w6::ProductStripeLayoutV22> source_layouts{};
  std::vector<format::w6::PackedContainerV22> packed_containers{};
  std::vector<format::w6::ProductTransitionPlanV22> active_transition_plans{};

  std::vector<std::pair<format::Digest256, format::w6::HfdtNodeV21>> hfdt_nodes{};
  std::vector<std::pair<format::Digest256, format::w6::CommitRecordV21>> hfcm_commits{};
  std::vector<std::pair<format::Digest256, format::w6::CollabEventV21>> hfev_events{};
  std::map<format::Digest256, platform::ports::Ed25519PublicKey> hfev_actor_public_keys{};
  std::vector<PackedRefRecordV22> repository_refs{};
  std::vector<PackedPathRecordV22> path_bindings{};
  std::vector<PackedBlobRecordV22> blobs{};

  std::string signer_id{};
  std::uint64_t signer_key_epoch{1};
  format::Signature512 ed25519_signature{};
};

[[nodiscard]] platform::ports::Status validate_cross_cell_sink_isolation(
    const format::Uuid& source_cluster_uuid, const format::Uuid& source_cell_uuid,
    std::string_view source_fault_domain_id, const format::Uuid& sink_cluster_uuid,
    const format::Uuid& sink_cell_uuid, std::string_view sink_fault_domain_id,
    bool require_whole_cell_dr);

[[nodiscard]] platform::ports::Status validate_cell_dag_bundle_integrity(
    const CellDagBackupBundleV22& bundle);

[[nodiscard]] platform::ports::Result<format::Bytes> encode_cell_dag_unsigned_body(
    const CellDagBackupBundleV22& bundle);

[[nodiscard]] platform::ports::Result<format::Digest256> compute_cell_dag_signing_digest(
    std::span<const format::Byte> unsigned_body);

[[nodiscard]] platform::ports::Result<format::Digest256> write_signed_cell_dag_bundle(
    const std::filesystem::path& repository_dir, const CellDagBackupBundleV22& signed_bundle);

[[nodiscard]] platform::ports::Result<std::pair<CellDagBackupBundleV22, format::Bytes>>
read_signed_cell_dag_bundle(const std::filesystem::path& repository_dir,
                            const format::Digest256& manifest_digest);

}  // namespace harnessfs::backup::w6
