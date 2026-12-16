#pragma once

#include <harnessfs/format/w6/w6.hpp>
#include <harnessfs/platform/ports/raft_log_port.hpp>
#include <harnessfs/platform/ports/w6/ports_w6.hpp>

#include <cstddef>
#include <cstdint>
#include <filesystem>
#include <map>
#include <memory>
#include <optional>
#include <span>
#include <utility>
#include <vector>

namespace harnessfs::locator::w6 {

struct ProductLocatorKeyV22 {
  format::Digest256 object_or_container_id{};
  std::uint64_t object_generation{};
  std::uint64_t stripe_index{};
  friend constexpr auto operator<=>(const ProductLocatorKeyV22&,
                                    const ProductLocatorKeyV22&) = default;
};

struct ProductLocatorJournalConfig {
  std::filesystem::path state_directory{};
  platform::ports::AuthorityScope authority_scope{};
  std::uint64_t supported_features{format::w6::kFullV22Mask};
  std::uint64_t committed_features{format::w6::kFullV22Mask};
  std::size_t max_receipt_page_bytes{65536};
  std::map<std::pair<std::uint64_t, std::uint64_t>, platform::ports::Ed25519PublicKey>
      trusted_node_receipt_keys{};
  platform::ports::w6::Wave6CapabilityAuthPort* w6_auth{nullptr};
  platform::ports::RaftLogPort* raft_log{nullptr};
  std::optional<format::ResolvedVoterConfig> old_voter_config{};
  std::optional<format::ResolvedVoterConfig> new_voter_config{};
};

[[nodiscard]] platform::ports::Result<format::Digest256> compute_binary_merkle_root_v22(
    std::span<const format::Digest256> leaves);

[[nodiscard]] platform::ports::Result<format::Digest256> compute_receipt_merkle_root_v22(
    const format::Digest256& layout_digest, std::uint32_t expected_total_positions,
    std::span<const format::w6::ProductWriteReceiptV22> receipts, std::uint64_t supported_features,
    std::uint64_t committed_features);

class ProductLocatorJournal {
 public:
  [[nodiscard]] static platform::ports::Result<std::unique_ptr<ProductLocatorJournal>> open(
      ProductLocatorJournalConfig config);

  ~ProductLocatorJournal();
  ProductLocatorJournal(const ProductLocatorJournal&) = delete;
  ProductLocatorJournal& operator=(const ProductLocatorJournal&) = delete;

  [[nodiscard]] platform::ports::Result<format::Digest256> register_geometry(
      const format::w6::ProductRaidGeometryV22& geometry);
  [[nodiscard]] platform::ports::Result<format::w6::ProductRaidGeometryV22> lookup_geometry(
      const format::Digest256& geometry_id) const;

  [[nodiscard]] platform::ports::Status publish_root(
      const platform::ports::w6::ProductLocatorCommitRootV22& commit_root,
      std::span<const format::w6::ProductWriteReceiptV22> full_receipts);

  [[nodiscard]] platform::ports::Result<platform::ports::w6::ProductLocatorCommitRootV22>
  lookup_root(const ProductLocatorKeyV22& key) const;

  [[nodiscard]] platform::ports::Result<platform::ports::w6::ProductLocatorCommitRootV22>
  lookup_layout(const format::Digest256& layout_digest) const;

  [[nodiscard]] platform::ports::Result<std::vector<format::w6::ProductWriteReceiptV22>>
  load_paged_receipts(const format::Digest256& layout_digest) const;

  [[nodiscard]] std::size_t receipt_page_count(const format::Digest256& layout_digest) const;
  [[nodiscard]] bool is_layout_retired(const format::Digest256& layout_digest) const;

  [[nodiscard]] platform::ports::Status retire_physical_layout(
      const platform::ports::w6::PhysicalLayoutEraseRequestV22& request,
      bool packed_container_has_live_refs);

  void set_voter_configs(format::ResolvedVoterConfig old_cfg,
                         std::optional<format::ResolvedVoterConfig> new_cfg = std::nullopt);
  void set_authority_epoch(std::uint64_t authority_epoch);

 private:
  struct Impl;
  explicit ProductLocatorJournal(std::unique_ptr<Impl> impl) noexcept;
  std::unique_ptr<Impl> impl_;
};

}  // namespace harnessfs::locator::w6
