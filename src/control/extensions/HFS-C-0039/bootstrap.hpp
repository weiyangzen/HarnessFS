#pragma once

#include <cstdint>
#include <filesystem>
#include <functional>
#include <optional>
#include <string>
#include <string_view>
#include <vector>

#include <harnessfs/edition/rpc.hpp>
#include <harnessfs/platform/crypto/secret_buffer.hpp>

namespace harnessfs::community::bootstrap {

inline constexpr std::uint64_t kMaximumTokenLifetimeSeconds = 3600;

using ClockFn = std::function<std::uint64_t()>;
using RollbackFn = std::function<void()>;

enum class Phase : std::uint8_t { pending = 1, serving = 2 };
enum class Errc : std::uint8_t {
  none = 0,
  invalid_request,
  state_unavailable,
  already_initialized,
  token_unknown,
  token_expired,
  token_consumed,
  stale_plan,
  not_pending,
  mutation_failed,
};

struct Error {
  Errc code{Errc::none};
  std::string detail;
  friend bool operator==(const Error&, const Error&) = default;
};

template <class T>
struct Result {
  std::optional<T> value;
  Error error;
  [[nodiscard]] explicit operator bool() const noexcept {
    return value.has_value();
  }
};

struct MigrationGrantScope {
  std::string migration_id;
  std::uint64_t roster_generation{};
  std::uint64_t node_incarnation{};
  bool non_voter_only{true};
  friend bool operator==(const MigrationGrantScope&,
                         const MigrationGrantScope&) = default;
};

struct TokenRecord {
  std::string id;
  std::string digest;
  std::string psk_hex;
  std::uint64_t expires_at_unix_seconds{};
  bool consumed{};
  std::optional<MigrationGrantScope> migration{};
  friend bool operator==(const TokenRecord&, const TokenRecord&) = default;
};

struct NodeIncarnation {
  std::string identity;
  std::uint64_t incarnation{1};
  friend bool operator==(const NodeIncarnation&, const NodeIncarnation&) = default;
};

struct State {
  std::uint32_t schema_version{2};
  std::uint64_t revision{1};
  std::string cluster_id;
  Phase phase{Phase::pending};
  std::uint64_t topology_epoch{1};
  std::uint64_t roster_generation{1};
  std::vector<edition::Node> nodes;
  std::vector<NodeIncarnation> node_incarnations;
  std::vector<TokenRecord> tokens;
  friend bool operator==(const State&, const State&) = default;
};

// Implementations must make compare_exchange and erase_pending durable and
// mutually exclusive across processes.
class StateStore {
 public:
  virtual ~StateStore() = default;
  [[nodiscard]] virtual std::optional<State> load() const = 0;
  [[nodiscard]] virtual bool create(const State& initial) = 0;
  [[nodiscard]] virtual bool compare_exchange(std::uint64_t expected_revision,
                                              const State& replacement) = 0;
  [[nodiscard]] virtual bool erase_pending(std::uint64_t expected_revision,
                                           std::string_view cluster_id) = 0;
};

class FileStateStore final : public StateStore {
 public:
  explicit FileStateStore(std::filesystem::path directory);
  [[nodiscard]] std::optional<State> load() const override;
  [[nodiscard]] bool create(const State& initial) override;
  [[nodiscard]] bool compare_exchange(std::uint64_t expected_revision,
                                      const State& replacement) override;
  [[nodiscard]] bool erase_pending(std::uint64_t expected_revision,
                                   std::string_view cluster_id) override;

 private:
  std::filesystem::path directory_;
};

struct TokenIssueRequest {
  std::string id;
  std::string secret;
  std::uint64_t now_unix_seconds{};
  std::uint64_t expires_at_unix_seconds{};
  std::string psk_secret{};
  std::optional<MigrationGrantScope> migration{};
};

struct IssuedToken {
  std::string encoded;
  std::uint64_t expires_at_unix_seconds{};
};

struct TokenCredential {
  std::string id;
  platform::crypto::FixedSecret<32> psk;
};

[[nodiscard]] Result<TokenCredential> token_credential(
    std::string_view encoded);
[[nodiscard]] std::optional<platform::crypto::FixedSecret<32>> decode_psk_hex(
    std::string_view hex);
[[nodiscard]] std::uint64_t system_unix_seconds() noexcept;
void scrub_expired_tokens(StateStore& store,
                          std::uint64_t server_now_unix_seconds);

struct JoinRequest {
  edition::Operation operation{edition::Operation::join};
  std::string target_identity;
  edition::NodeRole target_role{edition::NodeRole::storage};
  std::string replaced_identity;
  bool replaced_identity_fenced{};
  std::string token;
  std::uint64_t now_unix_seconds{};
  std::optional<MigrationGrantScope> migration{};
};

struct JoinPlan {
  std::uint32_t schema_version{1};
  std::uint64_t expected_revision{};
  JoinRequest request;
  edition::AdmissionPlan admission;
  Phase phase_before{Phase::pending};
  Phase phase_after{Phase::pending};
  std::string token_id;
  std::string id;
};

struct JoinResponse {
  std::optional<JoinPlan> plan;
  edition::ApplyResult apply;
  Error error;
  bool changed{};
  bool token_consumed{};
};

struct WipePlan {
  std::uint32_t schema_version{1};
  std::uint64_t expected_revision{};
  std::string cluster_id;
  std::string id;
};

class Service final {
 public:
  Service(StateStore& store, const edition::DecisionEngine& decisions,
          edition::MutationPort& mutations, ClockFn clock = {},
          RollbackFn rollback = {}) noexcept;
  Service(StateStore& store, edition::MutationPort& mutations,
          ClockFn clock = {}, RollbackFn rollback = {}) noexcept;

  [[nodiscard]] std::uint64_t now_unix_seconds() const;
  [[nodiscard]] Error initialize_pending(std::string cluster_id,
                                         std::string first_storage_identity);
  [[nodiscard]] Result<IssuedToken> issue_token(
      const TokenIssueRequest& request);
  [[nodiscard]] Error invalidate_migration_grants(
      std::string_view target_identity = {},
      bool bump_roster_generation = true);
  [[nodiscard]] Result<JoinPlan> plan_join(const JoinRequest& request) const;
  [[nodiscard]] JoinResponse apply_join(
      const JoinPlan& plan, std::string_view confirmation,
      const edition::SafetyProof& safety);
  [[nodiscard]] Result<WipePlan> plan_abandon() const;
  [[nodiscard]] Error apply_abandon(const WipePlan& plan,
                                    std::string_view confirmation);

 private:
  StateStore& store_;
  edition::DecisionEngine owned_decisions_{};
  const edition::DecisionEngine& decisions_;
  edition::MutationPort& mutations_;
  ClockFn clock_;
  RollbackFn rollback_;
};

enum class RpcMode : std::uint8_t { plan_only = 1, apply = 2 };
struct RpcRequest {
  RpcMode mode{RpcMode::plan_only};
  JoinRequest join;
  std::string confirmation;
};

class DirectRpc final {
 public:
  explicit DirectRpc(Service& service) noexcept;
  [[nodiscard]] JoinResponse handle(
      const RpcRequest& request,
      const edition::SafetyProof& host_safety = {});

 private:
  Service& service_;
};

[[nodiscard]] std::string_view to_string(Phase phase) noexcept;
[[nodiscard]] std::string_view to_string(Errc error) noexcept;
[[nodiscard]] bool safety_proof_complete(
    const edition::SafetyProof& proof) noexcept;

}  // namespace harnessfs::community::bootstrap
