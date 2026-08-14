#pragma once

#include <cstdint>
#include <filesystem>
#include <optional>
#include <string>
#include <string_view>
#include <vector>

#include <harnessfs/edition/rpc.hpp>

namespace harnessfs::community::bootstrap {

inline constexpr std::uint64_t kMaximumTokenLifetimeSeconds = 3600;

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

struct TokenRecord {
  std::string id;
  std::string digest;
  std::uint64_t expires_at_unix_seconds{};
  bool consumed{};
  friend bool operator==(const TokenRecord&, const TokenRecord&) = default;
};

struct State {
  std::uint32_t schema_version{1};
  std::uint64_t revision{1};
  std::string cluster_id;
  Phase phase{Phase::pending};
  std::uint64_t topology_epoch{1};
  std::vector<edition::Node> nodes;
  std::vector<TokenRecord> tokens;
  friend bool operator==(const State&, const State&) = default;
};

// Implementations must make compare_exchange and erase_pending durable and
// mutually exclusive across processes. A token reservation is therefore an
// at-most-once boundary even if the caller crashes during admission.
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
  // Caller-supplied CSPRNG output. Only its digest is persisted.
  std::string secret;
  std::uint64_t now_unix_seconds{};
  std::uint64_t expires_at_unix_seconds{};
};

struct IssuedToken {
  std::string encoded;
  std::uint64_t expires_at_unix_seconds{};
};

struct TokenCredential {
  std::string id;
  std::vector<std::uint8_t> key;
};

// Derives the TLS-PSK credential from an encoded token without persisting the
// secret.  The server derives the identical key from TokenRecord::digest.
[[nodiscard]] Result<TokenCredential> token_credential(
    std::string_view encoded);

struct JoinRequest {
  edition::Operation operation{edition::Operation::join};
  std::string target_identity;
  edition::NodeRole target_role{edition::NodeRole::storage};
  std::string replaced_identity;
  bool replaced_identity_fenced{};
  std::string token;
  std::uint64_t now_unix_seconds{};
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
  Service(StateStore& store, const edition::AdmissionCoordinator& admissions,
          edition::MutationPort& mutations) noexcept;

  [[nodiscard]] Error initialize_pending(std::string cluster_id,
                                         std::string first_storage_identity);
  [[nodiscard]] Result<IssuedToken> issue_token(
      const TokenIssueRequest& request);
  [[nodiscard]] Result<JoinPlan> plan_join(const JoinRequest& request) const;
  [[nodiscard]] JoinResponse apply_join(
      const JoinPlan& plan, std::string_view confirmation,
      const edition::SafetyProof& safety);
  [[nodiscard]] Result<WipePlan> plan_abandon() const;
  [[nodiscard]] Error apply_abandon(const WipePlan& plan,
                                    std::string_view confirmation);

 private:
  StateStore& store_;
  const edition::AdmissionCoordinator& admissions_;
  edition::MutationPort& mutations_;
};

enum class RpcMode : std::uint8_t { plan_only = 1, apply = 2 };
struct RpcRequest {
  RpcMode mode{RpcMode::plan_only};
  JoinRequest join;
  std::string confirmation;
};

// CLI and network transports call this exact handler. Edition denials are
// successful plan-only responses and never reach token reservation or ports.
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

}  // namespace harnessfs::community::bootstrap
