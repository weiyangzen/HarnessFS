#pragma once

#include <cstddef>
#include <cstdint>
#include <memory>
#include <optional>

#include <harnessfs/client/core/core.hpp>
#include <harnessfs/platform/ports/metrics_and_budget_port.hpp>

namespace harnessfs::client::supervisor {

using MonotonicTime = std::uint64_t;

enum class CapabilityKind {
  lookup,
  directory_enumeration,
  attributes,
  data,
};

struct CacheKey {
  CapabilityKind kind{CapabilityKind::attributes};
  std::uint64_t object{};
  std::uint64_t generation{};
  friend constexpr bool operator==(const CacheKey&, const CacheKey&) = default;
};

struct CacheAuthority {
  std::uint64_t term{};
  std::uint64_t session{};
  std::uint64_t fence{};
  friend constexpr bool operator==(const CacheAuthority&,
                                   const CacheAuthority&) = default;
};

struct CapabilityGrant {
  CacheKey key{};
  CacheAuthority authority{};
  MonotonicTime expires_at{};
};

struct CacheUse {
  std::uint64_t ticket{};
  CacheKey key{};
};

// Kernel invalidation and connection abort are explicit so callback-loss tests
// exercise the same ordering required by the real FUSE adapter.  Implementors
// must be noexcept; a positive errno reports a failed operation.
class KernelCacheControl {
 public:
  virtual ~KernelCacheControl() = default;
  [[nodiscard]] virtual core::Error invalidate(CacheKey key) noexcept = 0;
  [[nodiscard]] virtual core::Error abort_connection() noexcept = 0;
};

// CapabilityCache is a safety gate, not merely a value map.  begin_use is the
// only authorization to serve cached state.  Recall first blocks begin_use,
// then waits for existing tickets, invalidates kernel and user-space state,
// and only then advances acknowledged_recall().  Callback loss immediately
// blocks all use and aborts the connection if an in-flight access or failed
// invalidation prevents complete cache eviction.
class CapabilityCache final {
 public:
  CapabilityCache(
      std::shared_ptr<KernelCacheControl> kernel,
      std::shared_ptr<core::InodeCache> inode_cache = {},
      platform::ports::MetricsAndBudgetPort* metrics_and_budget = nullptr);
  ~CapabilityCache();
  CapabilityCache(CapabilityCache&&) noexcept;
  CapabilityCache& operator=(CapabilityCache&&) noexcept;
  CapabilityCache(const CapabilityCache&) = delete;
  CapabilityCache& operator=(const CapabilityCache&) = delete;

  [[nodiscard]] core::Error restore_callback(CacheAuthority authority);
  [[nodiscard]] core::Error install(const CapabilityGrant& grant,
                                    MonotonicTime now);
  [[nodiscard]] core::Result<CacheUse> begin_use(CacheKey key,
                                                MonotonicTime now);
  [[nodiscard]] core::Error finish_use(CacheUse use);

  // EBUSY means the recall is safely blocked behind in-flight users and may be
  // retried with the same sequence.  A successful return is the recall ACK.
  [[nodiscard]] core::Error recall(std::uint64_t sequence, CacheKey key);
  [[nodiscard]] core::Error invalidate_inode(std::uint64_t object);
  [[nodiscard]] core::Result<std::size_t> expire(MonotonicTime now);
  [[nodiscard]] core::Error callback_lost();

  [[nodiscard]] bool safe_to_serve() const noexcept;
  [[nodiscard]] bool connection_aborted() const noexcept;
  [[nodiscard]] std::uint64_t acknowledged_recall() const noexcept;
  [[nodiscard]] std::size_t size() const noexcept;
  [[nodiscard]] std::size_t in_flight() const noexcept;

 private:
  struct Impl;
  std::unique_ptr<Impl> impl_;
};

struct MountInstance {
  std::uint64_t process{};
  std::uint64_t connection{};
  friend constexpr bool operator==(const MountInstance&,
                                   const MountInstance&) = default;
};

class MountDriver {
 public:
  virtual ~MountDriver() = default;
  [[nodiscard]] virtual core::Result<MountInstance> start_mount() = 0;
  // stop_mount is an orderly unmount of a responsive child.
  [[nodiscard]] virtual core::Error stop_mount(MountInstance instance) = 0;
  // abort_connection asks the kernel to terminate a stuck FUSE connection.
  [[nodiscard]] virtual core::Error abort_connection(
      std::uint64_t connection) = 0;
};

struct SupervisorConfig {
  MonotonicTime heartbeat_timeout{};
  MonotonicTime request_timeout{};
  MonotonicTime restart_backoff{};
};

enum class SupervisorState {
  stopped,
  running,
  restart_wait,
  fail_stopped,
};

enum class RestartCause {
  none,
  heartbeat_timeout,
  request_timeout,
  callback_loss,
  child_exit,
  requested,
};

// Version 1 deliberately provides fail-stop recovery, not transparent
// takeover.  For a hung request, heartbeat loss, callback loss, or child death,
// abort_connection completes before a remount is attempted.  Outstanding
// requests and descriptors may observe EIO and must be retried by the harness.
class FailStopSupervisor final {
 public:
  FailStopSupervisor(
      std::shared_ptr<MountDriver> driver, SupervisorConfig config,
      platform::ports::MetricsAndBudgetPort* metrics_and_budget = nullptr);
  ~FailStopSupervisor();
  FailStopSupervisor(FailStopSupervisor&&) noexcept;
  FailStopSupervisor& operator=(FailStopSupervisor&&) noexcept;
  FailStopSupervisor(const FailStopSupervisor&) = delete;
  FailStopSupervisor& operator=(const FailStopSupervisor&) = delete;

  [[nodiscard]] core::Error start(MonotonicTime now);
  [[nodiscard]] core::Error stop(MonotonicTime now);
  [[nodiscard]] core::Error remount(MonotonicTime now);
  [[nodiscard]] core::Error heartbeat(std::uint64_t mount_epoch,
                                      MonotonicTime now);
  [[nodiscard]] core::Error request_started(std::uint64_t mount_epoch,
                                            std::uint64_t request,
                                            MonotonicTime now);
  [[nodiscard]] core::Error request_finished(std::uint64_t mount_epoch,
                                             std::uint64_t request,
                                             MonotonicTime now);
  [[nodiscard]] core::Error callback_lost(std::uint64_t mount_epoch,
                                          MonotonicTime now);
  [[nodiscard]] core::Error child_exited(std::uint64_t mount_epoch,
                                         MonotonicTime now);
  [[nodiscard]] core::Error poll(MonotonicTime now);

  [[nodiscard]] SupervisorState state() const noexcept;
  [[nodiscard]] RestartCause last_restart_cause() const noexcept;
  [[nodiscard]] std::uint64_t mount_epoch() const noexcept;
  [[nodiscard]] std::optional<MountInstance> instance() const noexcept;
  [[nodiscard]] std::size_t outstanding_requests() const noexcept;
  [[nodiscard]] std::size_t requests_failed_with_eio() const noexcept;
  [[nodiscard]] bool transparent_takeover() const noexcept { return false; }

 private:
  struct Impl;
  std::unique_ptr<Impl> impl_;
};

}  // namespace harnessfs::client::supervisor
