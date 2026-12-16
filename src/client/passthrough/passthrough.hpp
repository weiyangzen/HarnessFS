#pragma once

#include <cstddef>
#include <cstdint>
#include <functional>
#include <memory>
#include <optional>
#include <span>
#include <string>
#include <string_view>

#include <harnessfs/client/core/core.hpp>
#include <harnessfs/platform/crypto/blake3.hpp>
#include <harnessfs/platform/ports/metrics_and_budget_port.hpp>

namespace harnessfs::client::passthrough {

inline constexpr std::uint32_t kFopenKeepCache = (1U << 1U);
inline constexpr std::uint32_t kFopenPassthrough = (1U << 7U);
inline constexpr std::uint64_t kFuseCapPassthrough = (1ULL << 37U);

struct GenerationKey {
  std::uint64_t inode{}, generation{}, data_generation{};
  friend constexpr bool operator==(const GenerationKey&, const GenerationKey&) = default;
};

enum class Materialization : std::uint8_t { local_nvme, other };

class BackingFd final {
 public:
  explicit BackingFd(int fd = -1) noexcept : fd_(fd) {}
  ~BackingFd();
  BackingFd(BackingFd&& other) noexcept;
  BackingFd& operator=(BackingFd&& other) noexcept;
  BackingFd(const BackingFd&) = delete;
  BackingFd& operator=(const BackingFd&) = delete;
  [[nodiscard]] int fd() const noexcept { return fd_; }
  [[nodiscard]] bool valid() const noexcept { return fd_ >= 0; }

 private:
  int fd_{-1};
};

struct BackingFile {
  std::string path;
  std::shared_ptr<const BackingFd> fd;
  std::uint64_t size_bytes{}, device_id{}, backing_inode{};
  std::int64_t mtime_sec{}, mtime_nsec{};
  std::optional<platform::crypto::Digest256> verified_digest;
  [[nodiscard]] bool valid() const noexcept;
  [[nodiscard]] core::Error verify_unchanged() const noexcept;
  friend bool operator==(const BackingFile& left, const BackingFile& right) noexcept;
};

struct PassthroughOpenOut {
  std::uint64_t handle{};
  std::uint32_t backing_id{}, open_flags{};
  bool fopen_passthrough{false}, direct_io{false}, keep_cache{false};
  std::string status_reason{"passthrough=off:uninitialized"};
};

struct ImmutableGeneration {
  GenerationKey key{};
  BackingFile backing{};
  bool complete{}, immutable{};
  Materialization materialization{Materialization::other};
  [[nodiscard]] bool eligible() const noexcept;
};

struct KernelVersion {
  std::uint32_t major{}, minor{}, patch{};
  friend constexpr bool operator==(const KernelVersion&, const KernelVersion&) = default;
  friend constexpr auto operator<=>(const KernelVersion&, const KernelVersion&) = default;
};

struct LibfuseVersion {
  std::uint32_t major{}, minor{}, patch{};
  friend constexpr bool operator==(const LibfuseVersion&, const LibfuseVersion&) = default;
  friend constexpr auto operator<=>(const LibfuseVersion&, const LibfuseVersion&) = default;
};

enum class PassthroughFailure : std::uint8_t {
  none, non_linux, disabled, kernel_too_old, libfuse_too_old,
  no_fuse_device, no_cap_sys_admin, no_config_fuse_passthrough,
  ioctl_enosys, ioctl_eperm,
};

struct PassthroughCapabilities {
  bool is_linux{};
  KernelVersion kernel{};
  LibfuseVersion libfuse{};
  bool fuse_device{}, cap_sys_admin{}, config_fuse_passthrough{}, backing_ioctl_supported{};
  int probe_errno{};
  [[nodiscard]] bool eligible() const noexcept;
};

struct PassthroughCapabilityOverrides {
  std::optional<bool> is_linux;
  std::optional<KernelVersion> kernel;
  std::optional<LibfuseVersion> libfuse;
  std::optional<bool> fuse_device, cap_sys_admin, config_fuse_passthrough, backing_ioctl_supported;
  std::optional<int> probe_errno;
};

struct PassthroughSelection {
  bool enabled{false};
  PassthroughFailure failure{PassthroughFailure::none};
  std::string status_reason;
};

struct BackingIoctlOps {
  std::function<core::Result<std::uint32_t>(int, int)> open_backing;
  std::function<core::Error(int, std::uint32_t)> close_backing;
};

[[nodiscard]] std::optional<KernelVersion> parse_kernel_version(std::string_view release) noexcept;
[[nodiscard]] std::optional<LibfuseVersion> parse_libfuse_version(std::string_view version) noexcept;
[[nodiscard]] PassthroughCapabilities probe_passthrough_capabilities(
    const PassthroughCapabilityOverrides& overrides = {});
[[nodiscard]] PassthroughSelection select_passthrough_mode(
    const PassthroughCapabilities& capabilities, bool requested = true);

[[nodiscard]] core::Result<std::uint32_t> open_kernel_backing(int fuse_dev_fd, int backing_fd) noexcept;
[[nodiscard]] core::Error close_kernel_backing(int fuse_dev_fd, std::uint32_t backing_id) noexcept;
[[nodiscard]] core::Result<std::uint32_t> open_libfuse_passthrough(void* fuse_req, int backing_fd) noexcept;
[[nodiscard]] core::Error close_libfuse_passthrough(void* fuse_req, std::uint32_t backing_id) noexcept;

class GenerationStore final {
 public:
  explicit GenerationStore(
      platform::ports::MetricsAndBudgetPort* metrics_and_budget = nullptr,
      BackingIoctlOps ioctl_ops = {});
  ~GenerationStore();
  GenerationStore(GenerationStore&&) noexcept;
  GenerationStore& operator=(GenerationStore&&) noexcept;
  GenerationStore(const GenerationStore&) = delete;
  GenerationStore& operator=(const GenerationStore&) = delete;

  [[nodiscard]] core::Error publish(ImmutableGeneration generation);
  [[nodiscard]] core::Result<ImmutableGeneration> find(GenerationKey key) const;
  [[nodiscard]] core::Result<core::Bytes> read(GenerationKey key, std::uint64_t offset, std::size_t size) const;
  [[nodiscard]] core::Result<PassthroughOpenOut> open_passthrough(GenerationKey key, int fuse_dev_fd);
  [[nodiscard]] core::Error revoke(GenerationKey key);
  [[nodiscard]] core::Error generation_changed(std::uint64_t inode, GenerationKey current);
  void clear() noexcept;
  [[nodiscard]] std::size_t size() const noexcept;
  [[nodiscard]] std::size_t active_backing_count() const noexcept;

 private:
  struct Impl;
  std::unique_ptr<Impl> impl_;
};

[[nodiscard]] core::Result<ImmutableGeneration> make_generation(
    GenerationKey key, std::string_view backing_path, bool complete = true,
    bool immutable = true, Materialization materialization = Materialization::local_nvme);
[[nodiscard]] core::Result<ImmutableGeneration> make_generation_verified(
    GenerationKey key, std::string_view backing_path,
    const platform::crypto::Digest256& expected_blake3, bool complete = true,
    bool immutable = true, Materialization materialization = Materialization::local_nvme);

enum class Route : std::uint8_t { fast_path, fallback };
enum class RevocationCause : std::uint8_t { none, recall, generation_change, process_failure };

struct ReadLease {
  std::uint64_t ticket{};
  GenerationKey key{};
};

struct ReadResult {
  core::Bytes bytes;
  Route route{Route::fallback};
  GenerationKey key{};
};

struct DispatchStats {
  std::uint64_t fast_reads{}, fallback_reads{}, rejected_reads{};
  std::uint64_t passthrough_opens{}, passthrough_fallbacks{};
};

using FallbackRead = std::function<core::Result<core::Bytes>(GenerationKey, std::uint64_t, std::size_t)>;

struct FastPathOptions {
  platform::ports::MetricsAndBudgetPort* metrics_and_budget{nullptr};
  int fuse_dev_fd{-1};
  bool requested{true};
  std::optional<PassthroughCapabilities> capabilities_override;
  BackingIoctlOps ioctl_ops{};
};

class FastPathDispatch final {
 public:
  explicit FastPathDispatch(FallbackRead fallback = {},
                            platform::ports::MetricsAndBudgetPort* metrics_and_budget = nullptr,
                            int fuse_dev_fd = -1);
  FastPathDispatch(FallbackRead fallback, FastPathOptions options);
  ~FastPathDispatch();
  FastPathDispatch(FastPathDispatch&&) noexcept;
  FastPathDispatch& operator=(FastPathDispatch&&) noexcept;
  FastPathDispatch(const FastPathDispatch&) = delete;
  FastPathDispatch& operator=(const FastPathDispatch&) = delete;

  [[nodiscard]] core::Error restore(std::uint64_t process_generation);
  [[nodiscard]] core::Error publish(ImmutableGeneration generation);
  [[nodiscard]] core::Result<ReadLease> begin_read(GenerationKey key);
  [[nodiscard]] core::Result<PassthroughOpenOut> open_passthrough(ReadLease lease);
  [[nodiscard]] core::Result<PassthroughOpenOut> open_passthrough(GenerationKey key);
  [[nodiscard]] core::Result<ReadResult> read(ReadLease lease, std::uint64_t offset, std::size_t size);
  [[nodiscard]] core::Result<ReadResult> read(GenerationKey key, std::uint64_t offset, std::size_t size);
  [[nodiscard]] core::Error write(GenerationKey key, std::uint64_t offset, std::span<const std::byte> bytes);
  [[nodiscard]] core::Error finish_read(ReadLease lease);
  [[nodiscard]] core::Error recall(std::uint64_t sequence, GenerationKey key);
  [[nodiscard]] core::Error generation_changed(std::uint64_t inode, GenerationKey current);
  [[nodiscard]] core::Error process_failed();

  [[nodiscard]] bool healthy() const noexcept;
  [[nodiscard]] std::uint64_t process_generation() const noexcept;
  [[nodiscard]] std::uint64_t acknowledged_recall() const noexcept;
  [[nodiscard]] RevocationCause last_revocation() const noexcept;
  [[nodiscard]] DispatchStats stats() const noexcept;
  [[nodiscard]] std::size_t in_flight() const noexcept;
  [[nodiscard]] std::size_t size() const noexcept;
  [[nodiscard]] std::size_t active_backing_count() const noexcept;
  [[nodiscard]] std::string passthrough_status() const;
  [[nodiscard]] PassthroughSelection selection() const;

 private:
  struct Impl;
  std::unique_ptr<Impl> impl_;
};

using PassthroughDispatch = FastPathDispatch;
using ReadOnlyPassthrough = FastPathDispatch;

}  // namespace harnessfs::client::passthrough

namespace harnessfs::client::fast_path {
using passthrough::DispatchStats;
using passthrough::FallbackRead;
using passthrough::FastPathDispatch;
using passthrough::FastPathOptions;
using passthrough::GenerationKey;
using passthrough::PassthroughDispatch;
using passthrough::PassthroughOpenOut;
using passthrough::ReadLease;
using passthrough::ReadOnlyPassthrough;
using passthrough::ReadResult;
using passthrough::RevocationCause;
using passthrough::Route;
}  // namespace harnessfs::client::fast_path
