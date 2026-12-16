#pragma once

#include <cstddef>
#include <cstdint>
#include <functional>
#include <memory>
#include <optional>
#include <span>
#include <string>
#include <string_view>
#include <utility>

#include <harnessfs/client/core/mount.hpp>

namespace harnessfs::client::io_uring {

inline constexpr std::size_t kSqe64Bytes = 64U;
inline constexpr std::size_t kSqe128Bytes = 128U;
inline constexpr std::size_t kSqeCmdOffset = 48U;
inline constexpr std::uint8_t kIoringOpUringCmd = 80U;
inline constexpr std::uint64_t kFuseCapIoUring = (1ULL << 41U);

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

[[nodiscard]] std::optional<KernelVersion> parse_kernel_version(std::string_view release) noexcept;
[[nodiscard]] std::optional<LibfuseVersion> parse_libfuse_version(std::string_view version) noexcept;

enum class CapabilityFailure : std::uint8_t {
  none, disabled, non_linux, kernel_too_old, libfuse_too_old,
  config_fuse_io_uring_disabled, libfuse_uring_api_missing,
  io_uring_enosys, io_uring_eperm, io_uring_unavailable, fuse_device_unavailable,
};

enum class TransportTier : std::uint8_t {
  tier_a_dev_fuse, tier_b_passthrough, tier_c_io_uring,
};

struct Capabilities {
  KernelVersion kernel{};
  LibfuseVersion libfuse{};
  bool fuse_device{}, io_uring{}, libfuse_uring_api{};
  bool is_linux{true}, config_fuse_io_uring{true};
  int probe_errno{0};
  [[nodiscard]] bool eligible() const noexcept;
};

struct CapabilityOverrides {
  std::optional<KernelVersion> kernel;
  std::optional<LibfuseVersion> libfuse;
  std::optional<bool> fuse_device, io_uring, libfuse_uring_api, is_linux, config_fuse_io_uring;
  std::optional<int> probe_errno;
};

[[nodiscard]] Capabilities probe_capabilities(const CapabilityOverrides& overrides = {});

struct Selection {
  enum class Backend : std::uint8_t { dev_fuse, io_uring };
  Backend backend{Backend::dev_fuse};
  CapabilityFailure failure{CapabilityFailure::none};
  [[nodiscard]] bool accelerated() const noexcept { return backend == Backend::io_uring; }
};

[[nodiscard]] Selection select_backend(const Capabilities& capabilities, bool requested = true) noexcept;
[[nodiscard]] std::string_view describe(CapabilityFailure failure) noexcept;
[[nodiscard]] std::string format_status_reason(const Selection& selection, bool tier_b_passthrough = false);
[[nodiscard]] Selection negotiate_fuse_init_flags(
    std::uint64_t conn_capable, std::uint64_t& conn_want,
    const Capabilities& capabilities, bool requested = true) noexcept;

struct FuseBufferPair {
  void* header{};
  std::uint32_t header_size{};
  void* payload{};
  std::uint32_t payload_size{};
};

enum class FuseCommand : std::uint32_t { register_queue = 1, commit_and_fetch = 2 };

struct FuseUringCmdReq {
  std::uint64_t flags{};
  std::uint64_t commit_id{};
  std::uint16_t qid{};
  std::uint8_t padding[6]{};
};
static_assert(sizeof(FuseUringCmdReq) == 24U, "FuseUringCmdReq must be 24 bytes");

struct Completion {
  std::uint64_t user_data{};
  std::int32_t result{};
};

class Ring final {
 public:
  [[nodiscard]] static std::pair<std::unique_ptr<Ring>, int> open(unsigned entries = 8) noexcept;
  [[nodiscard]] static std::pair<std::unique_ptr<Ring>, int> open_simulated(unsigned entries = 8) noexcept;
  ~Ring();
  Ring(Ring&&) noexcept;
  Ring& operator=(Ring&&) noexcept;
  Ring(const Ring&) = delete;
  Ring& operator=(const Ring&) = delete;

  [[nodiscard]] bool valid() const noexcept;
  [[nodiscard]] bool simulated() const noexcept;
  [[nodiscard]] std::size_t sqe_stride() const noexcept;
  [[nodiscard]] unsigned capacity() const noexcept;
  [[nodiscard]] unsigned in_flight() const noexcept;

  [[nodiscard]] int submit_register(int fuse_fd, std::uint16_t queue_id, FuseBufferPair buffers) noexcept;
  [[nodiscard]] int submit_commit_and_fetch(int fuse_fd, std::uint16_t queue_id,
                                            std::uint64_t commit_id, FuseBufferPair buffers) noexcept;
  [[nodiscard]] int submit(unsigned wait_for = 0) noexcept;
  [[nodiscard]] std::optional<Completion> wait() noexcept;

  void poison_sqe_region(std::uint8_t byte_pattern) noexcept;
  [[nodiscard]] std::span<const std::byte> inspect_sqe_bytes(unsigned slot_index) const noexcept;
  [[nodiscard]] std::optional<std::uint64_t> last_submitted_user_data() const noexcept;
  [[nodiscard]] int complete_simulated(std::uint64_t user_data, std::int32_t result) noexcept;

 private:
  struct Impl;
  explicit Ring(std::unique_ptr<Impl> impl) noexcept;
  std::unique_ptr<Impl> impl_;
};

struct DispatchPlan {
  Capabilities capabilities{};
  Selection selection{};
  bool requested{true}, tier_b_passthrough{false};
  [[nodiscard]] TransportTier tier() const noexcept;
  [[nodiscard]] std::string status_reason() const;
};

[[nodiscard]] DispatchPlan make_dispatch_plan(
    const Capabilities& capabilities, bool requested = true, bool tier_b_passthrough = false) noexcept;
[[nodiscard]] DispatchPlan probe_dispatch_plan(bool requested = true, bool tier_b_passthrough = false);

using RingOpener = std::function<std::pair<std::unique_ptr<Ring>, int>(unsigned entries)>;

struct SessionOptions {
  bool requested{true}, tier_b_passthrough{false};
  unsigned ring_entries{64U};
  RingOpener ring_opener{};
};

class Session final : public core::LowLevelSession {
 public:
  explicit Session(std::shared_ptr<core::LowLevelSession> semantic,
                   Capabilities capabilities, bool requested = true);
  Session(std::shared_ptr<core::LowLevelSession> semantic,
          Capabilities capabilities, SessionOptions options);
  ~Session() override;

  [[nodiscard]] core::Error create(core::Dispatcher& dispatcher, std::string_view source) override;
  [[nodiscard]] core::Error mount(std::string_view mountpoint) override;
  [[nodiscard]] core::Error loop() override;
  void request_exit() noexcept override;
  void unmount() noexcept override;
  void destroy() noexcept override;

  [[nodiscard]] Selection::Backend backend() const noexcept;
  [[nodiscard]] TransportTier tier() const noexcept;
  [[nodiscard]] CapabilityFailure fallback_reason() const noexcept;
  [[nodiscard]] const DispatchPlan& plan() const noexcept;
  [[nodiscard]] std::string status_reason() const;
  [[nodiscard]] bool has_active_ring() const noexcept;
  [[nodiscard]] Ring* active_ring() noexcept;

 private:
  std::shared_ptr<core::LowLevelSession> semantic_;
  DispatchPlan plan_;
  unsigned ring_entries_{64U};
  RingOpener ring_opener_{};
  std::unique_ptr<Ring> ring_{};
  bool created_{false};
};

[[nodiscard]] std::shared_ptr<core::LowLevelSession> make_session(bool requested = true);
[[nodiscard]] std::shared_ptr<core::LowLevelSession> make_session(
    const Capabilities& capabilities, bool requested = true);

}  // namespace harnessfs::client::io_uring

namespace harnessfs::client::fast_path {
using Backend = io_uring::Selection::Backend;
using io_uring::DispatchPlan;
using io_uring::make_dispatch_plan;
using io_uring::make_session;
using io_uring::probe_dispatch_plan;
using io_uring::Session;
using io_uring::SessionOptions;
using io_uring::TransportTier;
}  // namespace harnessfs::client::fast_path
