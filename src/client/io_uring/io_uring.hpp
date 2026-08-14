#pragma once

#include <cstdint>
#include <memory>
#include <optional>
#include <span>
#include <string_view>
#include <utility>

namespace harnessfs::client::io_uring {

struct KernelVersion {
  std::uint32_t major{};
  std::uint32_t minor{};
  std::uint32_t patch{};

  friend constexpr bool operator==(const KernelVersion&, const KernelVersion&) = default;
  friend constexpr auto operator<=>(const KernelVersion&, const KernelVersion&) = default;
};

struct LibfuseVersion {
  std::uint32_t major{};
  std::uint32_t minor{};
  std::uint32_t patch{};

  friend constexpr bool operator==(const LibfuseVersion&, const LibfuseVersion&) = default;
  friend constexpr auto operator<=>(const LibfuseVersion&, const LibfuseVersion&) = default;
};

[[nodiscard]] std::optional<KernelVersion> parse_kernel_version(
    std::string_view release) noexcept;
[[nodiscard]] std::optional<LibfuseVersion> parse_libfuse_version(
    std::string_view version) noexcept;

enum class CapabilityFailure : std::uint8_t {
  none,
  disabled,
  kernel_too_old,
  libfuse_too_old,
  libfuse_uring_api_missing,
  io_uring_unavailable,
  fuse_device_unavailable,
};

struct Capabilities {
  KernelVersion kernel{};
  LibfuseVersion libfuse{};
  bool fuse_device{};
  bool io_uring{};
  bool libfuse_uring_api{};

  // These are deliberately explicit gates.  A successful io_uring_setup is
  // not sufficient: the libfuse ABI and the traditional FUSE device are both
  // still required because notifications and interrupts use /dev/fuse.
  [[nodiscard]] bool eligible() const noexcept;
};

struct CapabilityOverrides {
  std::optional<KernelVersion> kernel;
  std::optional<LibfuseVersion> libfuse;
  std::optional<bool> fuse_device;
  std::optional<bool> io_uring;
  std::optional<bool> libfuse_uring_api;
};

[[nodiscard]] Capabilities probe_capabilities(
    const CapabilityOverrides& overrides = {});

struct Selection {
  enum class Backend : std::uint8_t { dev_fuse, io_uring };

  Backend backend{Backend::dev_fuse};
  CapabilityFailure failure{CapabilityFailure::none};

  [[nodiscard]] bool accelerated() const noexcept {
    return backend == Backend::io_uring;
  }
};

[[nodiscard]] Selection select_backend(const Capabilities& capabilities,
                                       bool requested = true) noexcept;
[[nodiscard]] std::string_view describe(CapabilityFailure failure) noexcept;

// The kernel FUSE-over-io_uring UAPI is newer than the Ubuntu headers on
// which HarnessFS is built.  Ring is therefore a tiny, dependency-free C++20
// wrapper around the stable io_uring syscalls.  libfuse owns request decoding
// and replies; this class only supplies the REGISTER and COMMIT_AND_FETCH
// commands and never contains filesystem semantics.
struct FuseBufferPair {
  void* header{};
  std::uint32_t header_size{};
  void* payload{};
  std::uint32_t payload_size{};
};

enum class FuseCommand : std::uint32_t {
  register_queue = 1,
  commit_and_fetch = 2,
};

struct Completion {
  std::uint64_t user_data{};
  std::int32_t result{};
};

class Ring final {
 public:
  // The returned error is a positive errno value.  A null ring is always a
  // safe result and is how callers fail closed when seccomp or the kernel
  // denies io_uring_setup.
  [[nodiscard]] static std::pair<std::unique_ptr<Ring>, int> open(
      unsigned entries = 8) noexcept;
  ~Ring();
  Ring(Ring&&) noexcept;
  Ring& operator=(Ring&&) noexcept;
  Ring(const Ring&) = delete;
  Ring& operator=(const Ring&) = delete;

  [[nodiscard]] bool valid() const noexcept;
  [[nodiscard]] int submit_register(int fuse_fd, std::uint16_t queue_id,
                                    FuseBufferPair buffers) noexcept;
  [[nodiscard]] int submit_commit_and_fetch(
      int fuse_fd, std::uint16_t queue_id, std::uint64_t commit_id,
      FuseBufferPair buffers) noexcept;
  [[nodiscard]] int submit(unsigned wait_for = 0) noexcept;
  [[nodiscard]] std::optional<Completion> wait() noexcept;

 private:
  struct Impl;
  explicit Ring(std::unique_ptr<Impl> impl) noexcept;
  std::unique_ptr<Impl> impl_;
};

}  // namespace harnessfs::client::io_uring
