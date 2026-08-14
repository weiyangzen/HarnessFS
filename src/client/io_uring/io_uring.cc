#include "io_uring.hpp"

#include <algorithm>
#include <array>
#include <cerrno>
#include <cstddef>
#include <cstring>
#include <dlfcn.h>
#include <fcntl.h>
#include <fstream>
#include <linux/fuse.h>
#include <linux/io_uring.h>
#include <list>
#include <mutex>
#include <optional>
#include <string>
#include <sys/mman.h>
#include <sys/syscall.h>
#include <unistd.h>
#include <vector>

namespace harnessfs::client::io_uring {
namespace {

constexpr KernelVersion kMinimumKernel{6, 14, 0};
constexpr LibfuseVersion kMinimumLibfuse{3, 18, 2};

template <typename Version>
std::optional<Version> parse_version(std::string_view value) noexcept {
  std::array<std::uint32_t, 3> fields{};
  std::size_t field = 0;
  std::size_t index = 0;
  while (field < fields.size() && index < value.size()) {
    if (value[index] < '0' || value[index] > '9') break;
    std::uint64_t number = 0;
    while (index < value.size() && value[index] >= '0' && value[index] <= '9') {
      number = number * 10U + static_cast<unsigned>(value[index] - '0');
      if (number > 0xffffffffU) return std::nullopt;
      ++index;
    }
    fields[field++] = static_cast<std::uint32_t>(number);
    if (field == fields.size()) break;
    if (index >= value.size() || value[index] != '.') break;
    ++index;
  }
  if (field != fields.size()) return std::nullopt;
  return Version{fields[0], fields[1], fields[2]};
}

std::string read_release() {
  std::ifstream input("/proc/sys/kernel/osrelease");
  std::string value;
  std::getline(input, value);
  return value;
}

template <typename Function>
bool resolve(void* library, const char* name, Function& output) noexcept {
  void* symbol = ::dlsym(library, name);
  if (symbol == nullptr || sizeof(symbol) != sizeof(output)) return false;
  std::memcpy(&output, &symbol, sizeof(output));
  return true;
}

struct LibfuseProbe {
  LibfuseVersion version{};
  bool loaded{};
  bool uring_api{};
};

LibfuseProbe probe_libfuse() noexcept {
  LibfuseProbe result;
  void* library = ::dlopen("libfuse3.so.3", RTLD_NOW | RTLD_LOCAL);
  if (library == nullptr) return result;
  using Version = int (*)();
  using PackageVersion = const char* (*)();
  Version version{};
  PackageVersion package_version{};
  bool have_version = resolve(library, "fuse_version", version);
  bool have_package_version = resolve(library, "fuse_pkgversion", package_version);
  using RequestIsUring = bool (*)(void*);
  RequestIsUring request_is_uring{};
  bool have_uring_symbol = resolve(library, "fuse_req_is_uring", request_is_uring);
  if (have_package_version && package_version() != nullptr) {
    auto parsed = parse_libfuse_version(package_version());
    if (parsed) result.version = *parsed;
  }
  if (result.version == LibfuseVersion{} && have_version) {
    const int encoded = version();
    if (encoded >= 300) {
      result.version = {static_cast<std::uint32_t>(encoded / 100),
                        static_cast<std::uint32_t>(encoded % 100), 0};
    }
  }
  result.loaded = have_version && have_package_version;
  result.uring_api = have_uring_symbol && request_is_uring != nullptr;
  ::dlclose(library);
  return result;
}

bool probe_fuse_device() noexcept {
  const int descriptor = ::open("/dev/fuse", O_RDWR | O_CLOEXEC);
  if (descriptor < 0) return false;
  (void)::close(descriptor);
  return true;
}

bool probe_io_uring() noexcept {
#ifdef SYS_io_uring_setup
#ifdef IORING_SETUP_SQE128
  io_uring_params parameters{};
  parameters.flags = IORING_SETUP_SQE128;
  const long descriptor = ::syscall(SYS_io_uring_setup, 1U, &parameters);
  if (descriptor < 0) return false;
  (void)::close(static_cast<int>(descriptor));
  return true;
#else
  return false;
#endif
#else
  return false;
#endif
}

template <typename T>
T* map_ptr(void* base, std::uint32_t offset) noexcept {
  return reinterpret_cast<T*>(static_cast<std::byte*>(base) + offset);
}

struct Pending {
  std::uint64_t user_data{};
  std::array<iovec, 2> buffers{};
};

}  // namespace

std::optional<KernelVersion> parse_kernel_version(
    std::string_view release) noexcept {
  return parse_version<KernelVersion>(release);
}

std::optional<LibfuseVersion> parse_libfuse_version(
    std::string_view version) noexcept {
  return parse_version<LibfuseVersion>(version);
}

bool Capabilities::eligible() const noexcept {
  return kernel >= kMinimumKernel && libfuse >= kMinimumLibfuse &&
         fuse_device && io_uring && libfuse_uring_api;
}

Capabilities probe_capabilities(const CapabilityOverrides& overrides) {
  Capabilities capabilities;
  if (overrides.kernel) {
    capabilities.kernel = *overrides.kernel;
  } else if (const auto parsed = parse_kernel_version(read_release())) {
    capabilities.kernel = *parsed;
  }

  const auto libfuse = probe_libfuse();
  capabilities.libfuse = overrides.libfuse.value_or(libfuse.version);
  capabilities.fuse_device = overrides.fuse_device.value_or(probe_fuse_device());
  capabilities.io_uring = overrides.io_uring.value_or(probe_io_uring());
  capabilities.libfuse_uring_api =
      overrides.libfuse_uring_api.value_or(libfuse.loaded && libfuse.uring_api);
  return capabilities;
}

Selection select_backend(const Capabilities& capabilities,
                         bool requested) noexcept {
  if (!requested) return {Selection::Backend::dev_fuse, CapabilityFailure::disabled};
  if (capabilities.kernel < kMinimumKernel)
    return {Selection::Backend::dev_fuse, CapabilityFailure::kernel_too_old};
  if (capabilities.libfuse < kMinimumLibfuse)
    return {Selection::Backend::dev_fuse, CapabilityFailure::libfuse_too_old};
  if (!capabilities.libfuse_uring_api)
    return {Selection::Backend::dev_fuse, CapabilityFailure::libfuse_uring_api_missing};
  if (!capabilities.io_uring)
    return {Selection::Backend::dev_fuse, CapabilityFailure::io_uring_unavailable};
  if (!capabilities.fuse_device)
    return {Selection::Backend::dev_fuse, CapabilityFailure::fuse_device_unavailable};
  return {Selection::Backend::io_uring, CapabilityFailure::none};
}

std::string_view describe(CapabilityFailure failure) noexcept {
  switch (failure) {
    case CapabilityFailure::none: return "eligible";
    case CapabilityFailure::disabled: return "disabled-by-policy";
    case CapabilityFailure::kernel_too_old: return "kernel-before-6.14";
    case CapabilityFailure::libfuse_too_old: return "libfuse-before-3.18.2";
    case CapabilityFailure::libfuse_uring_api_missing: return "libfuse-uring-api-missing";
    case CapabilityFailure::io_uring_unavailable: return "io-uring-unavailable";
    case CapabilityFailure::fuse_device_unavailable: return "fuse-device-unavailable";
  }
  return "unknown";
}

struct Ring::Impl {
  int fd{-1};
  void* sq_ring{};
  void* cq_ring{};
  void* sqes{};
  std::size_t sq_ring_size{};
  std::size_t cq_ring_size{};
  std::size_t sqes_size{};
  std::size_t sqe_stride{sizeof(io_uring_sqe)};
  unsigned* sq_head{};
  unsigned* sq_tail{};
  unsigned* sq_mask{};
  unsigned* sq_entries{};
  unsigned* sq_flags{};
  unsigned* sq_dropped{};
  unsigned* sq_array{};
  unsigned* cq_head{};
  unsigned* cq_tail{};
  unsigned* cq_mask{};
  unsigned* cq_entries{};
  io_uring_cqe* cqes{};
  std::uint64_t next_user_data{1};
  std::list<Pending> pending;
  bool single_mmap{};

  ~Impl() {
    if (sqes != nullptr && sqes != MAP_FAILED)
      (void)::munmap(sqes, sqes_size);
    if (single_mmap) {
      if (sq_ring != nullptr && sq_ring != MAP_FAILED)
        (void)::munmap(sq_ring, std::max(sq_ring_size, cq_ring_size));
    } else {
      if (sq_ring != nullptr && sq_ring != MAP_FAILED)
        (void)::munmap(sq_ring, sq_ring_size);
      if (cq_ring != nullptr && cq_ring != MAP_FAILED)
        (void)::munmap(cq_ring, cq_ring_size);
    }
    if (fd >= 0) (void)::close(fd);
  }

  [[nodiscard]] io_uring_sqe* next_sqe() noexcept {
    const unsigned head = __atomic_load_n(sq_head, __ATOMIC_ACQUIRE);
    const unsigned tail = __atomic_load_n(sq_tail, __ATOMIC_RELAXED);
    if (tail - head >= *sq_entries) return nullptr;
    const unsigned index = tail & *sq_mask;
    sq_array[index] = index;
    return reinterpret_cast<io_uring_sqe*>(
        static_cast<std::byte*>(sqes) + index * sqe_stride);
  }

  [[nodiscard]] int enqueue(int fuse_fd, FuseCommand command,
                             std::uint16_t queue_id, std::uint64_t commit_id,
                             FuseBufferPair buffers) noexcept {
    auto* sqe = next_sqe();
    if (sqe == nullptr) return EBUSY;
    std::memset(sqe, 0, sizeof(*sqe));
    const auto user_data = next_user_data++;
    sqe->opcode = IORING_OP_URING_CMD;
    sqe->fd = fuse_fd;
    sqe->cmd_op = static_cast<std::uint32_t>(command);
    sqe->addr = reinterpret_cast<std::uint64_t>(nullptr);
    sqe->len = 2;
    sqe->user_data = user_data;
    auto* command_data = reinterpret_cast<std::uint64_t*>(sqe->cmd);
    command_data[0] = 0;  // flags
    command_data[1] = commit_id;
    *reinterpret_cast<std::uint16_t*>(sqe->cmd + 16) = queue_id;
    Pending pending_entry;
    pending_entry.user_data = user_data;
    pending_entry.buffers[0] = {buffers.header, buffers.header_size};
    pending_entry.buffers[1] = {buffers.payload, buffers.payload_size};
    pending.push_back(pending_entry);
    sqe->addr = reinterpret_cast<std::uint64_t>(pending.back().buffers.data());
    const unsigned tail = __atomic_load_n(sq_tail, __ATOMIC_RELAXED);
    __atomic_store_n(sq_tail, tail + 1U, __ATOMIC_RELEASE);
    return 0;
  }
};

std::pair<std::unique_ptr<Ring>, int> Ring::open(unsigned entries) noexcept {
  if (entries == 0) return {nullptr, EINVAL};
#ifdef SYS_io_uring_setup
  auto impl = std::make_unique<Impl>();
  io_uring_params parameters{};
#ifdef IORING_SETUP_SQE128
  // FUSE's command payload contains flags, a commit id, and a queue id
  // (24 bytes), so the ring must use the 128-byte SQE layout.  A regular
  // 64-byte SQE would make the queue-id store overrun the mapped entry.
  parameters.flags = IORING_SETUP_SQE128;
#else
  return {nullptr, ENOTSUP};
#endif
  const long descriptor = ::syscall(SYS_io_uring_setup, entries, &parameters);
  if (descriptor < 0) return {nullptr, errno};
  impl->fd = static_cast<int>(descriptor);
  impl->sq_ring_size = parameters.sq_off.array + parameters.sq_entries * sizeof(unsigned);
  impl->cq_ring_size = parameters.cq_off.cqes + parameters.cq_entries * sizeof(io_uring_cqe);
  impl->sqe_stride = sizeof(io_uring_sqe) * 2U;
  impl->sqes_size = parameters.sq_entries * impl->sqe_stride;
  impl->single_mmap = (parameters.features & IORING_FEAT_SINGLE_MMAP) != 0;
  if (impl->single_mmap) {
    const auto size = std::max(impl->sq_ring_size, impl->cq_ring_size);
    impl->sq_ring = ::mmap(nullptr, size, PROT_READ | PROT_WRITE, MAP_SHARED,
                           impl->fd, IORING_OFF_SQ_RING);
    if (impl->sq_ring == MAP_FAILED) return {nullptr, errno};
    impl->cq_ring = impl->sq_ring;
  } else {
    impl->sq_ring = ::mmap(nullptr, impl->sq_ring_size, PROT_READ | PROT_WRITE,
                           MAP_SHARED, impl->fd, IORING_OFF_SQ_RING);
    if (impl->sq_ring == MAP_FAILED) return {nullptr, errno};
    impl->cq_ring = ::mmap(nullptr, impl->cq_ring_size, PROT_READ | PROT_WRITE,
                           MAP_SHARED, impl->fd, IORING_OFF_CQ_RING);
    if (impl->cq_ring == MAP_FAILED) return {nullptr, errno};
  }
  impl->sqes = ::mmap(nullptr, impl->sqes_size, PROT_READ | PROT_WRITE,
                      MAP_SHARED, impl->fd, IORING_OFF_SQES);
  if (impl->sqes == MAP_FAILED) return {nullptr, errno};
  impl->sq_head = map_ptr<unsigned>(impl->sq_ring, parameters.sq_off.head);
  impl->sq_tail = map_ptr<unsigned>(impl->sq_ring, parameters.sq_off.tail);
  impl->sq_mask = map_ptr<unsigned>(impl->sq_ring, parameters.sq_off.ring_mask);
  impl->sq_entries = map_ptr<unsigned>(impl->sq_ring, parameters.sq_off.ring_entries);
  impl->sq_flags = map_ptr<unsigned>(impl->sq_ring, parameters.sq_off.flags);
  impl->sq_dropped = map_ptr<unsigned>(impl->sq_ring, parameters.sq_off.dropped);
  impl->sq_array = map_ptr<unsigned>(impl->sq_ring, parameters.sq_off.array);
  impl->cq_head = map_ptr<unsigned>(impl->cq_ring, parameters.cq_off.head);
  impl->cq_tail = map_ptr<unsigned>(impl->cq_ring, parameters.cq_off.tail);
  impl->cq_mask = map_ptr<unsigned>(impl->cq_ring, parameters.cq_off.ring_mask);
  impl->cq_entries = map_ptr<unsigned>(impl->cq_ring, parameters.cq_off.ring_entries);
  impl->cqes = map_ptr<io_uring_cqe>(impl->cq_ring, parameters.cq_off.cqes);
    return {std::unique_ptr<Ring>(new Ring(std::move(impl))), 0};
#else
  (void)entries;
  return {nullptr, ENOSYS};
#endif
}

Ring::Ring(std::unique_ptr<Impl> impl) noexcept : impl_(std::move(impl)) {}
Ring::~Ring() = default;
Ring::Ring(Ring&&) noexcept = default;
Ring& Ring::operator=(Ring&&) noexcept = default;
bool Ring::valid() const noexcept { return impl_ != nullptr && impl_->fd >= 0; }

int Ring::submit_register(int fuse_fd, std::uint16_t queue_id,
                          FuseBufferPair buffers) noexcept {
  if (!valid() || fuse_fd < 0 || buffers.header == nullptr || buffers.payload == nullptr)
    return EINVAL;
  return impl_->enqueue(fuse_fd, FuseCommand::register_queue, queue_id, 0, buffers);
}

int Ring::submit_commit_and_fetch(int fuse_fd, std::uint16_t queue_id,
                                  std::uint64_t commit_id,
                                  FuseBufferPair buffers) noexcept {
  if (!valid() || fuse_fd < 0 || buffers.header == nullptr || buffers.payload == nullptr)
    return EINVAL;
  return impl_->enqueue(fuse_fd, FuseCommand::commit_and_fetch, queue_id, commit_id,
                        buffers);
}

int Ring::submit(unsigned wait_for) noexcept {
  if (!valid()) return ENODEV;
#ifdef SYS_io_uring_enter
  const unsigned tail = __atomic_load_n(impl_->sq_tail, __ATOMIC_ACQUIRE);
  const unsigned head = __atomic_load_n(impl_->sq_head, __ATOMIC_RELAXED);
  const unsigned count = tail - head;
  const unsigned flags = wait_for == 0 ? 0U : IORING_ENTER_GETEVENTS;
  const long result = ::syscall(SYS_io_uring_enter, impl_->fd, count, wait_for,
                                flags, nullptr, 0);
  return result < 0 ? errno : 0;
#else
  (void)wait_for;
  return ENOSYS;
#endif
}

std::optional<Completion> Ring::wait() noexcept {
  if (!valid()) return std::nullopt;
  unsigned head = __atomic_load_n(impl_->cq_head, __ATOMIC_RELAXED);
  const unsigned tail = __atomic_load_n(impl_->cq_tail, __ATOMIC_ACQUIRE);
  if (head == tail) {
    if (submit(1) != 0) return std::nullopt;
    head = __atomic_load_n(impl_->cq_head, __ATOMIC_RELAXED);
    if (head == __atomic_load_n(impl_->cq_tail, __ATOMIC_ACQUIRE)) return std::nullopt;
  }
  const auto cqe = impl_->cqes[head & *impl_->cq_mask];
  __atomic_store_n(impl_->cq_head, head + 1U, __ATOMIC_RELEASE);
  const auto found = std::find_if(impl_->pending.begin(), impl_->pending.end(),
                                  [&cqe](const Pending& pending) {
                                    return pending.user_data == cqe.user_data;
                                  });
  if (found != impl_->pending.end()) impl_->pending.erase(found);
  return Completion{cqe.user_data, cqe.res};
}

}  // namespace harnessfs::client::io_uring
