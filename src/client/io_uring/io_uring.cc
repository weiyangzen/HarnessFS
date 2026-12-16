#include "io_uring.hpp"

#include <algorithm>
#include <array>
#include <cerrno>
#include <cstddef>
#include <cstring>
#include <fcntl.h>
#include <fstream>
#include <new>
#include <string>
#include <sys/mman.h>
#include <sys/uio.h>
#include <unistd.h>

#ifdef __linux__
#include <linux/fuse.h>
#include <linux/io_uring.h>
#include <sys/syscall.h>
#if __has_include(<fuse3/fuse_lowlevel.h>)
#ifndef FUSE_USE_VERSION
#define FUSE_USE_VERSION 312
#endif
#include <fuse3/fuse_lowlevel.h>
#define HFS_URING_HAS_LIBFUSE3 1
#else
#define HFS_URING_HAS_LIBFUSE3 0
#endif
#endif  // __linux__

namespace harnessfs::client::io_uring {
namespace {

constexpr KernelVersion kMinimumKernel{6, 14, 0};
constexpr LibfuseVersion kMinimumLibfuse{3, 18, 2};
constexpr unsigned kMaxRingEntries = 4096U;

struct SqEntryPrefix48 {
  std::uint8_t opcode{}, flags{};
  std::uint16_t ioprio{};
  std::int32_t fd{-1};
  std::uint32_t cmd_op{}, pad1{};
  std::uint64_t addr{};
  std::uint32_t len{}, rw_flags{};
  std::uint64_t user_data{};
  std::uint16_t buf_index{}, personality{};
  std::int32_t file_index{};
};
static_assert(sizeof(SqEntryPrefix48) == kSqeCmdOffset, "SQE prefix must be 48 bytes");

struct CqEntry16 {
  std::uint64_t user_data{};
  std::int32_t res{};
  std::uint32_t flags{};
};
static_assert(sizeof(CqEntry16) == 16U, "io_uring_cqe ABI must be 16 bytes");

#ifdef __linux__
static_assert(sizeof(io_uring_sqe) == kSqe64Bytes, "io_uring_sqe base size must be 64 bytes");
static_assert(offsetof(io_uring_sqe, cmd) == kSqeCmdOffset, "io_uring_sqe::cmd offset must be 48 bytes");
static_assert(sizeof(io_uring_cqe) == sizeof(CqEntry16), "io_uring_cqe size must match CqEntry16");
#ifdef IORING_OP_URING_CMD
static_assert(IORING_OP_URING_CMD == kIoringOpUringCmd, "IORING_OP_URING_CMD opcode mismatch");
#endif
#endif

struct PendingSlot {
  std::uint64_t user_data{};
  std::array<struct iovec, 2> buffers{};
  bool in_use{false};
};

unsigned round_up_pow2(unsigned n) noexcept {
  unsigned v = 1U;
  while (v < n) v <<= 1U;
  return v;
}

template <typename Version>
std::optional<Version> parse_version(std::string_view value) noexcept {
  std::array<std::uint32_t, 3> fields{};
  std::size_t field = 0, index = 0;
  while (field < fields.size() && index < value.size()) {
    if (value[index] < '0' || value[index] > '9') break;
    std::uint64_t number = 0;
    while (index < value.size() && value[index] >= '0' && value[index] <= '9') {
      number = number * 10U + static_cast<unsigned>(value[index++] - '0');
      if (number > 0xffffffffU) return std::nullopt;
    }
    fields[field++] = static_cast<std::uint32_t>(number);
    if (field == fields.size()) break;
    if (index >= value.size() || value[index] != '.') break;
    ++index;
  }
  return field == fields.size() ? std::optional<Version>(Version{fields[0], fields[1], fields[2]})
                                : std::nullopt;
}

CapabilityFailure errno_to_failure(int err) noexcept {
  if (err == EPERM || err == EACCES) return CapabilityFailure::io_uring_eperm;
  if (err == ENOSYS || err == ENOTSUP || err == EOPNOTSUPP) return CapabilityFailure::io_uring_enosys;
  return CapabilityFailure::io_uring_unavailable;
}

#ifdef __linux__
std::string read_release() {
  std::ifstream input("/proc/sys/kernel/osrelease");
  std::string value;
  std::getline(input, value);
  return value;
}

struct LibfuseProbe { LibfuseVersion version{}; bool uring_api{}; };

LibfuseProbe probe_libfuse() noexcept {
  LibfuseProbe out{};
#if HFS_URING_HAS_LIBFUSE3
  if (const char* pkg = ::fuse_pkgversion(); pkg != nullptr) {
    if (auto parsed = parse_libfuse_version(pkg)) out.version = *parsed;
  }
  if (out.version == LibfuseVersion{}) {
    if (const int enc = ::fuse_version(); enc >= 300) {
      out.version = {static_cast<std::uint32_t>(enc / 100), static_cast<std::uint32_t>(enc % 100), 0};
    }
  }
  out.uring_api = out.version >= kMinimumLibfuse;
#endif
  return out;
}

bool probe_fuse_device() noexcept {
  const int fd = ::open("/dev/fuse", O_RDWR | O_CLOEXEC);
  if (fd < 0) return false;
  (void)::close(fd);
  return true;
}

bool probe_config_fuse_io_uring(const KernelVersion& kernel) noexcept {
  std::ifstream param("/sys/module/fuse/parameters/enable_uring");
  if (param.is_open()) {
    char ch = '\0';
    if (param >> ch) return ch == 'Y' || ch == 'y' || ch == '1';
  }
  return kernel >= kMinimumKernel;
}

std::pair<bool, int> probe_io_uring_syscall() noexcept {
#if defined(SYS_io_uring_setup) && defined(IORING_SETUP_SQE128)
  io_uring_params parameters{};
  parameters.flags = IORING_SETUP_SQE128;
  const long fd = ::syscall(SYS_io_uring_setup, 1U, &parameters);
  if (fd < 0) return {false, errno};
  (void)::close(static_cast<int>(fd));
  return {true, 0};
#else
  return {false, ENOSYS};
#endif
}

template <typename T>
T* map_ptr(void* base, std::uint32_t offset) noexcept {
  return reinterpret_cast<T*>(static_cast<std::byte*>(base) + offset);
}
#endif  // __linux__

}  // namespace

std::optional<KernelVersion> parse_kernel_version(std::string_view release) noexcept {
  return parse_version<KernelVersion>(release);
}
std::optional<LibfuseVersion> parse_libfuse_version(std::string_view version) noexcept {
  return parse_version<LibfuseVersion>(version);
}

bool Capabilities::eligible() const noexcept {
  return is_linux && kernel >= kMinimumKernel && libfuse >= kMinimumLibfuse &&
         config_fuse_io_uring && libfuse_uring_api && io_uring && fuse_device;
}

Capabilities probe_capabilities(const CapabilityOverrides& overrides) {
  Capabilities caps{};
#ifdef __linux__
  caps.is_linux = true;
  if (const auto parsed = parse_kernel_version(read_release())) caps.kernel = *parsed;
  const auto lf = probe_libfuse();
  caps.libfuse = lf.version;
  caps.libfuse_uring_api = lf.uring_api;
  caps.fuse_device = probe_fuse_device();
  const auto [uring_ok, uring_err] = probe_io_uring_syscall();
  caps.io_uring = uring_ok;
  caps.probe_errno = uring_err;
  caps.config_fuse_io_uring = probe_config_fuse_io_uring(caps.kernel);
#else
  caps.is_linux = false;
  caps.config_fuse_io_uring = false;
  caps.probe_errno = ENOSYS;
#endif
  if (overrides.is_linux) caps.is_linux = *overrides.is_linux;
  if (overrides.kernel) caps.kernel = *overrides.kernel;
  if (overrides.libfuse) caps.libfuse = *overrides.libfuse;
  if (overrides.fuse_device) caps.fuse_device = *overrides.fuse_device;
  if (overrides.io_uring) caps.io_uring = *overrides.io_uring;
  if (overrides.libfuse_uring_api) caps.libfuse_uring_api = *overrides.libfuse_uring_api;
  if (overrides.config_fuse_io_uring) {
    caps.config_fuse_io_uring = *overrides.config_fuse_io_uring;
  } else if (overrides.is_linux.value_or(caps.is_linux) &&
             caps.kernel >= kMinimumKernel && overrides.io_uring.value_or(false)) {
    caps.config_fuse_io_uring = true;
  }
  if (overrides.probe_errno) caps.probe_errno = *overrides.probe_errno;
  return caps;
}

Selection select_backend(const Capabilities& capabilities, bool requested) noexcept {
  if (!requested) return {Selection::Backend::dev_fuse, CapabilityFailure::disabled};
  if (!capabilities.is_linux) return {Selection::Backend::dev_fuse, CapabilityFailure::non_linux};
  if (capabilities.kernel < kMinimumKernel) return {Selection::Backend::dev_fuse, CapabilityFailure::kernel_too_old};
  if (capabilities.libfuse < kMinimumLibfuse) return {Selection::Backend::dev_fuse, CapabilityFailure::libfuse_too_old};
  if (!capabilities.config_fuse_io_uring) {
    return {Selection::Backend::dev_fuse, CapabilityFailure::config_fuse_io_uring_disabled};
  }
  if (!capabilities.libfuse_uring_api) {
    return {Selection::Backend::dev_fuse, CapabilityFailure::libfuse_uring_api_missing};
  }
  if (!capabilities.io_uring) {
    return {Selection::Backend::dev_fuse,
            capabilities.probe_errno != 0 ? errno_to_failure(capabilities.probe_errno)
                                          : CapabilityFailure::io_uring_unavailable};
  }
  if (!capabilities.fuse_device) return {Selection::Backend::dev_fuse, CapabilityFailure::fuse_device_unavailable};
  return {Selection::Backend::io_uring, CapabilityFailure::none};
}

std::string_view describe(CapabilityFailure failure) noexcept {
  switch (failure) {
    case CapabilityFailure::none: return "io_uring=on";
    case CapabilityFailure::disabled: return "io_uring=off:disabled";
    case CapabilityFailure::non_linux: return "io_uring=off:non_linux";
    case CapabilityFailure::kernel_too_old: return "io_uring=off:kernel<6.14";
    case CapabilityFailure::libfuse_too_old: return "io_uring=off:libfuse<3.18.2";
    case CapabilityFailure::config_fuse_io_uring_disabled: return "io_uring=off:no_config_fuse_io_uring";
    case CapabilityFailure::libfuse_uring_api_missing: return "io_uring=off:fuse_cap_io_uring_missing";
    case CapabilityFailure::io_uring_enosys: return "io_uring=off:enosys";
    case CapabilityFailure::io_uring_eperm: return "io_uring=off:eperm";
    case CapabilityFailure::io_uring_unavailable: return "io_uring=off:unavailable";
    case CapabilityFailure::fuse_device_unavailable: return "io_uring=off:no_fuse_device";
  }
  return "io_uring=off:unknown";
}

std::string format_status_reason(const Selection& selection, bool tier_b_passthrough) {
  if (selection.accelerated()) {
    return std::string("tier=tier-c;transport=io_uring;") +
           (tier_b_passthrough ? "passthrough=on;" : "") + "io_uring=on";
  }
  std::string out = std::string("tier=") + (tier_b_passthrough ? "tier-b" : "tier-a") + ";transport=dev_fuse;";
  if (tier_b_passthrough) out += "passthrough=on;";
  out.append(describe(selection.failure));
  return out;
}

Selection negotiate_fuse_init_flags(std::uint64_t conn_capable, std::uint64_t& conn_want,
                                    const Capabilities& capabilities, bool requested) noexcept {
  const Selection sel = select_backend(capabilities, requested);
  if (!sel.accelerated()) {
    conn_want &= ~kFuseCapIoUring;
    return sel;
  }
  if ((conn_capable & kFuseCapIoUring) == 0ULL) {
    conn_want &= ~kFuseCapIoUring;
    return {Selection::Backend::dev_fuse, CapabilityFailure::config_fuse_io_uring_disabled};
  }
  conn_want |= kFuseCapIoUring;
  return sel;
}

struct Ring::Impl {
  int fd{-1};
  bool is_simulated{false}, single_mmap{false};
  void *sq_ring{nullptr}, *cq_ring{nullptr}, *sqes{nullptr}, *cqes{nullptr};
  std::size_t sq_ring_size{}, cq_ring_size{}, sqes_size{}, sqe_stride{kSqe128Bytes};
  unsigned *sq_head{}, *sq_tail{}, *sq_mask{}, *sq_entries{}, *sq_array{};
  unsigned *cq_head{}, *cq_tail{}, *cq_mask{}, *cq_entries{};

  unsigned sim_sq_head{}, sim_sq_tail{}, sim_sq_mask{}, sim_sq_entries{};
  unsigned sim_cq_head{}, sim_cq_tail{}, sim_cq_mask{}, sim_cq_entries{};
  unsigned* sim_sq_array{nullptr};
  std::byte* sim_sqes{nullptr};
  CqEntry16* sim_cqes{nullptr};

  PendingSlot* slots{nullptr};
  std::uint32_t* free_stack{nullptr};
  unsigned slot_capacity{}, free_top{};
  std::uint64_t next_seq{1};
  std::optional<std::uint64_t> last_user_data{};

  ~Impl() {
    delete[] free_stack;
    delete[] slots;
    if (is_simulated) {
      delete[] sim_cqes;
      delete[] sim_sqes;
      delete[] sim_sq_array;
      return;
    }
    if (sqes != nullptr && sqes != MAP_FAILED) (void)::munmap(sqes, sqes_size);
    if (single_mmap) {
      if (sq_ring != nullptr && sq_ring != MAP_FAILED) {
        (void)::munmap(sq_ring, std::max(sq_ring_size, cq_ring_size));
      }
    } else {
      if (sq_ring != nullptr && sq_ring != MAP_FAILED) (void)::munmap(sq_ring, sq_ring_size);
      if (cq_ring != nullptr && cq_ring != MAP_FAILED) (void)::munmap(cq_ring, cq_ring_size);
    }
    if (fd >= 0) (void)::close(fd);
  }

  [[nodiscard]] bool init_fixed_slots(unsigned count) noexcept {
    if (count == 0 || count > 0xffffU) return false;
    slots = new (std::nothrow) PendingSlot[count];
    free_stack = new (std::nothrow) std::uint32_t[count];
    if (slots == nullptr || free_stack == nullptr) return false;
    slot_capacity = count;
    free_top = count;
    for (unsigned i = 0; i < count; ++i) free_stack[i] = static_cast<std::uint32_t>(count - 1U - i);
    return true;
  }

  [[nodiscard]] std::byte* next_sqe_bytes() noexcept {
    const unsigned head = __atomic_load_n(sq_head, __ATOMIC_ACQUIRE);
    const unsigned tail = __atomic_load_n(sq_tail, __ATOMIC_RELAXED);
    if (tail - head >= *sq_entries) return nullptr;
    const unsigned index = tail & *sq_mask;
    sq_array[index] = index;
    return static_cast<std::byte*>(sqes) + index * sqe_stride;
  }

  [[nodiscard]] int enqueue(int fuse_fd, FuseCommand command, std::uint16_t queue_id,
                            std::uint64_t commit_id, FuseBufferPair buffers) noexcept {
    if (free_top == 0) return EBUSY;
    std::byte* sqe_raw = next_sqe_bytes();
    if (sqe_raw == nullptr) return EBUSY;

    std::memset(sqe_raw, 0, sqe_stride);

    const std::uint32_t slot_idx = free_stack[--free_top];
    const std::uint64_t user_data = ((next_seq++) << 16U) | static_cast<std::uint64_t>(slot_idx & 0xffffU);
    PendingSlot& slot = slots[slot_idx];
    slot.in_use = true;
    slot.user_data = user_data;
    slot.buffers[0] = {buffers.header, buffers.header_size};
    slot.buffers[1] = {buffers.payload, buffers.payload_size};

    SqEntryPrefix48 prefix{};
    prefix.opcode = kIoringOpUringCmd;
    prefix.fd = fuse_fd;
    prefix.cmd_op = static_cast<std::uint32_t>(command);
    prefix.addr = static_cast<std::uint64_t>(reinterpret_cast<std::uintptr_t>(slot.buffers.data()));
    prefix.len = 2U;
    prefix.user_data = user_data;
    std::memcpy(sqe_raw, &prefix, sizeof(prefix));

    const FuseUringCmdReq cmd{0ULL, commit_id, queue_id, {0, 0, 0, 0, 0, 0}};
    std::memcpy(sqe_raw + kSqeCmdOffset, &cmd, sizeof(cmd));

    last_user_data = user_data;
    const unsigned tail = __atomic_load_n(sq_tail, __ATOMIC_RELAXED);
    __atomic_store_n(sq_tail, tail + 1U, __ATOMIC_RELEASE);
    return 0;
  }

  void release_slot_by_user_data(std::uint64_t user_data) noexcept {
    const unsigned idx = static_cast<unsigned>(user_data & 0xffffU);
    if (idx < slot_capacity && slots[idx].in_use && slots[idx].user_data == user_data) {
      slots[idx].in_use = false;
      slots[idx].user_data = 0;
      free_stack[free_top++] = static_cast<std::uint32_t>(idx);
    }
  }
};

std::pair<std::unique_ptr<Ring>, int> Ring::open_simulated(unsigned entries) noexcept {
  if (entries == 0 || entries > kMaxRingEntries) return {nullptr, EINVAL};
  const unsigned cap = round_up_pow2(entries), cq_cap = cap * 2U;
  std::unique_ptr<Impl> impl(new (std::nothrow) Impl());
  if (impl == nullptr) return {nullptr, ENOMEM};
  impl->is_simulated = true;
  impl->fd = 0;
  impl->sqe_stride = kSqe128Bytes;
  impl->sqes_size = static_cast<std::size_t>(cap) * kSqe128Bytes;
  impl->sim_sq_entries = cap;
  impl->sim_sq_mask = cap - 1U;
  impl->sim_cq_entries = cq_cap;
  impl->sim_cq_mask = cq_cap - 1U;
  impl->sim_sq_array = new (std::nothrow) unsigned[cap]();
  impl->sim_sqes = new (std::nothrow) std::byte[impl->sqes_size]();
  impl->sim_cqes = new (std::nothrow) CqEntry16[cq_cap]();
  if (!impl->sim_sq_array || !impl->sim_sqes || !impl->sim_cqes || !impl->init_fixed_slots(cap)) {
    return {nullptr, ENOMEM};
  }
  impl->sq_head = &impl->sim_sq_head;
  impl->sq_tail = &impl->sim_sq_tail;
  impl->sq_mask = &impl->sim_sq_mask;
  impl->sq_entries = &impl->sim_sq_entries;
  impl->sq_array = impl->sim_sq_array;
  impl->sqes = impl->sim_sqes;
  impl->cq_head = &impl->sim_cq_head;
  impl->cq_tail = &impl->sim_cq_tail;
  impl->cq_mask = &impl->sim_cq_mask;
  impl->cq_entries = &impl->sim_cq_entries;
  impl->cqes = impl->sim_cqes;
  std::unique_ptr<Ring> ring(new (std::nothrow) Ring(std::move(impl)));
  return ring ? std::pair{std::move(ring), 0} : std::pair<std::unique_ptr<Ring>, int>{nullptr, ENOMEM};
}

std::pair<std::unique_ptr<Ring>, int> Ring::open(unsigned entries) noexcept {
  if (entries == 0 || entries > kMaxRingEntries) return {nullptr, EINVAL};
#if defined(__linux__) && defined(SYS_io_uring_setup) && defined(IORING_SETUP_SQE128)
  std::unique_ptr<Impl> impl(new (std::nothrow) Impl());
  if (impl == nullptr) return {nullptr, ENOMEM};
  io_uring_params parameters{};
  parameters.flags = IORING_SETUP_SQE128;
  const long descriptor = ::syscall(SYS_io_uring_setup, entries, &parameters);
  if (descriptor < 0) return {nullptr, errno};
  impl->fd = static_cast<int>(descriptor);
  if (parameters.sq_entries == 0 || parameters.sq_entries > 0xffffU) return {nullptr, EOVERFLOW};
  if (!impl->init_fixed_slots(parameters.sq_entries)) return {nullptr, ENOMEM};

  impl->sq_ring_size = parameters.sq_off.array + parameters.sq_entries * sizeof(unsigned);
  impl->cq_ring_size = parameters.cq_off.cqes + parameters.cq_entries * sizeof(io_uring_cqe);
  impl->sqe_stride = kSqe128Bytes;
  impl->sqes_size = parameters.sq_entries * impl->sqe_stride;
  impl->single_mmap = (parameters.features & IORING_FEAT_SINGLE_MMAP) != 0;
  if (impl->single_mmap) {
    impl->sq_ring = ::mmap(nullptr, std::max(impl->sq_ring_size, impl->cq_ring_size),
                           PROT_READ | PROT_WRITE, MAP_SHARED, impl->fd, IORING_OFF_SQ_RING);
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
  impl->sq_array = map_ptr<unsigned>(impl->sq_ring, parameters.sq_off.array);
  impl->cq_head = map_ptr<unsigned>(impl->cq_ring, parameters.cq_off.head);
  impl->cq_tail = map_ptr<unsigned>(impl->cq_ring, parameters.cq_off.tail);
  impl->cq_mask = map_ptr<unsigned>(impl->cq_ring, parameters.cq_off.ring_mask);
  impl->cq_entries = map_ptr<unsigned>(impl->cq_ring, parameters.cq_off.ring_entries);
  impl->cqes = map_ptr<io_uring_cqe>(impl->cq_ring, parameters.cq_off.cqes);

  std::unique_ptr<Ring> ring(new (std::nothrow) Ring(std::move(impl)));
  return ring ? std::pair{std::move(ring), 0} : std::pair<std::unique_ptr<Ring>, int>{nullptr, ENOMEM};
#else
  (void)entries;
  return {nullptr, ENOSYS};
#endif
}

Ring::Ring(std::unique_ptr<Impl> impl) noexcept : impl_(std::move(impl)) {}
Ring::~Ring() = default;
Ring::Ring(Ring&&) noexcept = default;
Ring& Ring::operator=(Ring&&) noexcept = default;

bool Ring::valid() const noexcept { return impl_ != nullptr && (impl_->is_simulated || impl_->fd >= 0); }
bool Ring::simulated() const noexcept { return impl_ != nullptr && impl_->is_simulated; }
std::size_t Ring::sqe_stride() const noexcept { return impl_ ? impl_->sqe_stride : 0U; }
unsigned Ring::capacity() const noexcept { return impl_ ? impl_->slot_capacity : 0U; }
unsigned Ring::in_flight() const noexcept { return impl_ ? (impl_->slot_capacity - impl_->free_top) : 0U; }

int Ring::submit_register(int fuse_fd, std::uint16_t queue_id, FuseBufferPair buffers) noexcept {
  if (!valid() || fuse_fd < 0 || !buffers.header || !buffers.payload) return EINVAL;
  return impl_->enqueue(fuse_fd, FuseCommand::register_queue, queue_id, 0ULL, buffers);
}

int Ring::submit_commit_and_fetch(int fuse_fd, std::uint16_t queue_id,
                                  std::uint64_t commit_id, FuseBufferPair buffers) noexcept {
  if (!valid() || fuse_fd < 0 || !buffers.header || !buffers.payload) return EINVAL;
  return impl_->enqueue(fuse_fd, FuseCommand::commit_and_fetch, queue_id, commit_id, buffers);
}

int Ring::submit(unsigned wait_for) noexcept {
  if (!valid()) return ENODEV;
  if (impl_->is_simulated) {
    const unsigned tail = __atomic_load_n(impl_->sq_tail, __ATOMIC_ACQUIRE);
    __atomic_store_n(impl_->sq_head, tail, __ATOMIC_RELEASE);
    if (wait_for > 0) {
      const unsigned ch = __atomic_load_n(impl_->cq_head, __ATOMIC_RELAXED);
      const unsigned ct = __atomic_load_n(impl_->cq_tail, __ATOMIC_ACQUIRE);
      if (ct - ch < wait_for) return EAGAIN;
    }
    return 0;
  }
#if defined(__linux__) && defined(SYS_io_uring_enter)
  const unsigned tail = __atomic_load_n(impl_->sq_tail, __ATOMIC_ACQUIRE);
  const unsigned head = __atomic_load_n(impl_->sq_head, __ATOMIC_RELAXED);
  const unsigned flags = wait_for == 0U ? 0U : IORING_ENTER_GETEVENTS;
  const long result = ::syscall(SYS_io_uring_enter, impl_->fd, tail - head, wait_for, flags, nullptr, 0);
  return result < 0 ? errno : 0;
#else
  (void)wait_for;
  return ENOSYS;
#endif
}

std::optional<Completion> Ring::wait() noexcept {
  if (!valid()) return std::nullopt;
  unsigned head = __atomic_load_n(impl_->cq_head, __ATOMIC_RELAXED);
  if (head == __atomic_load_n(impl_->cq_tail, __ATOMIC_ACQUIRE)) {
    if (submit(1U) != 0) return std::nullopt;
    head = __atomic_load_n(impl_->cq_head, __ATOMIC_RELAXED);
    if (head == __atomic_load_n(impl_->cq_tail, __ATOMIC_ACQUIRE)) return std::nullopt;
  }
  CqEntry16 cqe{};
  std::memcpy(&cqe, static_cast<const std::byte*>(impl_->cqes) + (head & *impl_->cq_mask) * sizeof(CqEntry16),
              sizeof(cqe));
  __atomic_store_n(impl_->cq_head, head + 1U, __ATOMIC_RELEASE);
  impl_->release_slot_by_user_data(cqe.user_data);
  return Completion{cqe.user_data, cqe.res};
}

void Ring::poison_sqe_region(std::uint8_t byte_pattern) noexcept {
  if (valid() && impl_->is_simulated && impl_->sqes) std::memset(impl_->sqes, byte_pattern, impl_->sqes_size);
}

std::span<const std::byte> Ring::inspect_sqe_bytes(unsigned slot_index) const noexcept {
  if (!valid() || !impl_->sqes || slot_index >= impl_->slot_capacity) return {};
  return {static_cast<const std::byte*>(impl_->sqes) + slot_index * impl_->sqe_stride, impl_->sqe_stride};
}

std::optional<std::uint64_t> Ring::last_submitted_user_data() const noexcept {
  return valid() ? impl_->last_user_data : std::nullopt;
}

int Ring::complete_simulated(std::uint64_t user_data, std::int32_t result) noexcept {
  if (!valid() || !impl_->is_simulated) return ENOTSUP;
  const unsigned head = __atomic_load_n(impl_->cq_head, __ATOMIC_ACQUIRE);
  const unsigned tail = __atomic_load_n(impl_->cq_tail, __ATOMIC_RELAXED);
  if (tail - head >= *impl_->cq_entries) return EOVERFLOW;
  const CqEntry16 cqe{user_data, result, 0U};
  std::memcpy(static_cast<std::byte*>(impl_->cqes) + (tail & *impl_->cq_mask) * sizeof(CqEntry16),
              &cqe, sizeof(cqe));
  __atomic_store_n(impl_->cq_tail, tail + 1U, __ATOMIC_RELEASE);
  return 0;
}

TransportTier DispatchPlan::tier() const noexcept {
  if (selection.accelerated()) return TransportTier::tier_c_io_uring;
  return tier_b_passthrough ? TransportTier::tier_b_passthrough : TransportTier::tier_a_dev_fuse;
}
std::string DispatchPlan::status_reason() const { return format_status_reason(selection, tier_b_passthrough); }

DispatchPlan make_dispatch_plan(const Capabilities& caps, bool requested, bool tier_b) noexcept {
  return {caps, select_backend(caps, requested), requested, tier_b};
}
DispatchPlan probe_dispatch_plan(bool requested, bool tier_b) {
  return make_dispatch_plan(probe_capabilities(), requested, tier_b);
}

Session::Session(std::shared_ptr<core::LowLevelSession> semantic, Capabilities caps, bool requested)
    : Session(std::move(semantic), caps, SessionOptions{requested, false, 64U, {}}) {}

Session::Session(std::shared_ptr<core::LowLevelSession> semantic, Capabilities caps, SessionOptions opts)
    : semantic_(std::move(semantic)),
      plan_(make_dispatch_plan(caps, opts.requested, opts.tier_b_passthrough)),
      ring_entries_(opts.ring_entries == 0U ? 64U : opts.ring_entries),
      ring_opener_(std::move(opts.ring_opener)) {}

Session::~Session() { if (created_ || ring_) destroy(); }

core::Error Session::create(core::Dispatcher& dispatcher, std::string_view source) {
  if (!semantic_) return {ENODEV};
  if (created_) return {EBUSY};
  const auto create_traditional = [&]() -> core::Error {
    ring_.reset();
    const core::Error err = semantic_->create(dispatcher, source);
    created_ = !err;
    return err;
  };
  if (!plan_.selection.accelerated()) return create_traditional();

  if (ring_opener_) {
    auto [opened_ring, ring_err] = ring_opener_(ring_entries_);
    if (!opened_ring || !opened_ring->valid()) {
      plan_.selection = {Selection::Backend::dev_fuse, errno_to_failure(ring_err)};
      return create_traditional();
    }
    ring_ = std::move(opened_ring);
  } else {
#ifdef __linux__
    auto [opened_ring, ring_err] = Ring::open(ring_entries_);
    if (!opened_ring || !opened_ring->valid()) {
      plan_.selection = {Selection::Backend::dev_fuse, errno_to_failure(ring_err)};
      return create_traditional();
    }
    ring_ = std::move(opened_ring);
#endif
  }

  const core::Error err = semantic_->create(dispatcher, source);
  if (!err) {
    created_ = true;
    return {};
  }
  ring_.reset();
  semantic_->destroy();
  plan_.selection = {Selection::Backend::dev_fuse, errno_to_failure(err.number)};
  return create_traditional();
}

core::Error Session::mount(std::string_view mp) { return semantic_ ? semantic_->mount(mp) : core::Error{ENODEV}; }
core::Error Session::loop() { return semantic_ ? semantic_->loop() : core::Error{ENODEV}; }
void Session::request_exit() noexcept { if (semantic_) semantic_->request_exit(); }
void Session::unmount() noexcept { if (semantic_) semantic_->unmount(); }
void Session::destroy() noexcept {
  ring_.reset();
  if (semantic_) semantic_->destroy();
  created_ = false;
}

Selection::Backend Session::backend() const noexcept { return plan_.selection.backend; }
TransportTier Session::tier() const noexcept { return plan_.tier(); }
CapabilityFailure Session::fallback_reason() const noexcept { return plan_.selection.failure; }
const DispatchPlan& Session::plan() const noexcept { return plan_; }
std::string Session::status_reason() const { return plan_.status_reason(); }
bool Session::has_active_ring() const noexcept { return ring_ && ring_->valid(); }
Ring* Session::active_ring() noexcept { return ring_.get(); }

std::shared_ptr<core::LowLevelSession> make_session(bool requested) {
  return make_session(probe_capabilities(), requested);
}
std::shared_ptr<core::LowLevelSession> make_session(const Capabilities& caps, bool requested) {
  return std::make_shared<Session>(core::make_libfuse_session(), caps, requested);
}

}  // namespace harnessfs::client::io_uring
