#include <harnessfs/extensions/repair/extension.hpp>

#include <algorithm>
#include <array>
#include <mutex>
#include <span>
#include <type_traits>

namespace harnessfs::extensions::repair {
namespace {

static_assert(std::is_standard_layout_v<hfs_repair_extension_v1>);
static_assert(std::is_standard_layout_v<hfs_repair_priority_request_v1>);
static_assert(std::is_standard_layout_v<hfs_repair_resource_lease_v1>);
static_assert(sizeof(std::uint32_t) == 4);
static_assert(sizeof(std::uint64_t) == 8);

template <std::size_t Size>
bool all_zero(const std::uint8_t (&values)[Size]) noexcept {
  return std::all_of(std::begin(values), std::end(values),
                     [](std::uint8_t value) { return value == 0; });
}

}  // namespace

class Extension::Impl final {
 public:
  explicit Impl(Candidate candidate) noexcept {
    const auto* supplied = candidate.descriptor;
    if (supplied == nullptr) {
      disposition_ = HookDisposition::absent;
      return;
    }
    if (candidate.trust != Trust::trusted) {
      disposition_ = HookDisposition::untrusted;
      return;
    }
    if (supplied->struct_size < HFS_REPAIR_EXTENSION_V1_SIZE ||
        supplied->abi_version != HFS_REPAIR_EXTENSION_ABI_V1 ||
        supplied->flags != 0 || supplied->reserved0 != 0 ||
        !all_zero(supplied->reserved) || supplied->prioritize == nullptr ||
        supplied->acquire_resources == nullptr ||
        supplied->observe_progress == nullptr ||
        supplied->foreground_p99 == nullptr ||
        ((supplied->retain == nullptr) != (supplied->release == nullptr)) ||
        (supplied->context != nullptr && supplied->retain == nullptr)) {
      disposition_ = HookDisposition::incompatible;
      return;
    }
    descriptor_ = *supplied;
    if (descriptor_.retain != nullptr) {
      try {
        if (descriptor_.retain(descriptor_.context) != 0) {
          disposition_ = HookDisposition::retain_failed;
          return;
        }
      } catch (...) {
        disposition_ = HookDisposition::retain_failed;
        return;
      }
      retained_ = true;
    }
    disposition_ = HookDisposition::ready;
  }

  ~Impl() {
    if (retained_) {
      std::scoped_lock lock(callback_mutex_);
      try {
        descriptor_.release(descriptor_.context);
      } catch (...) {
        // Destructors and the C ABI never propagate an extension exception.
      }
    }
  }

  [[nodiscard]] HookDisposition availability() const noexcept {
    return disposition_;
  }

  template <class Function, class... Arguments>
  [[nodiscard]] HookDisposition invoke(Function function,
                                       Arguments*... arguments) noexcept {
    if (disposition_ != HookDisposition::ready) return disposition_;
    std::scoped_lock lock(callback_mutex_);
    try {
      return function(descriptor_.context, arguments...) == 0
                 ? HookDisposition::applied
                 : HookDisposition::failed;
    } catch (...) {
      return HookDisposition::failed;
    }
  }

  hfs_repair_extension_v1 descriptor_{};
  HookDisposition disposition_{HookDisposition::absent};
  bool retained_{};
  std::mutex callback_mutex_;
};

Extension::Extension(Candidate candidate) noexcept {
  try {
    impl_ = std::make_unique<Impl>(candidate);
  } catch (...) {
    impl_.reset();
  }
}

Extension::~Extension() = default;
Extension::Extension(Extension&&) noexcept = default;
Extension& Extension::operator=(Extension&&) noexcept = default;

HookDisposition Extension::availability() const noexcept {
  return impl_ == nullptr ? HookDisposition::retain_failed
                          : impl_->availability();
}

bool Extension::callable() const noexcept {
  return availability() == HookDisposition::ready;
}

HookDisposition Extension::prioritize(
    const hfs_repair_priority_request_v1& request,
    hfs_repair_priority_response_v1& response) noexcept {
  if (impl_ == nullptr) return HookDisposition::retain_failed;
  return impl_->invoke(impl_->descriptor_.prioritize, &request, &response);
}

HookDisposition Extension::acquire_resources(
    const hfs_repair_resource_request_v1& request,
    hfs_repair_resource_lease_v1& lease) noexcept {
  if (impl_ == nullptr) return HookDisposition::retain_failed;
  return impl_->invoke(impl_->descriptor_.acquire_resources, &request, &lease);
}

HookDisposition Extension::observe_progress(
    const hfs_repair_progress_event_v1& event) noexcept {
  if (impl_ == nullptr) return HookDisposition::retain_failed;
  return impl_->invoke(impl_->descriptor_.observe_progress, &event);
}

HookDisposition Extension::foreground_p99(
    const hfs_repair_foreground_p99_v1& feedback,
    hfs_repair_foreground_p99_response_v1& response) noexcept {
  if (impl_ == nullptr) return HookDisposition::retain_failed;
  return impl_->invoke(impl_->descriptor_.foreground_p99, &feedback,
                       &response);
}

}  // namespace harnessfs::extensions::repair
