#include <harnessfs/extensions/loader/signed_loader.hpp>
#include <harnessfs/platform/crypto/sha256.hpp>

#include <dlfcn.h>
#include <errno.h>
#include <fcntl.h>
#include <sys/stat.h>
#include <unistd.h>

#include <algorithm>
#include <cstring>
#include <new>
#include <string>
#include <utility>
#include <vector>

namespace harnessfs::extensions::loader {
namespace {

struct FdGuard {
  int fd{-1};
  explicit FdGuard(int f = -1) : fd(f) {}
  ~FdGuard() { if (fd >= 0) ::close(fd); }
  FdGuard(const FdGuard&) = delete;
  FdGuard& operator=(const FdGuard&) = delete;
};

void write_le32(std::uint8_t* out, std::uint32_t v) noexcept {
  for (unsigned i = 0; i != 4; ++i) out[i] = static_cast<std::uint8_t>((v >> (i * 8U)) & 0xffU);
}
void write_le64(std::uint8_t* out, std::uint64_t v) noexcept {
  for (unsigned i = 0; i != 8; ++i) out[i] = static_cast<std::uint8_t>((v >> (i * 8U)) & 0xffU);
}
std::uint32_t read_le32(const std::uint8_t* p) noexcept {
  std::uint32_t v = 0;
  for (unsigned i = 0; i != 4; ++i) v |= static_cast<std::uint32_t>(p[i]) << (i * 8U);
  return v;
}
std::uint64_t read_le64(const std::uint8_t* p) noexcept {
  std::uint64_t v = 0;
  for (unsigned i = 0; i != 8; ++i) v |= static_cast<std::uint64_t>(p[i]) << (i * 8U);
  return v;
}

template <std::size_t N>
bool all_zero(const std::uint8_t (&b)[N]) noexcept {
  return std::all_of(std::begin(b), std::end(b), [](std::uint8_t v) { return v == 0; });
}

LoadErrc open_nofollow(const std::string& path, int& out_fd, struct stat& out_st) noexcept {
  const int fd = ::open(path.c_str(), O_RDONLY | O_NOFOLLOW | O_CLOEXEC);
  if (fd < 0) return errno == ELOOP ? LoadErrc::symlink_rejected : LoadErrc::io_error;
  if (::fstat(fd, &out_st) != 0 || !S_ISREG(out_st.st_mode)) { ::close(fd); return LoadErrc::io_error; }
  out_fd = fd;
  return LoadErrc::none;
}

bool read_bounded(int fd, std::size_t max_bytes, std::vector<std::uint8_t>& out) noexcept {
  std::uint8_t chunk[4096];
  for (;;) {
    const ssize_t n = ::read(fd, chunk, sizeof(chunk));
    if (n < 0) { if (errno == EINTR) continue; return false; }
    if (n == 0) return true;
    if (out.size() + static_cast<std::size_t>(n) > max_bytes) return false;
    try { out.insert(out.end(), chunk, chunk + n); } catch (const std::bad_alloc&) { return false; }
  }
}

std::int32_t invoke_query(hfs_extension_query_v2_fn fn, hfs_extension_kind_v2 k,
                          hfs_extension_plugin_manifest_v2* out) noexcept { return fn(k, out); }

}  // namespace

LoadedPlugin::~LoadedPlugin() { reset(); }
LoadedPlugin::LoadedPlugin(LoadedPlugin&& o) noexcept
    : dl_handle_(o.dl_handle_), manifest_(o.manifest_), key_epoch_(o.key_epoch_) {
  o.dl_handle_ = nullptr; o.manifest_ = {}; o.key_epoch_ = 0;
}
LoadedPlugin& LoadedPlugin::operator=(LoadedPlugin&& o) noexcept {
  if (this != &o) {
    reset();
    dl_handle_ = o.dl_handle_; manifest_ = o.manifest_; key_epoch_ = o.key_epoch_;
    o.dl_handle_ = nullptr; o.manifest_ = {}; o.key_epoch_ = 0;
  }
  return *this;
}
void LoadedPlugin::reset() noexcept {
  if (dl_handle_ != nullptr) { ::dlclose(dl_handle_); dl_handle_ = nullptr; }
  manifest_ = {}; key_epoch_ = 0;
}

std::optional<std::vector<std::uint8_t>> encode_detached_signature_v2(
    std::uint64_t key_epoch, const platform::crypto::Ed25519KeyPair& signer,
    std::span<const std::uint8_t> plugin_bytes) noexcept {
  if (key_epoch == 0 || plugin_bytes.empty() || plugin_bytes.size() > kMaximumPluginBytesV2) return std::nullopt;
  const auto digest = platform::crypto::sha256(plugin_bytes);
  if (!digest.has_value()) return std::nullopt;
  std::vector<std::uint8_t> sig(kSignatureFileSizeV2, 0);
  std::copy(kSignatureMagicV2.begin(), kSignatureMagicV2.end(), sig.begin());
  write_le32(sig.data() + 8, HFS_EXTENSION_PLUGIN_ABI_V2);
  write_le64(sig.data() + 16, key_epoch);
  write_le64(sig.data() + 24, static_cast<std::uint64_t>(plugin_bytes.size()));
  std::copy(digest.value().begin(), digest.value().end(), sig.begin() + 32);
  std::copy(signer.public_key.begin(), signer.public_key.end(), sig.begin() + 64);
  std::array<std::uint8_t, 110> preimage{};
  std::copy(kSignaturePreimageDomainV2.begin(), kSignaturePreimageDomainV2.end(), preimage.begin());
  std::copy(sig.begin() + 8, sig.begin() + 96, preimage.begin() + kSignaturePreimageDomainV2.size());
  const auto signature = platform::crypto::ed25519_sign(signer.seed, std::span<const std::uint8_t>(preimage));
  if (!signature.has_value()) return std::nullopt;
  std::copy(signature.value().begin(), signature.value().end(), sig.begin() + 96);
  return sig;
}

LoadResult PluginLoader::load(std::string_view so_path, std::string_view sig_path,
                              const platform::crypto::Ed25519PublicKey& trusted_key,
                              hfs_extension_kind_v2 expected_kind,
                              std::uint32_t expected_size, std::uint32_t expected_abi) noexcept {
  if (so_path.empty() || sig_path.empty() || expected_size < 8) {
    return LoadResult::failure(LoadErrc::invalid_argument, "invalid loader argument");
  }
  std::string so_str, sig_str;
  try { so_str.assign(so_path); sig_str.assign(sig_path); }
  catch (const std::bad_alloc&) { return LoadResult::failure(LoadErrc::io_error, "alloc failed"); }

  int raw_sig_fd = -1, raw_so_fd = -1;
  struct stat sig_st {}, so_st {};
  if (auto e = open_nofollow(sig_str, raw_sig_fd, sig_st); e != LoadErrc::none) {
    return LoadResult::failure(e, "failed to open detached signature");
  }
  FdGuard sig_guard(raw_sig_fd);
  if (auto e = open_nofollow(so_str, raw_so_fd, so_st); e != LoadErrc::none) {
    return LoadResult::failure(e, "failed to open plugin shared object");
  }
  FdGuard so_guard(raw_so_fd);

  std::vector<std::uint8_t> sig_bytes;
  if (!read_bounded(sig_guard.fd, kSignatureFileSizeV2, sig_bytes) ||
      sig_bytes.size() != kSignatureFileSizeV2 ||
      !std::equal(kSignatureMagicV2.begin(), kSignatureMagicV2.end(), sig_bytes.begin()) ||
      read_le32(sig_bytes.data() + 8) != HFS_EXTENSION_PLUGIN_ABI_V2 ||
      read_le32(sig_bytes.data() + 12) != 0) {
    return LoadResult::failure(LoadErrc::invalid_signature, "detached signature invalid");
  }
  const std::uint64_t key_epoch = read_le64(sig_bytes.data() + 16);
  const std::uint64_t payload_size = read_le64(sig_bytes.data() + 24);
  if (key_epoch == 0 || payload_size == 0 || payload_size > kMaximumPluginBytesV2) {
    return LoadResult::failure(LoadErrc::invalid_signature, "invalid signature epoch/size");
  }
  if (!platform::crypto::constant_time_equal(
          std::span<const std::uint8_t>(sig_bytes.data() + 64, 32), trusted_key)) {
    return LoadResult::failure(LoadErrc::untrusted_key, "plugin signer key mismatch");
  }

  std::vector<std::uint8_t> so_bytes;
  if (!read_bounded(so_guard.fd, kMaximumPluginBytesV2, so_bytes) || so_bytes.size() != payload_size) {
    return LoadResult::failure(LoadErrc::tampered_payload, "plugin payload size mismatch");
  }
  const auto digest = platform::crypto::sha256(so_bytes);
  if (!digest.has_value() ||
      !platform::crypto::constant_time_equal(
          digest.value(), std::span<const std::uint8_t>(sig_bytes.data() + 32, 32))) {
    return LoadResult::failure(LoadErrc::tampered_payload, "plugin payload sha256 mismatch");
  }

  std::array<std::uint8_t, 110> preimage{};
  std::copy(kSignaturePreimageDomainV2.begin(), kSignaturePreimageDomainV2.end(), preimage.begin());
  std::copy(sig_bytes.begin() + 8, sig_bytes.begin() + 96, preimage.begin() + kSignaturePreimageDomainV2.size());
  if (!platform::crypto::ed25519_verify(
          trusted_key, preimage, std::span<const std::uint8_t, 64>(sig_bytes.data() + 96, 64))) {
    return LoadResult::failure(LoadErrc::invalid_signature, "Ed25519 signature invalid");
  }

  struct stat pre_dl {};
  if (::lstat(so_str.c_str(), &pre_dl) != 0 || pre_dl.st_dev != so_st.st_dev ||
      pre_dl.st_ino != so_st.st_ino || pre_dl.st_size != so_st.st_size) {
    return LoadResult::failure(LoadErrc::tampered_payload, "plugin changed before dlopen");
  }
  void* handle = ::dlopen(so_str.c_str(), RTLD_NOW | RTLD_LOCAL);
  if (handle == nullptr) {
    const char* err = ::dlerror();
    return LoadResult::failure(LoadErrc::dlopen_failed, err ? err : "dlopen failed");
  }
  struct stat post_dl {};
  if (::lstat(so_str.c_str(), &post_dl) != 0 || post_dl.st_dev != so_st.st_dev ||
      post_dl.st_ino != so_st.st_ino || post_dl.st_size != so_st.st_size) {
    ::dlclose(handle);
    return LoadResult::failure(LoadErrc::tampered_payload, "plugin swapped during dlopen");
  }

  (void)::dlerror();
  void* raw_sym = ::dlsym(handle, HFS_EXTENSION_PLUGIN_QUERY_SYMBOL_V2);
  if (raw_sym == nullptr) { ::dlclose(handle); return LoadResult::failure(LoadErrc::missing_symbol, "missing query"); }
  hfs_extension_query_v2_fn query_fn = nullptr;
  std::memcpy(&query_fn, &raw_sym, sizeof(query_fn));
  hfs_extension_plugin_manifest_v2 manifest{};
  manifest.struct_size = HFS_EXTENSION_PLUGIN_MANIFEST_V2_SIZE;
  manifest.abi_version = HFS_EXTENSION_PLUGIN_ABI_V2;
  if (invoke_query(query_fn, expected_kind, &manifest) != 0 ||
      manifest.struct_size != HFS_EXTENSION_PLUGIN_MANIFEST_V2_SIZE ||
      manifest.abi_version != HFS_EXTENSION_PLUGIN_ABI_V2 || manifest.kind != expected_kind ||
      manifest.flags != 0 || manifest.reserved0 != 0 || !all_zero(manifest.reserved) ||
      manifest.descriptor == nullptr || manifest.descriptor_size != expected_size) {
    ::dlclose(handle);
    return LoadResult::failure(LoadErrc::incompatible_abi, "plugin manifest mismatch");
  }
  std::uint32_t inner_size = 0, inner_abi = 0;
  std::memcpy(&inner_size, manifest.descriptor, sizeof(inner_size));
  std::memcpy(&inner_abi, static_cast<const std::uint8_t*>(manifest.descriptor) + 4, sizeof(inner_abi));
  if (inner_size != expected_size || inner_abi != expected_abi) {
    ::dlclose(handle);
    return LoadResult::failure(LoadErrc::incompatible_abi, "plugin descriptor ABI mismatch");
  }
  return LoadResult::success(LoadedPlugin(handle, manifest, key_epoch));
}

}  // namespace harnessfs::extensions::loader
