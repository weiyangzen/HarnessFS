#include <harnessfs/extensions/control/dispatcher.hpp>
#include <harnessfs/extensions/io/extension.h>
#include <harnessfs/extensions/loader/signed_loader.hpp>
#include <harnessfs/extensions/retention/dispatcher.hpp>

#include <unistd.h>

#include <cstdlib>
#include <filesystem>
#include <fstream>
#include <iostream>
#include <string>
#include <vector>

namespace {

namespace control = harnessfs::extensions::control;
namespace crypto = harnessfs::platform::crypto;
namespace loader = harnessfs::extensions::loader;
namespace retention = harnessfs::extensions::retention;
namespace fs = std::filesystem;

int failures{};
#define CHECK(expr)                                                            \
  do {                                                                         \
    if (!(expr)) {                                                             \
      std::cerr << "line " << __LINE__ << ": failed: " << #expr << '\n';       \
      ++failures;                                                              \
    }                                                                          \
  } while (false)

std::vector<std::uint8_t> read_bytes(const fs::path& p) {
  std::ifstream in(p, std::ios::binary);
  return {std::istreambuf_iterator<char>(in), std::istreambuf_iterator<char>()};
}
void write_bytes(const fs::path& p, const std::vector<std::uint8_t>& data) {
  std::ofstream out(p, std::ios::binary | std::ios::trunc);
  out.write(reinterpret_cast<const char*>(data.data()), static_cast<std::streamsize>(data.size()));
}

struct TempDir {
  fs::path path;
  TempDir() {
    path = fs::temp_directory_path() / ("hfs_loader_test_" + std::to_string(::getpid()));
    fs::remove_all(path);
    fs::create_directories(path);
  }
  ~TempDir() {
    std::error_code ec;
    fs::remove_all(path, ec);
  }
};

}  // namespace

int main(int argc, char** argv) {
  const char* env_so = std::getenv("HFS_TEST_PLUGIN_SO");
  const fs::path src_so = argc >= 2 ? fs::path(argv[1]) : (env_so ? fs::path(env_so) : fs::path{});
  if (src_so.empty() || !fs::is_regular_file(src_so)) {
    std::cerr << "missing test plugin shared library path\n";
    return 1;
  }

  TempDir tmp;
  const fs::path marker = tmp.path / "ctor.marker";
  ::setenv("HFS_TEST_PLUGIN_CTOR_MARKER", marker.c_str(), 1);
  const fs::path good_so = tmp.path / "good_plugin.so";
  const fs::path good_sig = tmp.path / "good_plugin.so.sig";
  fs::copy_file(src_so, good_so, fs::copy_options::overwrite_existing);
  const auto so_bytes = read_bytes(good_so);

  crypto::Ed25519Seed seed{}, wrong_seed{};
  for (std::size_t i = 0; i != seed.size(); ++i) {
    seed[i] = static_cast<std::uint8_t>(i + 1);
    wrong_seed[i] = static_cast<std::uint8_t>(200 - i);
  }
  const auto kp = crypto::ed25519_from_seed(seed);
  const auto wrong_kp = crypto::ed25519_from_seed(wrong_seed);
  const auto valid_sig = loader::encode_detached_signature_v2(7, kp.value(), so_bytes);
  CHECK(kp.has_value() && wrong_kp.has_value() && valid_sig.has_value() &&
        valid_sig->size() == loader::kSignatureFileSizeV2);
  write_bytes(good_sig, *valid_sig);

  auto expect_pre_dlopen_fail = [&](const fs::path& so, const fs::path& sig,
                                    const crypto::Ed25519PublicKey& key, loader::LoadErrc err) {
    auto r = loader::PluginLoader::load(so.string(), sig.string(), key,
                                        HFS_EXTENSION_KIND_CONTROL_V1,
                                        HFS_CONTROL_EXTENSION_V1_SIZE,
                                        HFS_CONTROL_EXTENSION_ABI_V1);
    CHECK(!r && r.error().code == err);
    CHECK(!fs::exists(marker));
  };

  const fs::path unsigned_so = tmp.path / "unsigned.so";
  fs::copy_file(good_so, unsigned_so);
  expect_pre_dlopen_fail(unsigned_so, tmp.path / "missing.sig", kp.value().public_key,
                         loader::LoadErrc::io_error);

  const fs::path trunc_sig = tmp.path / "trunc.sig";
  write_bytes(trunc_sig, std::vector<std::uint8_t>(valid_sig->begin(), valid_sig->end() - 1));
  expect_pre_dlopen_fail(good_so, trunc_sig, kp.value().public_key,
                         loader::LoadErrc::invalid_signature);
  write_bytes(trunc_sig, {});
  expect_pre_dlopen_fail(good_so, trunc_sig, kp.value().public_key,
                         loader::LoadErrc::invalid_signature);

  const fs::path trunc_so = tmp.path / "trunc.so";
  write_bytes(trunc_so, std::vector<std::uint8_t>(so_bytes.begin(), so_bytes.begin() + so_bytes.size() / 2));
  expect_pre_dlopen_fail(trunc_so, good_sig, kp.value().public_key,
                         loader::LoadErrc::tampered_payload);

  const fs::path tamp_so = tmp.path / "tampered.so";
  auto bad_so = so_bytes;
  bad_so[bad_so.size() / 2] ^= 0x55U;
  write_bytes(tamp_so, bad_so);
  expect_pre_dlopen_fail(tamp_so, good_sig, kp.value().public_key,
                         loader::LoadErrc::tampered_payload);

  const fs::path tamp_sig = tmp.path / "tampered.sig";
  for (std::size_t off : {std::size_t{100}, std::size_t{16}}) {
    auto bad_sig = *valid_sig;
    bad_sig[off] ^= 0x01U;
    write_bytes(tamp_sig, bad_sig);
    expect_pre_dlopen_fail(good_so, tamp_sig, kp.value().public_key,
                           loader::LoadErrc::invalid_signature);
  }

  expect_pre_dlopen_fail(good_so, good_sig, wrong_kp.value().public_key,
                         loader::LoadErrc::untrusted_key);

  const fs::path sym_so = tmp.path / "link.so";
  fs::create_symlink(good_so, sym_so);
  expect_pre_dlopen_fail(sym_so, good_sig, kp.value().public_key,
                         loader::LoadErrc::symlink_rejected);

  auto bad_sz = loader::PluginLoader::load(good_so.string(), good_sig.string(),
                                           kp.value().public_key, HFS_EXTENSION_KIND_IO_V1,
                                           HFS_IO_EXTENSION_V1_SIZE, HFS_IO_EXTENSION_ABI_V1);
  CHECK(!bad_sz && bad_sz.error().code == loader::LoadErrc::incompatible_abi);

  auto ctrl = loader::PluginLoader::load(good_so.string(), good_sig.string(),
                                         kp.value().public_key, HFS_EXTENSION_KIND_CONTROL_V1,
                                         HFS_CONTROL_EXTENSION_V1_SIZE, HFS_CONTROL_EXTENSION_ABI_V1);
  CHECK(ctrl && fs::exists(marker));
  const auto* ctrl_ext = ctrl.value().descriptor_as<hfs_control_extension_v1>();
  CHECK(ctrl_ext != nullptr);
  {
    control::Registration reg(*ctrl_ext);
    CHECK(reg.registered());
    std::vector<control::QueueItem> q{{10, 1, 12, 2, false}, {20, 2, 12, 5, false}};
    const auto sched = control::schedule(q, 12, 9);
    CHECK(sched.source == control::ResultSource::extension && sched.selected_ticket == 20);
  }

  auto ret = loader::PluginLoader::load(good_so.string(), good_sig.string(),
                                        kp.value().public_key, HFS_EXTENSION_KIND_RETENTION_V2,
                                        HFS_RETENTION_POLICY_V2_SIZE, HFS_RETENTION_POLICY_ABI_V2);
  CHECK(ret);
  const auto* ret_ext = ret.value().descriptor_as<hfs_retention_policy_v2>();
  CHECK(ret_ext != nullptr);
  {
    retention::Registration reg(*ret_ext);
    CHECK(reg.registered());
    retention::Request prune;
    prune.operation = retention::Operation::prune_versions;
    prune.topology_epoch = 33; prune.hold_until_ns = 7777;
    const auto d = retention::evaluate(prune);
    CHECK(d.outcome == retention::Outcome::hold && d.reason == retention::Reason::legal_hold &&
          d.from_extension);
    retention::Request cont;
    cont.operation = retention::Operation::continuity_read;
    cont.entitlement_state = retention::EntitlementState::expired;
    const auto cd = retention::evaluate(cont);
    CHECK(cd.outcome == retention::Outcome::allow && cd.reason == retention::Reason::continuity_law);
  }
  retention::Request prune_after;
  prune_after.operation = retention::Operation::prune_versions;
  const auto after = retention::evaluate(prune_after);
  CHECK(after.outcome == retention::Outcome::allow && after.reason == retention::Reason::community_default);

  if (failures == 0) std::cout << "signed loader dlopen test passed\n";
  return failures == 0 ? 0 : 1;
}
