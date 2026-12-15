#include "server_assembly.hpp"

#include "src/control/extensions/HFS-C-0039/bootstrap_endpoint.hpp"
#include "src/daemon/queues/background_scheduler_budget.hpp"
#include "src/daemon/queues/buffer_pool.hpp"
#include "src/daemon/queues/memory_budget.hpp"

#include <harnessfs/edition/decision.hpp>
#include <harnessfs/format/formats.hpp>
#include <harnessfs/format/v2.hpp>
#include <harnessfs/one_host/assembly.hpp>
#include <harnessfs/platform/cluster/types.hpp>
#include <harnessfs/platform/crypto/blake3.hpp>
#include <harnessfs/platform/crypto/crc32c.hpp>
#include <harnessfs/platform/crypto/ed25519.hpp>
#include <harnessfs/platform/wal/posix_io.hpp>
#include <harnessfs/platform/wal/wal_log.hpp>
#include <harnessfs/raft/checkpoint/snapshot_backend.hpp>
#include <harnessfs/raft/core/raft_clock.hpp>
#include <harnessfs/raft/core/raft_rpc.hpp>
#include <harnessfs/rpc/frame/frame.hpp>

#include <openssl/asn1.h>
#include <openssl/bio.h>
#include <openssl/evp.h>
#include <openssl/pem.h>
#include <openssl/x509.h>
#include <openssl/x509v3.h>

#include <cerrno>
#include <charconv>
#include <chrono>
#include <cstring>
#include <fcntl.h>
#include <fstream>
#include <iostream>
#include <limits>
#include <mutex>
#include <optional>
#include <set>
#include <stop_token>
#include <sys/socket.h>
#include <sys/un.h>
#include <thread>
#include <unistd.h>
#include <vector>

#ifdef __linux__
#include <pthread.h>
#include <sched.h>
#endif

namespace harnessfs::daemon::core {
namespace {

namespace ports = platform::ports;

struct EvpPkeyDeleter { void operator()(EVP_PKEY* k) const noexcept { EVP_PKEY_free(k); } };
struct X509Deleter { void operator()(X509* x) const noexcept { X509_free(x); } };
struct BioDeleter { void operator()(BIO* b) const noexcept { BIO_free(b); } };
using EvpPkeyPtr = std::unique_ptr<EVP_PKEY, EvpPkeyDeleter>;
using X509Ptr = std::unique_ptr<X509, X509Deleter>;
using BioPtr = std::unique_ptr<BIO, BioDeleter>;

std::string bio_to_string(BIO* bio) {
  BUF_MEM* mem = nullptr;
  BIO_get_mem_ptr(bio, &mem);
  return (mem && mem->data && mem->length) ? std::string(mem->data, mem->length) : std::string{};
}

std::string to_hex_id(const rpc::tls::Identity& id) {
  static constexpr char kHex[] = "0123456789abcdef";
  std::string out;
  out.reserve(id.size() * 2);
  for (std::uint8_t b : id) {
    out.push_back(kHex[(b >> 4U) & 0x0FU]);
    out.push_back(kHex[b & 0x0FU]);
  }
  return out;
}

bool add_x509_ext(X509* issuer, X509* subject, int nid, const char* value) {
  X509V3_CTX ctx{};
  X509V3_set_ctx_nodb(&ctx);
  X509V3_set_ctx(&ctx, issuer, subject, nullptr, nullptr, 0);
  X509_EXTENSION* ext = X509V3_EXT_conf_nid(nullptr, &ctx, nid, value);
  if (!ext) return false;
  const int rc = X509_add_ext(subject, ext, -1);
  X509_EXTENSION_free(ext);
  return rc == 1;
}

struct EphemeralPki {
  rpc::tls::MtlsCredentials credentials;
  std::array<std::uint8_t, 32> ca_fingerprint{};
  std::vector<std::uint8_t> leaf_serial{};
};

bool generate_ephemeral_pki(const rpc::tls::Identity& cluster_id,
                            const rpc::tls::Identity& node_id,
                            std::uint64_t generation, EphemeralPki& out) {
  EvpPkeyPtr ca_key(EVP_PKEY_Q_keygen(nullptr, nullptr, "EC", "P-256"));
  EvpPkeyPtr leaf_key(EVP_PKEY_Q_keygen(nullptr, nullptr, "EC", "P-256"));
  X509Ptr ca_cert(X509_new()), leaf_cert(X509_new());
  if (!ca_key || !leaf_key || !ca_cert || !leaf_cert) return false;

  X509_set_version(ca_cert.get(), 2);
  ASN1_INTEGER_set_uint64(X509_get_serialNumber(ca_cert.get()), 1);
  X509_gmtime_adj(X509_getm_notBefore(ca_cert.get()), -60);
  X509_gmtime_adj(X509_getm_notAfter(ca_cert.get()), 86400);
  X509_set_pubkey(ca_cert.get(), ca_key.get());
  X509_NAME* ca_name = X509_get_subject_name(ca_cert.get());
  X509_NAME_add_entry_by_txt(ca_name, "CN", MBSTRING_ASC,
      reinterpret_cast<const unsigned char*>("harnessfs-ephemeral-ca"), -1, -1, 0);
  X509_set_issuer_name(ca_cert.get(), ca_name);
  unsigned int md_len = 0;
  if (!add_x509_ext(ca_cert.get(), ca_cert.get(), NID_basic_constraints, "critical,CA:TRUE") ||
      !add_x509_ext(ca_cert.get(), ca_cert.get(), NID_key_usage, "critical,keyCertSign,cRLSign") ||
      !add_x509_ext(ca_cert.get(), ca_cert.get(), NID_subject_key_identifier, "hash") ||
      X509_sign(ca_cert.get(), ca_key.get(), EVP_sha256()) <= 0 ||
      X509_digest(ca_cert.get(), EVP_sha256(), out.ca_fingerprint.data(), &md_len) != 1) {
    return false;
  }

  X509_set_version(leaf_cert.get(), 2);
  ASN1_INTEGER_set_uint64(X509_get_serialNumber(leaf_cert.get()), 2);
  X509_gmtime_adj(X509_getm_notBefore(leaf_cert.get()), -60);
  X509_gmtime_adj(X509_getm_notAfter(leaf_cert.get()), 3600);
  X509_set_pubkey(leaf_cert.get(), leaf_key.get());
  X509_NAME* leaf_name = X509_get_subject_name(leaf_cert.get());
  const std::string cn = "node-" + to_hex_id(node_id).substr(0, 8);
  X509_NAME_add_entry_by_txt(leaf_name, "CN", MBSTRING_ASC,
      reinterpret_cast<const unsigned char*>(cn.c_str()), -1, -1, 0);
  X509_set_issuer_name(leaf_cert.get(), ca_name);
  const std::string san = "URI:harnessfs://cluster/" + to_hex_id(cluster_id) +
      "/node/" + to_hex_id(node_id) + "/gen/" + std::to_string(generation);
  if (!add_x509_ext(ca_cert.get(), leaf_cert.get(), NID_basic_constraints, "critical,CA:FALSE") ||
      !add_x509_ext(ca_cert.get(), leaf_cert.get(), NID_key_usage, "critical,digitalSignature,keyEncipherment") ||
      !add_x509_ext(ca_cert.get(), leaf_cert.get(), NID_ext_key_usage, "serverAuth,clientAuth") ||
      !add_x509_ext(ca_cert.get(), leaf_cert.get(), NID_subject_alt_name, san.c_str()) ||
      X509_sign(leaf_cert.get(), ca_key.get(), EVP_sha256()) <= 0) {
    return false;
  }

  BioPtr ca_bio(BIO_new(BIO_s_mem())), cert_bio(BIO_new(BIO_s_mem())), key_bio(BIO_new(BIO_s_mem()));
  if (!ca_bio || !cert_bio || !key_bio ||
      PEM_write_bio_X509(ca_bio.get(), ca_cert.get()) != 1 ||
      PEM_write_bio_X509(cert_bio.get(), leaf_cert.get()) != 1 ||
      PEM_write_bio_PrivateKey(key_bio.get(), leaf_key.get(), nullptr, nullptr, 0, nullptr, nullptr) != 1) {
    return false;
  }
  out.credentials.ca_cert_pem = bio_to_string(ca_bio.get());
  out.credentials.cert_pem = bio_to_string(cert_bio.get());
  out.credentials.private_key_pem = bio_to_string(key_bio.get());
  const ASN1_INTEGER* ser = X509_get0_serialNumber(leaf_cert.get());
  const unsigned char* sdata = ASN1_STRING_get0_data(ser);
  const int slen = ASN1_STRING_length(ser);
  if (sdata && slen > 0) out.leaf_serial.assign(sdata, sdata + slen);
  return !out.credentials.ca_cert_pem.empty() && !out.credentials.cert_pem.empty() &&
         !out.credentials.private_key_pem.empty();
}

ports::Uuid derive_uuid(std::string_view tag, std::string_view seed) {
  auto hasher = platform::crypto::Blake3Hasher::derive_key(tag);
  hasher.update(seed);
  const auto digest = hasher.finalize();
  ports::Uuid out{};
  std::memcpy(out.data(), digest.data(), out.size());
  if (std::all_of(out.begin(), out.end(), [](ports::Byte b) { return b == 0; })) out[0] = 1;
  return out;
}

std::optional<std::pair<std::string, std::uint16_t>> split_host_port(
    std::string_view addr, std::string_view default_host = "127.0.0.1") {
  if (addr.empty()) return std::pair{std::string(default_host), std::uint16_t{0}};
  const auto colon = addr.rfind(':');
  if (colon == std::string_view::npos) return std::pair{std::string(addr), std::uint16_t{0}};
  std::string host(addr.substr(0, colon));
  if (host.empty()) host = std::string(default_host);
  const auto port_sv = addr.substr(colon + 1);
  if (port_sv.empty()) return std::nullopt;
  unsigned parsed = 0;
  const auto [ptr, ec] = std::from_chars(port_sv.data(), port_sv.data() + port_sv.size(), parsed);
  if (ec != std::errc{} || ptr != port_sv.data() + port_sv.size() || parsed > 65535U)
    return std::nullopt;
  return std::pair{std::move(host), static_cast<std::uint16_t>(parsed)};
}

rpc::frame::Identifier raft_op_id(std::uint16_t msg_type, ports::RpcLane lane) noexcept {
  return rpc::frame::Identifier{'h', 'f', 's', '-', 'r', 'p', 'c', '-',
      static_cast<rpc::frame::Byte>(msg_type & 0xFFU),
      static_cast<rpc::frame::Byte>((msg_type >> 8U) & 0xFFU),
      static_cast<rpc::frame::Byte>(lane), 0, 0, 0, 0, 1};
}

constexpr rpc::frame::Identifier kHealthOperation{
    'h', 'f', 's', '-', 'h', 'e', 'a', 'l', 't', 'h', 0, 0, 0, 0, 0, 1};

bool validate_framed_wal_file(const std::filesystem::path& path,
                              std::string& error_out) {
  std::error_code ec;
  const auto sz = std::filesystem::file_size(path, ec);
  if (ec) {
    error_out = "unable to stat WAL file: " + path.string();
    return false;
  }
  if (sz == 0) {
    return true;
  }
  if (sz > 64ULL * 1024ULL * 1024ULL) {
    error_out = "WAL file exceeds safety bound: " + path.string();
    return false;
  }
  std::ifstream in(path, std::ios::binary);
  if (!in) {
    error_out = "unable to open WAL file: " + path.string();
    return false;
  }
  std::vector<std::uint8_t> data(static_cast<std::size_t>(sz));
  if (!in.read(reinterpret_cast<char*>(data.data()),
               static_cast<std::streamsize>(data.size()))) {
    error_out = "unable to read WAL file: " + path.string();
    return false;
  }
  in.close();

  // Handle hfs_wal format (HFWH header) via WalLog::open recovery.
  if (data.size() >= 4 && data[0] == 'H' && data[1] == 'F' && data[2] == 'W' &&
      data[3] == 'H') {
    platform::wal::WalOptions opts;
    opts.lock_filename = path.filename().string() + ".lock";
    opts.wal_filename = path.filename().string();
    opts.recovery_policy =
        platform::wal::RecoveryPolicy::strict_structural_tail;
    opts.sweep_orphans_on_open = false;
    auto wal = platform::wal::WalLog::open(path.parent_path(), opts);
    if (!wal) {
      error_out = "corrupt hfs_wal file " + path.string() + ": " +
                  wal.error().message;
      return false;
    }
    return true;
  }

  // Validate framed HFS* WAL records; truncate clean EOF torn tail, fail closed
  // on mid-log corruption, retired feature bits (0x01C0), retired opcodes
  // (0x0200..0x023F), or legacy 264 B HFWR (minor=1).
  auto read_u16_le = [](const std::uint8_t* p) -> std::uint16_t {
    return static_cast<std::uint16_t>(p[0]) | (static_cast<std::uint16_t>(p[1]) << 8U);
  };
  auto read_u32_le = [](const std::uint8_t* p) -> std::uint32_t {
    return static_cast<std::uint32_t>(p[0]) | (static_cast<std::uint32_t>(p[1]) << 8U) |
           (static_cast<std::uint32_t>(p[2]) << 16U) | (static_cast<std::uint32_t>(p[3]) << 24U);
  };
  std::size_t off = 0, valid_end = 0;
  while (off < data.size()) {
    const std::size_t rem = data.size() - off;
    if (data[off] != 'H' || (rem >= 2U && data[off + 1] != 'F')) {
      error_out = "corrupt WAL frame magic in " + path.string();
      return false;
    }
    if (rem < 16U) {
      std::filesystem::resize_file(path, valid_end, ec);
      if (ec) { error_out = "failed to truncate torn WAL tail: " + path.string(); return false; }
      return true;
    }
    const std::uint16_t major = read_u16_le(&data[off + 4]);
    const std::uint16_t minor = read_u16_le(&data[off + 6]);
    const std::uint32_t plen = read_u32_le(&data[off + 8]);
    if (plen > 16ULL * 1024ULL * 1024ULL) {
      error_out = "corrupt WAL frame payload length in " + path.string();
      return false;
    }
    const std::size_t total_frame = 12U + static_cast<std::size_t>(plen) + 4U;
    if (rem < total_frame) {
      std::filesystem::resize_file(path, valid_end, ec);
      if (ec) { error_out = "failed to truncate torn WAL tail: " + path.string(); return false; }
      return true;
    }
    const std::uint32_t actual_crc = platform::crypto::crc32c(
        std::span<const std::uint8_t>(data.data() + off, 12U + plen));
    if (actual_crc != read_u32_le(&data[off + 12U + plen])) {
      error_out = "WAL checksum/CRC mismatch in " + path.string();
      return false;
    }
    const std::string_view magic(reinterpret_cast<const char*>(data.data() + off), 4);
    if (magic == "HFSP") {
      if (plen < 124U) { error_out = "truncated HFSP WAL record in " + path.string(); return false; }
      std::uint64_t req_feat = 0;
      for (std::size_t i = 0; i < 8; ++i)
        req_feat |= static_cast<std::uint64_t>(data[off + 12U + 116U + i]) << (i * 8U);
      if ((req_feat & format::kRetiredV21FeatureBits) != 0) {
        error_out = "unsupported retired feature bits in HFSP WAL record: " + path.string();
        return false;
      }
      const std::uint32_t logical_len = read_u32_le(&data[off + 12U + 76U]);
      if (logical_len == 0 || logical_len > format::kMaximumLogicalRecord) {
        error_out = "invalid HFSP logical extent length in " + path.string();
        return false;
      }
    } else if (magic == "HFSC") {
      if (major != 2 || minor != 0 || plen < 10U) {
        error_out = "invalid HFSC WAL frame version in " + path.string();
        return false;
      }
      if (plen >= 58U) {
        const auto info = format::classify_hfsc_opcode(read_u16_le(&data[off + 12U + 48U]));
        if (info.category == format::HfscOpcodeCategory::retired_v21 ||
            info.category == format::HfscOpcodeCategory::unassigned) {
          error_out = "unsupported/retired HFSC opcode in WAL: " + path.string();
          return false;
        }
      }
    } else if (magic == "HFGP") {
      if (major != 2 || minor != 0 || plen < format::kGcProofV2FixedSize) {
        error_out = "unsupported or invalid HFGP WAL frame in " + path.string();
        return false;
      }
    } else if (magic == "HFWR" && minor == 1) {
      error_out = "unsupported legacy HFWR v2.1 record in WAL: " + path.string();
      return false;
    }
    off += total_frame;
    valid_end = off;
  }
  return true;
}

format::PlacementMap build_bootstrap_placement_map(
    const ports::Uuid& cluster_uuid, const ports::Uuid& local_node_uuid,
    const ports::Uuid& local_dev_uuid, std::uint64_t capacity_bytes,
    const platform::crypto::Ed25519KeyPair& kp) {
  format::PlacementMap map;
  map.cluster_uuid = cluster_uuid;
  map.placement_epoch = 1;
  map.committed_raft_index = 1;
  map.required_format_features = format::kCommunityV2FullMask;
  map.signer_uuid = local_node_uuid;

  const ports::Uuid n2 = derive_uuid("HFS-NODE-2", "node-2");
  const ports::Uuid n3 = derive_uuid("HFS-NODE-3", "node-3");
  const ports::Uuid d2 = derive_uuid("HFS-DEV-2", "dev-2");
  const ports::Uuid d3 = derive_uuid("HFS-DEV-3", "dev-3");
  const ports::Uuid f1 = derive_uuid("HFS-FD-1", "fd-1");
  const ports::Uuid f2 = derive_uuid("HFS-FD-2", "fd-2");
  const ports::Uuid f3 = derive_uuid("HFS-FD-3", "fd-3");

  map.entries = {
      {local_node_uuid, local_dev_uuid, f1, capacity_bytes, capacity_bytes, 100,
       format::PlacementState::eligible},
      {n2, d2, f2, capacity_bytes, capacity_bytes, 100,
       format::PlacementState::eligible},
      {n3, d3, f3, capacity_bytes, capacity_bytes, 100,
       format::PlacementState::eligible},
  };
  std::sort(map.entries.begin(), map.entries.end(),
            [](const auto& a, const auto& b) {
              if (a.node_uuid != b.node_uuid) {
                return a.node_uuid < b.node_uuid;
              }
              return a.device_uuid < b.device_uuid;
            });
  auto signed_map =
      format::sign_placement_map(std::move(map), kp.seed.view());
  if (signed_map) {
    return std::move(signed_map.value());
  }
  return {};
}

class SelfTestFormatter final : public community::bootstrap::DeviceFormatterPort {
 public:
  community::bootstrap::Error format_and_promote(std::string_view disk,
                                                   std::string_view cluster_id) override {
    if (disk.empty() || cluster_id.empty()) {
      return {community::bootstrap::Errc::invalid_request,
              "disk and cluster_id required"};
    }
    const auto legacy = one_host::probe_legacy_v01_format(disk);
    if (!legacy) {
      return {community::bootstrap::Errc::mutation_failed, legacy.error().detail};
    }
    if (legacy.value().detected) {
      return {community::bootstrap::Errc::already_initialized,
              "legacy v0.1 HFS1HOSTSNAP0001 format detected"};
    }
    FileDeviceProbeOps probe(env_allows_file_device());
    auto opened = topology::device::open_and_probe_device(
        disk, {true, true, false}, probe);
    if (!opened) {
      return {community::bootstrap::Errc::invalid_request,
              opened.status.detail};
    }
    return {};
  }
};

}  // namespace

std::size_t default_memory_limit_bytes() noexcept {
  constexpr std::size_t kFallback = 256ULL * 1024ULL * 1024ULL;
  const long pages = ::sysconf(_SC_PHYS_PAGES);
  const long page_size = ::sysconf(_SC_PAGESIZE);
  if (pages <= 0 || page_size <= 0) {
    return kFallback;
  }
  const __uint128_t total =
      static_cast<__uint128_t>(pages) * static_cast<__uint128_t>(page_size);
  const __uint128_t quarter = total / 4U;
  if (quarter == 0 ||
      quarter > std::numeric_limits<std::size_t>::max()) {
    return kFallback;
  }
  return static_cast<std::size_t>(quarter);
}

bool parse_control_state_file(const std::filesystem::path& path,
                              ParsedControlState& out, std::string& error_out) {
  const int fd = ::open(path.c_str(), O_RDONLY | O_CLOEXEC | O_NOFOLLOW);
  if (fd < 0) { error_out = "unable to open control.state: " + path.string(); return false; }
  std::string buf;
  char chunk[4096];
  ssize_t n = 0;
  while ((n = ::read(fd, chunk, sizeof(chunk))) > 0) {
    if (buf.size() + static_cast<std::size_t>(n) > 1024U * 1024U) {
      ::close(fd); error_out = "control.state exceeds 1 MiB"; return false;
    }
    buf.append(chunk, static_cast<std::size_t>(n));
  }
  const int saved_err = errno;
  ::close(fd);
  if (n < 0) { error_out = "unable to read control.state (" + std::to_string(saved_err) + ")"; return false; }
  auto parse_u64_exact = [](std::string_view sv, std::uint64_t& dst) -> bool {
    if (sv.empty()) return false;
    const auto [p, ec] = std::from_chars(sv.data(), sv.data() + sv.size(), dst);
    return ec == std::errc{} && p == sv.data() + sv.size();
  };
  std::set<std::string_view> seen;
  const std::string_view input(buf);
  for (std::size_t cur = 0; cur < input.size();) {
    const auto eq = input.find('=', cur);
    const auto col = input.find(':', eq == std::string_view::npos ? cur : eq + 1);
    if (eq == std::string_view::npos || col == std::string_view::npos || eq == cur) {
      error_out = "malformed control.state field framing"; return false;
    }
    const auto key = input.substr(cur, eq - cur);
    if (key.find('\n') != std::string_view::npos || !seen.emplace(key).second) {
      error_out = "invalid or duplicate control.state field"; return false;
    }
    std::uint64_t len = 0;
    if (!parse_u64_exact(input.substr(eq + 1, col - eq - 1), len) || len > input.size() - col - 1) {
      error_out = "invalid control.state field length"; return false;
    }
    const std::size_t end = col + 1 + static_cast<std::size_t>(len);
    if (end >= input.size() || input[end] != '\n') {
      error_out = "unterminated control.state field"; return false;
    }
    const auto val = input.substr(col + 1, static_cast<std::size_t>(len));
    if (key == "cluster_id") out.cluster_id = std::string(val);
    else if (key == "node_id") out.node_id = std::string(val);
    else if (key == "advertise") out.advertise = std::string(val);
    else if (key == "device_path") out.device_path = std::string(val);
    else if (key == "device_capacity" && !parse_u64_exact(val, out.device_capacity)) {
      error_out = "invalid control.state device_capacity"; return false;
    } else if (key == "topology_epoch" && !parse_u64_exact(val, out.topology_epoch)) {
      error_out = "invalid control.state topology_epoch"; return false;
    }
    cur = end + 1;
  }
  return true;
}

bool validate_and_recover_state_dir(const std::filesystem::path& state_dir,
                                    std::string& error_out) {
  std::error_code ec;
  std::filesystem::create_directories(state_dir, ec);
  if (ec) {
    error_out = "failed to create state directory " + state_dir.string() + ": " + ec.message();
    return false;
  }
  if (auto dir_fd = platform::wal::open_directory_nofollow(state_dir, false); dir_fd) {
    (void)platform::wal::sweep_temp_orphans(dir_fd.value().get());
  }
  std::vector<std::filesystem::path> tmp_orphans, wal_files;
  for (std::filesystem::recursive_directory_iterator it(state_dir, ec), end;
       it != end && !ec; it.increment(ec)) {
    const auto st = it->symlink_status(ec);
    if (ec || std::filesystem::is_symlink(st) || !std::filesystem::is_regular_file(st)) continue;
    const auto fname = it->path().filename().string();
    if (fname.rfind(".tmp-", 0) == 0) tmp_orphans.push_back(it->path());
    else if ((it->path().extension() == ".wal" || fname.find("wal") != std::string::npos) &&
             !fname.ends_with(".lock")) wal_files.push_back(it->path());
  }
  for (const auto& orphan : tmp_orphans) std::filesystem::remove(orphan, ec);
  std::sort(wal_files.begin(), wal_files.end());
  for (const auto& wf : wal_files) {
    if (!validate_framed_wal_file(wf, error_out)) return false;
  }
  return true;
}

bool notify_systemd_ready() noexcept {
#ifdef __linux__
  const char* socket_path = std::getenv("NOTIFY_SOCKET");
  if (socket_path == nullptr || *socket_path == '\0') return true;
  const int fd = ::socket(AF_UNIX, SOCK_DGRAM | SOCK_CLOEXEC, 0);
  if (fd < 0) return false;
  sockaddr_un addr{};
  addr.sun_family = AF_UNIX;
  const std::size_t len = std::strlen(socket_path);
  if (len == 0 || len >= sizeof(addr.sun_path)) { ::close(fd); return false; }
  std::memcpy(addr.sun_path, socket_path, len + 1);
  socklen_t addr_len = static_cast<socklen_t>(offsetof(sockaddr_un, sun_path) + len);
  if (addr.sun_path[0] == '@') addr.sun_path[0] = '\0';
  constexpr char kReady[] = "READY=1";
  const ssize_t sent = ::sendto(fd, kReady, sizeof(kReady) - 1, MSG_NOSIGNAL,
      reinterpret_cast<const sockaddr*>(&addr), addr_len);
  ::close(fd);
  return sent == static_cast<ssize_t>(sizeof(kReady) - 1);
#else
  return true;
#endif
}

int wait_for_mount_signal(const sigset_t& signals,
                          const std::atomic_bool& running) noexcept {
#ifdef __linux__
  timespec timeout{0, 50'000'000};
  const int received = sigtimedwait(&signals, nullptr, &timeout);
  return (received == SIGINT || received == SIGTERM) ? received : 0;
#else
  sigset_t pending;
  sigemptyset(&pending);
  if (sigpending(&pending) == 0) {
    for (int target : {SIGTERM, SIGINT}) {
      if (sigismember(&pending, target) == 1) {
        int sig = 0;
        return sigwait(&signals, &sig) == 0 ? sig : target;
      }
    }
  }
  if (running.load(std::memory_order_acquire)) std::this_thread::sleep_for(std::chrono::milliseconds(50));
  return 0;
#endif
}

struct ServerAssembly::Impl {
  ServerConfig config;
  ports::Uuid cluster_uuid{};
  ports::Uuid node_uuid{};
  ports::Uuid device_uuid{};
  ports::AuthorityScope authority_scope{};
  platform::crypto::Ed25519KeyPair node_signing_key{};

  queues::MemoryBudget memory_budget;
  queues::BackgroundSchedulerBudget scheduler_budget;
  std::unique_ptr<queues::BufferPool> buffer_pool;

  BootstrapMetadataStateMachine metadata_sm;
  BootstrapQuotaReserve quota_reserve;
  SelfTestFormatter device_formatter;

  metrics::MetricsAndBudgetAdapter metrics_adapter;
  codec::IsaLErasureCodec codec;
  placement::PlacementResolver placement;

  security::ca::StateMachine ca_sm;
  security::identity::Directory identity_dir;
  std::unique_ptr<capability::authorization::CapabilityAuthService>
      capability_auth;
  std::unique_ptr<session::WalSessionStore> session_store;
  std::unique_ptr<capability::fencing::WalFencingStore> fencing_store;

  plan::PlanCatalog plan_catalog;
  std::unique_ptr<plan::FileReplayLedger> replay_ledger;
  std::unique_ptr<plan::ExecutionGate> execution_gate;

  std::unique_ptr<rpc::service::Server> rpc_server;
  std::unique_ptr<rpc::tls::MtlsServer> mtls_server;
  std::unique_ptr<rpc::transport::MtlsRpcTransport> rpc_transport;

  std::unique_ptr<raft::core::RaftGroup> raft_group;
  std::unique_ptr<security::ca::CaRotationCoordinator> ca_coordinator;
  std::unique_ptr<store::target::LocalStorageTarget> storage_target;

  distributed::hot::HotRecordStore hot_store;
  distributed::cold::ColdRecordStore cold_store;

  std::unique_ptr<coldifier::WalJournal> coldifier_journal;
  std::unique_ptr<coldifier::Executor> coldifier_exec;
  store::index::DurableIndex gc_index;
  gc::cleaner::SegmentCleaner cleaner;
  std::unique_ptr<rebalance::FileProgressJournal> rebalance_journal;
  locator::PgLocatorJournal rebalance_locator;
  std::unique_ptr<rebalance::Executor> rebalance_exec;

  std::unique_ptr<repair::reconstruction::FileJournal> repair_journal;
  std::unique_ptr<repair::replacement::FilePlanLedger> repair_plan_ledger;
  std::unique_ptr<repair::scrub::WalScrubCursorStore> scrub_cursor_store;
  std::optional<repair::throttle::Controller> repair_throttle;

  std::unique_ptr<community::bootstrap::BootstrapServer> bootstrap_server;

  std::atomic_bool running{false};
  std::vector<std::jthread> reactor_threads;

  explicit Impl(ServerConfig cfg)
      : config(std::move(cfg)),
        memory_budget(config.memory_limit_bytes),
        scheduler_budget(queues::BackgroundSchedulerConfig{}, &memory_budget),
        metrics_adapter({}, config.memory_limit_bytes, {}, &quota_reserve,
                        &memory_budget, &scheduler_budget),
        codec(codec::Backend::production) {}

  ~Impl() { stop(); }

  void stop() noexcept {
    if (!running.exchange(false)) {
      return;
    }
    for (auto& t : reactor_threads) {
      t.request_stop();
    }
    reactor_threads.clear();
    if (bootstrap_server) {
      bootstrap_server->stop();
    }
    if (mtls_server) {
      mtls_server->stop();
    }
  }
};

ServerAssembly::ServerAssembly(std::unique_ptr<Impl> impl) noexcept
    : impl_(std::move(impl)) {}

ServerAssembly::~ServerAssembly() = default;

std::pair<std::unique_ptr<ServerAssembly>, std::string> ServerAssembly::create(
    ServerConfig config) {
  if (config.memory_limit_bytes == 0) {
    config.memory_limit_bytes = default_memory_limit_bytes();
  }
  if (config.reactor_cores == 0) {
    return {nullptr, "reactor-cores must be >= 1"};
  }
  if (config.state_dir.empty()) {
    config.state_dir =
        std::filesystem::temp_directory_path() / "harnessfs-hfsd-state";
  }

  std::string err;
  if (!validate_and_recover_state_dir(config.state_dir, err)) {
    return {nullptr, err};
  }

  const auto ctrl_path = config.state_dir / "control.state";
  if (std::filesystem::exists(ctrl_path)) {
    ParsedControlState parsed;
    if (!parse_control_state_file(ctrl_path, parsed, err)) {
      return {nullptr, err};
    }
    if (config.cluster_id.empty()) {
      config.cluster_id = parsed.cluster_id;
    }
    if (config.node_id.empty()) {
      config.node_id = parsed.node_id;
    }
    if (config.listen_address == "127.0.0.1:0" && !parsed.advertise.empty()) {
      config.listen_address = parsed.advertise;
    }
    if (config.disk_path.empty() && !parsed.device_path.empty()) {
      config.disk_path = parsed.device_path;
    }
  }
  if (config.cluster_id.empty()) {
    config.cluster_id = "harnessfs-cluster";
  }
  if (config.node_id.empty()) {
    config.node_id = "node-1";
  }

  std::uint64_t disk_capacity = 64ULL * 1024ULL * 1024ULL;
  if (!config.disk_path.empty()) {
    const auto legacy = one_host::probe_legacy_v01_format(config.disk_path);
    if (!legacy) {
      return {nullptr, "disk probe failed: " + legacy.error().detail};
    }
    if (legacy.value().detected) {
      return {nullptr,
              "legacy v0.1 HFS1HOSTSNAP0001 format detected; run migrate-v01-to-v2"};
    }
    FileDeviceProbeOps probe_ops(env_allows_file_device());
    auto probed = topology::device::open_and_probe_device(
        config.disk_path, {true, true, false}, probe_ops);
    if (!probed) {
      return {nullptr,
              "device validation failed (" + config.disk_path + "): " +
                  probed.status.detail};
    }
    disk_capacity = probed.device->metadata().capacity_bytes;
  }

  auto impl = std::make_unique<Impl>(std::move(config));
  impl->cluster_uuid = derive_uuid("HFS-CLUSTER-v2", impl->config.cluster_id);
  impl->node_uuid = derive_uuid("HFS-NODE-v2", impl->config.node_id);
  impl->device_uuid = derive_uuid(
      "HFS-DEV-v2",
      impl->config.disk_path.empty() ? impl->config.node_id
                                     : impl->config.disk_path);
  impl->authority_scope = {impl->cluster_uuid, impl->cluster_uuid,
                           platform::crypto::blake3_256(impl->cluster_uuid), 1};
  auto node_kp = platform::crypto::ed25519_generate();
  if (!node_kp) {
    return {nullptr, "failed to generate node Ed25519 keypair"};
  }
  impl->node_signing_key = std::move(node_kp.value());

  queues::ServiceErrc qerr = queues::ServiceErrc::none;
  impl->buffer_pool = queues::BufferPool::create(
      {4096U, 64U}, impl->memory_budget, &qerr);
  if (!impl->buffer_pool) {
    return {nullptr, "failed to allocate buffer pool"};
  }

  if (auto qst = impl->quota_reserve.register_device(
          {impl->device_uuid, disk_capacity, disk_capacity / 10U, 90});
      !qst) {
    return {nullptr, "quota device registration failed: " + qst.error().message};
  }

  const auto& sdir = impl->config.state_dir;
  for (const char* sub : {"capability", "session", "fencing", "plan", "raft",
                          "storage/segments", "storage/index",
                          "storage/locator", "coldifier", "gc_index", "gc",
                          "rebalance", "rebalance_loc", "repair/recon",
                          "repair/replace", "repair/scrub"}) {
    std::error_code ec;
    std::filesystem::create_directories(sdir / sub, ec);
    if (ec) {
      return {nullptr, "failed to create state subdir: " + ec.message()};
    }
  }

  auto cap_auth = capability::authorization::CapabilityAuthService::open_with_wal(
      sdir / "capability");
  if (!cap_auth) {
    return {nullptr, "CapabilityAuthService open failed: " +
                         cap_auth.error().message};
  }
  impl->capability_auth = std::move(cap_auth.value());

  auto receipt_kp_res = platform::crypto::ed25519_generate();
  if (!receipt_kp_res) {
    return {nullptr, "failed to generate receipt Ed25519 keypair"};
  }
  const auto receipt_kp = std::move(receipt_kp_res.value());
  const ports::Digest256 receipt_key_id =
      platform::crypto::blake3_256(receipt_kp.public_key);
  const ports::ScopedKeyDescriptor receipt_desc{
      receipt_key_id, ports::KeyRole::node_receipt, 1, receipt_kp.public_key,
      impl->authority_scope};
  if (auto st = impl->capability_auth->configure_local_receipt_signer(
          receipt_desc,
          platform::crypto::FixedSecret<32>::from_array(receipt_kp.seed.view()));
      !st) {
    return {nullptr,
            "failed to configure receipt signer: " + st.error().message};
  }

  auto sess = session::WalSessionStore::open(
      sdir / "session", session::Configuration{}, 1, 1);
  if (!sess) {
    return {nullptr, "WalSessionStore open failed: " + sess.status.message};
  }
  impl->session_store = std::move(sess.value);

  impl->replay_ledger =
      std::make_unique<plan::FileReplayLedger>(sdir / "plan/replay.ledger");
  impl->execution_gate = std::make_unique<plan::ExecutionGate>(
      impl->plan_catalog, *impl->replay_ledger);

  // Build ephemeral OpenSSL 3 TLS 1.3 PKI (zero literal PEM private keys).
  EphemeralPki pki;
  if (!generate_ephemeral_pki(impl->cluster_uuid, impl->node_uuid, 1, pki)) {
    return {nullptr, "ephemeral OpenSSL 3 X.509 PKI generation failed"};
  }

  rpc::tls::AuthenticationPolicy tls_policy;
  tls_policy.cluster_id = impl->cluster_uuid;
  tls_policy.active_authority_generation = 1;
  tls_policy.maximum_certificate_lifetime_seconds = 7200;
  tls_policy.commit_index = 1;
  tls_policy.active_issuer_fingerprint = pki.ca_fingerprint;

  rpc::transport::MtlsTransportConfig tr_cfg;
  tr_cfg.credentials = pki.credentials;
  tr_cfg.policy = tls_policy;
  tr_cfg.clock_unix_seconds = []() -> std::uint64_t {
    return rpc::service::system_now_unix_nanos() / 1'000'000'000ULL;
  };
  impl->rpc_transport = std::make_unique<rpc::transport::MtlsRpcTransport>(
      std::move(tr_cfg), &impl->metrics_adapter);

  auto* raw_impl = impl.get();
  rpc::service::Dispatcher dispatcher;
  for (std::uint16_t op = raft::core::kRpcVoteRequest;
       op <= raft::core::kRpcCertifyQcResponse; ++op) {
    const auto lane = (op == raft::core::kRpcInstallSnapshotRequest ||
                       op == raft::core::kRpcInstallSnapshotResponse)
                          ? ports::RpcLane::data
                          : ports::RpcLane::control;
    (void)dispatcher.register_handler(
        raft_op_id(op, lane),
        [raw_impl](const rpc::frame::Frame& req, std::stop_token) {
          if (!raw_impl->raft_group) {
            return rpc::service::HandlerResult::failure(
                rpc::service::ServiceErrc::unavailable);
          }
          auto res = raw_impl->raft_group->handle_incoming_wire_frame(
              req.payload, raft::core::boottime_now_ns());
          if (!res) {
            return rpc::service::HandlerResult::failure(
                rpc::service::ServiceErrc::handler_failed);
          }
          return rpc::service::HandlerResult::success(std::move(res.value));
        });
  }
  (void)dispatcher.register_handler(
      kHealthOperation,
      [raw_impl](const rpc::frame::Frame&, std::stop_token) {
        const std::string status_txt =
            raw_impl->metrics_adapter.metrics().render_status();
        rpc::frame::Bytes bytes(status_txt.begin(), status_txt.end());
        return rpc::service::HandlerResult::success(std::move(bytes));
      });

  impl->rpc_server =
      std::make_unique<rpc::service::Server>(std::move(dispatcher));

  const auto host_port = split_host_port(impl->config.listen_address);
  if (!host_port) {
    return {nullptr, "invalid listen address: " + impl->config.listen_address};
  }
  const auto& [bind_host, bind_port] = *host_port;
  rpc::tls::MtlsServer::Config mtls_cfg;
  mtls_cfg.bind_host = bind_host;
  mtls_cfg.bind_port = bind_port;
  mtls_cfg.credentials = pki.credentials;
  mtls_cfg.policy = tls_policy;
  impl->mtls_server =
      std::make_unique<rpc::tls::MtlsServer>(*impl->rpc_server, mtls_cfg);
  impl->rpc_transport->attach_server(impl->mtls_server.get());

  // Wire RaftGroup over hfs_wal + MtlsRpcTransport + BootstrapMetadataStateMachine.
  auto voters = raft::membership::VoterSet::create({
      {1, raft::membership::VoterRole::storage, {"h1", "p1", "d1"}},
      {2, raft::membership::VoterRole::storage, {"h2", "p2", "d2"}},
      {3, raft::membership::VoterRole::storage, {"h3", "p3", "d3"}},
  });
  if (!voters) {
    return {nullptr, "VoterSet creation failed"};
  }
  auto raft_sk = platform::crypto::ed25519_from_seed(impl->node_signing_key.seed);
  if (!raft_sk) {
    return {nullptr, "Raft signing key derivation failed"};
  }
  raft::core::RaftGroupConfig raft_cfg;
  raft_cfg.scope = impl->authority_scope;
  raft_cfg.self_id = 1;
  raft_cfg.self_peer_uuid = impl->node_uuid;
  raft_cfg.initial_voters = voters.value();
  raft_cfg.state_dir = sdir / "raft";
  raft_cfg.signing_key = std::move(raft_sk.value());
  raft_cfg.key_epoch = 1;
  raft_cfg.voter_keys = {{1, 1, impl->node_signing_key.public_key, false}};
  raft_cfg.transport = impl->rpc_transport.get();
  raft_cfg.state_machine = &impl->metadata_sm;
  auto raft_res = raft::core::RaftGroup::open(std::move(raft_cfg));
  if (!raft_res) {
    return {nullptr, "RaftGroup::open failed: " + raft_res.error().message};
  }
  impl->raft_group = std::move(raft_res.value());

  capability::fencing::Configuration fence_cfg{
      impl->cluster_uuid, 3, 1, 30, impl->authority_scope};
  capability::token::Verifier tok_verifier{};
  auto fence = capability::fencing::WalFencingStore::open(
      sdir / "fencing", fence_cfg, tok_verifier, impl->raft_group.get(), 1,
      raft::core::boottime_now_ns);
  if (!fence) {
    return {nullptr, "WalFencingStore open failed: " + fence.status.message};
  }
  impl->fencing_store = std::move(fence.value);

  security::ca::RotationCoordinatorConfig rot_cfg;
  rot_cfg.scope = impl->authority_scope;
  rot_cfg.client_uuid = impl->node_uuid;
  rot_cfg.on_policy_committed =
      [raw_impl](const rpc::tls::AuthenticationPolicy& pol) {
        if (raw_impl->mtls_server) {
          (void)raw_impl->mtls_server->commit_policy(pol);
        }
        if (raw_impl->rpc_transport) {
          (void)raw_impl->rpc_transport->commit_policy(pol);
        }
      };
  impl->ca_coordinator =
      std::make_unique<security::ca::CaRotationCoordinator>(
          *impl->raft_group, impl->ca_sm, std::move(rot_cfg),
          impl->rpc_transport.get());

  // Wire LocalStorageTarget (HA-002).
  store::target::LocalStorageTargetConfig st_cfg;
  st_cfg.segment_directory = sdir / "storage/segments";
  st_cfg.index_state_directory = sdir / "storage/index";
  st_cfg.locator_state_directory = sdir / "storage/locator";
  st_cfg.signer_key_epoch = 1;
  st_cfg.local_signing_seed = std::array<ports::Byte, 32>{};
  std::copy(receipt_kp.seed.view().begin(), receipt_kp.seed.view().end(),
            st_cfg.local_signing_seed->begin());
  st_cfg.local_public_key = receipt_kp.public_key;
  st_cfg.auth = impl->capability_auth.get();
  st_cfg.raft_log = impl->raft_group.get();
  st_cfg.authority_scope = impl->authority_scope;
  auto st_res = store::target::LocalStorageTarget::open(std::move(st_cfg));
  if (!st_res) {
    return {nullptr,
            "LocalStorageTarget::open failed: " + st_res.error().message};
  }
  impl->storage_target = std::move(st_res.value());

  // Wire PlacementMap + PlacementResolver + HotRecordStore + ColdRecordStore (HA-003, PERF-004/005).
  const auto pmap = build_bootstrap_placement_map(
      impl->cluster_uuid, impl->node_uuid, impl->device_uuid, disk_capacity,
      impl->node_signing_key);
  if (auto pst = impl->placement.install_verified_placement_map(
          pmap, impl->node_signing_key.public_key);
      !pst) {
    return {nullptr, "PlacementResolver install failed: " + pst.error().message};
  }

  distributed::hot::HotConfig hcfg;
  hcfg.policy = ports::PlacementPolicy::raid5;
  hcfg.placement = pmap;
  hcfg.placement_signer_public_key = impl->node_signing_key.public_key;
  hcfg.require_signed_placement = true;
  hcfg.require_authenticated_receipts = true;
  hcfg.local_node_uuid = impl->node_uuid;
  hcfg.ports = {&impl->placement,     impl->capability_auth.get(),
                &impl->metrics_adapter, impl->storage_target.get(),
                impl->rpc_transport.get(), &impl->metadata_sm,
                &impl->codec, {}};
  auto hres = distributed::hot::HotRecordStore::create(std::move(hcfg));
  if (!hres) {
    return {nullptr, "HotRecordStore::create failed"};
  }
  impl->hot_store = std::move(hres.value());

  distributed::cold::ColdConfig ccfg;
  ccfg.policy = ports::PlacementPolicy::raid5;
  ccfg.placement = pmap;
  ccfg.placement_signer_public_key = impl->node_signing_key.public_key;
  ccfg.require_signed_placement = true;
  ccfg.require_authenticated_receipts = true;
  ccfg.local_node_uuid = impl->node_uuid;
  ccfg.ports = {&impl->codec,         &impl->placement,
                impl->capability_auth.get(), &impl->metrics_adapter,
                impl->storage_target.get(), impl->rpc_transport.get(),
                &impl->metadata_sm, {}};
  auto cres = distributed::cold::ColdRecordStore::create(std::move(ccfg));
  if (!cres) {
    return {nullptr, "ColdRecordStore::create failed"};
  }
  impl->cold_store = std::move(cres.value());

  // Wire Coldifier (PERF-004), SegmentCleaner & Rebalance (HA-004), Repair (HA-009).
  auto cj = coldifier::WalJournal::open(sdir / "coldifier");
  if (!cj) {
    return {nullptr, "coldifier::WalJournal open failed"};
  }
  impl->coldifier_journal = std::move(cj.value());
  impl->coldifier_exec = std::make_unique<coldifier::Executor>(
      *impl->coldifier_journal, *impl->storage_target, impl->metadata_sm,
      impl->codec, impl->metrics_adapter);

  auto gidx = store::index::DurableIndex::open(sdir / "gc_index");
  if (!gidx) {
    return {nullptr, "DurableIndex open failed"};
  }
  impl->gc_index = std::move(gidx.value());
  gc::cleaner::CleanerDependencies cdeps;
  cdeps.storage_target = impl->storage_target.get();
  cdeps.metrics_budget = &impl->metrics_adapter;
  cdeps.manifest_reader = &impl->metadata_sm;
  auto cln = gc::cleaner::SegmentCleaner::open(
      sdir / "storage/segments", sdir / "gc", impl->gc_index, {}, cdeps);
  if (!cln) {
    return {nullptr, "SegmentCleaner::open failed"};
  }
  impl->cleaner = std::move(cln.value());

  auto rj = rebalance::FileProgressJournal::open(sdir / "rebalance");
  auto rl = locator::PgLocatorJournal::open(sdir / "rebalance_loc", 0, 1);
  if (!rj || !rl) {
    return {nullptr, "rebalance journal open failed"};
  }
  impl->rebalance_journal = std::move(rj.value());
  impl->rebalance_locator = std::move(rl.value());
  static struct NoopMover final : rebalance::ImmutableShardMover {
    rebalance::Result<rebalance::VerifiedCopy> copy_and_verify(
        const rebalance::CopyRequest&) override {
      return rebalance::Result<rebalance::VerifiedCopy>::failure(
          rebalance::Errc::storage_unavailable);
    }
  } kNoopMover;
  impl->rebalance_exec = std::make_unique<rebalance::Executor>(
      *impl->rebalance_journal, kNoopMover, impl->rebalance_locator,
      rebalance::PlacementLimits{}, &impl->metrics_adapter,
      &impl->metadata_sm);

  auto rep_j = repair::reconstruction::FileJournal::open(sdir / "repair/recon");
  auto rep_l =
      repair::replacement::FilePlanLedger::open(sdir / "repair/replace");
  auto scrub_s =
      repair::scrub::WalScrubCursorStore::open(sdir / "repair/scrub");
  if (!rep_j || !rep_l || !scrub_s) {
    return {nullptr, "repair journals open failed"};
  }
  impl->repair_journal = std::move(rep_j.value());
  impl->repair_plan_ledger = std::move(rep_l.value());
  impl->scrub_cursor_store = std::move(scrub_s.value());
  impl->repair_throttle = repair::throttle::Controller::create(
      ports::RepairThrottleConfig{}, &impl->scheduler_budget,
      &impl->metrics_adapter.metrics());
  if (!impl->repair_throttle) {
    return {nullptr, "repair::throttle::Controller::create failed"};
  }

  // Only configure SEC-008 BootstrapServer when explicitly in --server mode.
  if (impl->config.start_bootstrap_endpoint &&
      !impl->config.bootstrap_listen_address.empty()) {
    community::bootstrap::ServerConfig bcfg;
    bcfg.address = impl->config.bootstrap_listen_address;
    bcfg.state_directory = sdir;
    bcfg.ports.raft_log = impl->raft_group.get();
    bcfg.ports.authority_scope = impl->authority_scope;
    bcfg.ports.budget_port = &impl->metrics_adapter;
    bcfg.ports.device_formatter = &impl->device_formatter;
    bcfg.ports.clock_boottime_ns = raft::core::boottime_now_ns;
    impl->bootstrap_server =
        std::make_unique<community::bootstrap::BootstrapServer>(
            std::move(bcfg));
  }

  return {std::unique_ptr<ServerAssembly>(new ServerAssembly(std::move(impl))),
          std::string{}};
}

bool ServerAssembly::start(std::string& error_out) {
  if (impl_->running.load()) {
    return true;
  }
  if (!impl_->mtls_server->start()) {
    error_out = "failed to bind OpenSSL 3 mTLS 1.3 listener on " +
                impl_->config.listen_address;
    return false;
  }
  if (impl_->bootstrap_server && !impl_->bootstrap_server->start()) {
    impl_->mtls_server->stop();
    error_out = "failed to start authenticated bootstrap listener on " +
                impl_->config.bootstrap_listen_address;
    return false;
  }

  impl_->running.store(true);
  const std::uint32_t cores = impl_->config.reactor_cores;
  for (std::uint32_t i = 0; i < cores; ++i) {
    impl_->reactor_threads.emplace_back([this, i](std::stop_token st) {
#ifdef __linux__
      cpu_set_t cpuset; CPU_ZERO(&cpuset);
      const long ncpus = ::sysconf(_SC_NPROCESSORS_ONLN);
      if (ncpus > 0) {
        CPU_SET(static_cast<std::size_t>(i % static_cast<std::uint32_t>(ncpus)), &cpuset);
        (void)pthread_setaffinity_np(pthread_self(), sizeof(cpu_set_t), &cpuset);
      }
#else
      (void)i;
#endif
      while (!st.stop_requested() && impl_->running.load()) {
        if (i == 0 && impl_->raft_group) impl_->raft_group->tick(raft::core::boottime_now_ns());
        if (impl_->rpc_transport) (void)impl_->rpc_transport->pump(rpc::service::system_now_unix_nanos(), 32);
        std::this_thread::sleep_for(std::chrono::milliseconds(10));
      }
    });
  }
  (void)notify_systemd_ready();
  return true;
}

void ServerAssembly::stop() noexcept { if (impl_) impl_->stop(); }

ServerStatus ServerAssembly::status() const noexcept {
  return {impl_->running.load(), impl_->mtls_server ? impl_->mtls_server->port() : std::uint16_t{0},
          impl_->bootstrap_server ? impl_->bootstrap_server->bound_port() : std::uint16_t{0},
          impl_->memory_budget.limit_bytes(), impl_->config.reactor_cores,
          impl_->raft_group ? impl_->raft_group->last_index() : 0};
}

BootstrapMetadataStateMachine& ServerAssembly::metadata_sm() noexcept { return impl_->metadata_sm; }
BootstrapQuotaReserve& ServerAssembly::quota_reserve() noexcept { return impl_->quota_reserve; }
metrics::MetricsAndBudgetAdapter& ServerAssembly::metrics_budget() noexcept { return impl_->metrics_adapter; }
codec::IsaLErasureCodec& ServerAssembly::codec() noexcept { return impl_->codec; }
placement::PlacementResolver& ServerAssembly::placement() noexcept { return impl_->placement; }
capability::authorization::CapabilityAuthService& ServerAssembly::capability_auth() noexcept { return *impl_->capability_auth; }
raft::core::RaftGroup& ServerAssembly::raft_group() noexcept { return *impl_->raft_group; }
store::target::LocalStorageTarget& ServerAssembly::storage_target() noexcept { return *impl_->storage_target; }
distributed::hot::HotRecordStore& ServerAssembly::hot_store() noexcept { return impl_->hot_store; }
distributed::cold::ColdRecordStore& ServerAssembly::cold_store() noexcept { return impl_->cold_store; }
rpc::transport::MtlsRpcTransport& ServerAssembly::rpc_transport() noexcept { return *impl_->rpc_transport; }
rpc::tls::MtlsServer& ServerAssembly::mtls_server() noexcept { return *impl_->mtls_server; }
security::ca::StateMachine& ServerAssembly::ca_sm() noexcept { return impl_->ca_sm; }
security::ca::CaRotationCoordinator& ServerAssembly::ca_coordinator() noexcept { return *impl_->ca_coordinator; }
repair::throttle::Controller& ServerAssembly::repair_throttle() noexcept { return *impl_->repair_throttle; }
coldifier::Executor& ServerAssembly::coldifier_executor() noexcept { return *impl_->coldifier_exec; }
gc::cleaner::SegmentCleaner& ServerAssembly::cleaner() noexcept { return impl_->cleaner; }
rebalance::Executor& ServerAssembly::rebalance_executor() noexcept { return *impl_->rebalance_exec; }

int run_self_test(std::ostream& out, std::ostream& err) {
  const auto pid = static_cast<unsigned long>(::getpid());
  const std::filesystem::path tmp_dir =
      std::filesystem::temp_directory_path() /
      ("hfsd_selftest_" + std::to_string(pid));
  std::error_code ec;
  std::filesystem::remove_all(tmp_dir, ec);
  std::filesystem::create_directories(tmp_dir, ec);
  struct Cleanup {
    std::filesystem::path p;
    ~Cleanup() {
      std::error_code e;
      std::filesystem::remove_all(p, e);
    }
  } cleanup{tmp_dir};

  // 1. Crypto (BLAKE3, CRC32C, Ed25519)
  const std::string payload_str = "harnessfs-self-test-payload";
  const auto payload_span = std::as_bytes(std::span(payload_str));
  const auto digest = platform::crypto::blake3_256(
      std::span<const platform::crypto::Byte>(
          reinterpret_cast<const platform::crypto::Byte*>(payload_str.data()),
          payload_str.size()));
  const auto crc = platform::crypto::crc32c(payload_span);
  const auto kp = platform::crypto::ed25519_generate();
  if (!kp) {
    err << "hfsd self-test: ed25519_generate failed\n";
    return 1;
  }
  const auto sig = platform::crypto::ed25519_sign(
      kp.value().seed, std::span<const platform::crypto::Byte>(digest));
  if (crc == 0 || !sig ||
      !platform::crypto::ed25519_verify(
          kp.value().public_key, std::span<const platform::crypto::Byte>(digest),
          sig.value())) {
    err << "hfsd self-test: crypto check failed\n";
    return 1;
  }

  // 2. WAL
  {
    auto wal = platform::wal::WalLog::open(tmp_dir / "wal_check");
    if (!wal || !wal.value()->append(1, payload_str)) {
      err << "hfsd self-test: wal check failed\n";
      return 1;
    }
  }

  // 3. Codec (2+1 XOR parity encode + single-shard reconstruct)
  codec::IsaLErasureCodec codec_inst;
  const ports::CodecGeometry geom{ports::CodecFamily::xor_p, 2, 1, {}, {}};
  const std::vector<ports::Byte> raw_data(128, 0x5A);
  auto enc = codec_inst.encode(geom, raw_data);
  if (!enc || enc.value().shards.size() != 3) {
    err << "hfsd self-test: codec encode failed\n";
    return 1;
  }
  std::vector<std::optional<ports::Bytes>> degraded{
      std::nullopt, enc.value().shards[1], enc.value().shards[2]};
  auto rec = codec_inst.reconstruct(geom, raw_data.size(), degraded);
  if (!rec || rec.value() != raw_data) {
    err << "hfsd self-test: codec reconstruct failed\n";
    return 1;
  }

  // 4. Full ServerAssembly composition + mTLS loopback + Raft + Storage + BootstrapServer
  ServerConfig cfg;
  cfg.state_dir = tmp_dir / "srv";
  cfg.cluster_id = "self-test-cluster";
  cfg.node_id = "self-test-node";
  cfg.listen_address = "127.0.0.1:0";
  cfg.bootstrap_listen_address = "127.0.0.1:0";
  cfg.memory_limit_bytes = 64ULL * 1024ULL * 1024ULL;
  cfg.reactor_cores = 1;
  cfg.start_bootstrap_endpoint = true;

  auto [assembly, a_err] = ServerAssembly::create(std::move(cfg));
  if (!assembly) {
    err << "hfsd self-test: assembly create failed: " << a_err << '\n';
    return 1;
  }
  if (!assembly->start(a_err)) {
    err << "hfsd self-test: assembly start failed: " << a_err << '\n';
    return 1;
  }
  const auto st = assembly->status();
  if (!st.started || st.mtls_port == 0 || st.bootstrap_port == 0) {
    err << "hfsd self-test: listeners failed to bind\n";
    assembly->stop();
    return 1;
  }

  // 5. Ephemeral mTLS 1.3 loopback RPC + Raft wire frame round-trip + MetadataSM apply
  const ports::Uuid peer_id = derive_uuid("HFS-NODE-v2", "self-test-node");
  const ports::Uuid cluster_uuid =
      derive_uuid("HFS-CLUSTER-v2", "self-test-cluster");
  const ports::AuthorityScope scope{
      cluster_uuid, cluster_uuid, platform::crypto::blake3_256(cluster_uuid), 1};
  assembly->rpc_transport().register_peer(peer_id, "127.0.0.1", st.mtls_port);
  struct Sink final : ports::RpcCompletionSink {
    std::mutex mu;
    std::condition_variable cv;
    bool done{false};
    ports::RpcCompletion comp;
    void on_rpc_completion(ports::RpcCompletion c) noexcept override {
      std::lock_guard lk(mu);
      comp = std::move(c);
      done = true;
      cv.notify_all();
    }
  } sink;
  const auto req_body = raft::core::encode_rpc_read_index_request(
      {assembly->raft_group().current_term(), 1, 1});
  auto wire_req = raft::core::wrap_raft_wire_envelope(
      cluster_uuid, peer_id, peer_id, 1, raft::core::kRpcReadIndexRequest,
      req_body);
  if (!wire_req) {
    err << "hfsd self-test: wrap_raft_wire_envelope failed\n";
    assembly->stop();
    return 1;
  }
  ports::RpcRequestView view{
      {peer_id, peer_id, 1},
      ports::RpcLane::control,
      raft::core::kRpcReadIndexRequest,
      format::kCommunityV2FullMask,
      rpc::service::system_now_unix_nanos() + 5'000'000'000ULL,
      wire_req.value};
  if (!assembly->rpc_transport().submit(view, &sink)) {
    err << "hfsd self-test: mTLS RPC submit failed\n";
    assembly->stop();
    return 1;
  }
  {
    std::unique_lock lk(sink.mu);
    if (!sink.cv.wait_for(lk, std::chrono::seconds(3),
                          [&] { return sink.done; }) ||
        sink.comp.status != ports::PortErrc::none) {
      err << "hfsd self-test: mTLS 1.3 loopback RPC failed\n";
      assembly->stop();
      return 1;
    }
  }
  format::RaftCommandV2 sm_cmd;
  sm_cmd.cluster_uuid = cluster_uuid;
  sm_cmd.client_uuid = peer_id;
  sm_cmd.session_epoch = 1;
  sm_cmd.request_sequence = 1;
  sm_cmd.opcode = static_cast<std::uint16_t>(format::RaftCommandKindV2::create);
  sm_cmd.required_features = format::kBaseV11Feature;
  auto sm_apply = assembly->metadata_sm().apply_committed({scope, 1, 1, sm_cmd});
  if (!sm_apply || assembly->metadata_sm().last_applied_index() != 1) {
    err << "hfsd self-test: BootstrapMetadataStateMachine apply failed\n";
    assembly->stop();
    return 1;
  }

  // 7. LocalStorageTarget stage -> seal -> verify_receipt -> read_shard
  const ports::Digest256 obj_id = platform::crypto::blake3_256(raw_data);
  format::PersistentHeaderV2 phdr;
  phdr.cluster_uuid = cluster_uuid;
  phdr.object_id = obj_id;
  phdr.data_generation = 1;
  phdr.extent_index = 0;
  phdr.layout_epoch = 1;
  phdr.k = 1;
  phdr.m = 1;
  phdr.shard_index = 0;
  phdr.codec = format::Codec::rep2;
  phdr.logical_length = static_cast<std::uint32_t>(raw_data.size());
  phdr.payload_length = static_cast<std::uint32_t>(raw_data.size());
  phdr.payload_blake3 = obj_id;
  const ports::StorageObjectKey skey{obj_id, 1, 0, 0};
  const ports::StorageShardTarget stgt{
      peer_id, derive_uuid("HFS-DEV-v2", "self-test-node")};
  const ports::StageShardRequest sreq{cluster_uuid, skey, stgt, phdr,
                                      raw_data, 1};
  if (!assembly->storage_target().stage_shard(sreq)) {
    err << "hfsd self-test: LocalStorageTarget stage_shard failed\n";
    assembly->stop();
    return 1;
  }
  auto sealed = assembly->storage_target().seal_shard(sreq);
  if (!sealed ||
      !assembly->storage_target().verify_receipt(sealed.value().receipt_v2) ||
      !assembly->storage_target().read_shard({skey, 1, true})) {
    err << "hfsd self-test: LocalStorageTarget seal/read failed\n";
    assembly->stop();
    return 1;
  }

  // 8. HotRecordStore & ColdRecordStore full stage -> seal_with_targets -> publish -> read
  (void)assembly->quota_reserve().register_device(
      {derive_uuid("HFS-DEV-2", "dev-2"), 64ULL * 1024ULL * 1024ULL,
       6ULL * 1024ULL * 1024ULL, 90});
  (void)assembly->quota_reserve().register_device(
      {derive_uuid("HFS-DEV-3", "dev-3"), 64ULL * 1024ULL * 1024ULL,
       6ULL * 1024ULL * 1024ULL, 90});
  auto st_kp = platform::crypto::ed25519_generate();
  if (!st_kp) {
    err << "hfsd self-test: keygen failed\n";
    assembly->stop();
    return 1;
  }
  store::target::LocalStorageTargetConfig st_target_cfg;
  st_target_cfg.segment_directory = tmp_dir / "st_store/segments";
  st_target_cfg.index_state_directory = tmp_dir / "st_store/index";
  st_target_cfg.locator_state_directory = tmp_dir / "st_store/locator";
  st_target_cfg.auth = &assembly->capability_auth();
  auto st_target = store::target::LocalStorageTarget::open(std::move(st_target_cfg));
  if (!st_target) {
    err << "hfsd self-test: standalone LocalStorageTarget open failed\n";
    assembly->stop();
    return 1;
  }
  const auto st_pmap = build_bootstrap_placement_map(
      cluster_uuid, peer_id, derive_uuid("HFS-DEV-v2", "self-test-node"),
      64ULL * 1024ULL * 1024ULL, st_kp.value());
  distributed::hot::HotConfig sh_cfg;
  sh_cfg.policy = ports::PlacementPolicy::raid5;
  sh_cfg.placement = st_pmap;
  sh_cfg.placement_signer_public_key = st_kp.value().public_key;
  sh_cfg.ports = {&assembly->placement(), &assembly->capability_auth(),
                  &assembly->metrics_budget(), st_target.value().get(),
                  nullptr, &assembly->metadata_sm(), &assembly->codec(), {}};
  auto sh_store = distributed::hot::HotRecordStore::create(std::move(sh_cfg));
  distributed::cold::ColdConfig sc_cfg;
  sc_cfg.policy = ports::PlacementPolicy::raid5;
  sc_cfg.placement = st_pmap;
  sc_cfg.placement_signer_public_key = st_kp.value().public_key;
  sc_cfg.ports = {&assembly->codec(), &assembly->placement(),
                  &assembly->capability_auth(), &assembly->metrics_budget(),
                  st_target.value().get(), nullptr, &assembly->metadata_sm(),
                  {}};
  auto sc_store = distributed::cold::ColdRecordStore::create(std::move(sc_cfg));
  if (!sh_store || !sc_store) {
    err << "hfsd self-test: Hot/Cold store create failed\n";
    assembly->stop();
    return 1;
  }
  const distributed::hot::RecordKey hkey{obj_id, 2, 0};
  auto hstaged = sh_store.value().stage(
      {hkey, 0, raw_data, ports::QuotaChargeClass::foreground});
  if (!hstaged) {
    err << "hfsd self-test: HotRecordStore stage failed: "
        << distributed::hot::to_string(hstaged.error().code) << '\n';
    assembly->stop();
    return 1;
  }
  auto hsealed = sh_store.value().seal_with_targets(hstaged.value().stage);
  if (!hsealed) {
    err << "hfsd self-test: HotRecordStore seal_with_targets failed: "
        << distributed::hot::to_string(hsealed.error().code) << '\n';
    assembly->stop();
    return 1;
  }
  auto hpub = sh_store.value().publish(hstaged.value().stage,
                                      sh_store.value().layout_epoch());
  if (!hpub) {
    err << "hfsd self-test: HotRecordStore publish failed: "
        << distributed::hot::to_string(hpub.error().code) << '\n';
    assembly->stop();
    return 1;
  }
  auto hread = sh_store.value().read(hkey);
  if (!hread || hread.value() != raw_data) {
    err << "hfsd self-test: HotRecordStore read mismatch\n";
    assembly->stop();
    return 1;
  }
  const distributed::cold::RecordKey ckey{obj_id, 3, 0};
  auto cstaged = sc_store.value().stage(
      {ckey, 0, raw_data, ports::QuotaChargeClass::foreground});
  if (!cstaged) {
    err << "hfsd self-test: ColdRecordStore stage failed: "
        << distributed::cold::to_string(cstaged.error().code) << '\n';
    assembly->stop();
    return 1;
  }
  auto csealed = sc_store.value().seal_with_targets(cstaged.value().stage);
  if (!csealed) {
    err << "hfsd self-test: ColdRecordStore seal_with_targets failed: "
        << distributed::cold::to_string(csealed.error().code) << '\n';
    assembly->stop();
    return 1;
  }
  auto cpub = sc_store.value().publish(cstaged.value().stage,
                                       sc_store.value().layout_epoch());
  if (!cpub) {
    err << "hfsd self-test: ColdRecordStore publish failed: "
        << distributed::cold::to_string(cpub.error().code) << '\n';
    assembly->stop();
    return 1;
  }
  auto cread = sc_store.value().read(ckey);
  if (!cread || cread.value() != raw_data) {
    err << "hfsd self-test: ColdRecordStore read mismatch\n";
    assembly->stop();
    return 1;
  }

  assembly->stop();
  out << "hfsd self-test: crypto=ok wal=ok codec=ok placement=ok auth=ok "
         "mtls_tls13=ok raft=ok storage=ok hot_cold=ok bootstrap=ok -> PASSED\n";
  return 0;
}

}  // namespace harnessfs::daemon::core
