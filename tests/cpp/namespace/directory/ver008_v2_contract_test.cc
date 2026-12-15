#include <harnessfs/namespace/attributes/attributes_v2.hpp>
#include <harnessfs/namespace/directory/directory.hpp>
#include <harnessfs/namespace/handles/handles_v2.hpp>
#include <harnessfs/platform/crypto/blake3.hpp>

#include <algorithm>
#include <array>
#include <cerrno>
#include <cstdint>
#include <iostream>
#include <limits>
#include <memory>
#include <optional>
#include <string>
#include <vector>

namespace attrs = harnessfs::namespace_attributes;
namespace cluster = harnessfs::platform::cluster;
namespace core = harnessfs::namespace_core;
namespace crypto = harnessfs::platform::crypto;
namespace dir = harnessfs::namespace_directory;
namespace fmt = harnessfs::format;
namespace handles = harnessfs::namespace_handles;
namespace ports = harnessfs::platform::ports;

namespace {

int failures = 0;

void expect(bool cond, const char* msg) {
  if (!cond) {
    std::cerr << "FAIL: " << msg << '\n';
    ++failures;
  }
}

ports::Uuid make_uuid(std::uint8_t tag) {
  ports::Uuid id{};
  id[0] = 0xAA;
  id[15] = tag;
  return id;
}

ports::Digest256 make_digest(std::uint8_t tag) {
  ports::Digest256 d{};
  d[0] = tag;
  d[31] = static_cast<std::uint8_t>(tag ^ 0x5AU);
  return d;
}

std::string hex_digest(const ports::Digest256& d) {
  static constexpr char kHex[] = "0123456789abcdef";
  std::string out;
  out.reserve(64U);
  for (std::uint8_t b : d) {
    out.push_back(kHex[(b >> 4U) & 0x0fU]);
    out.push_back(kHex[b & 0x0fU]);
  }
  return out;
}

std::string bytes_to_str(const attrs::Bytes& b) {
  std::string s;
  s.reserve(b.size());
  for (std::byte ch : b) {
    s.push_back(static_cast<char>(std::to_integer<unsigned char>(ch)));
  }
  return s;
}

attrs::Bytes str_to_bytes(std::string_view sv) {
  attrs::Bytes b;
  b.reserve(sv.size());
  for (unsigned char ch : sv) {
    b.push_back(static_cast<std::byte>(ch));
  }
  return b;
}

std::uint64_t read_le64_bytes(std::span<const std::uint8_t> in) {
  std::uint64_t v = 0;
  for (std::size_t i = 0; i < 8U; ++i) {
    v |= static_cast<std::uint64_t>(in[i]) << (i * 8U);
  }
  return v;
}

class FixedSnapshotResolver final : public core::OverlaySnapshotResolver {
 public:
  ports::Result<std::uint64_t> pin_internal_snapshot(
      std::uint64_t, core::ScopedKvAccessor&) override {
    return ports::Result<std::uint64_t>::success(1ULL);
  }
  ports::Status unpin_internal_snapshot(std::uint64_t,
                                        core::ScopedKvAccessor&) override {
    return ports::Status::success();
  }
  ports::Result<ports::InodeId> lookup_at_snapshot(
      std::uint64_t, std::uint64_t, ports::InodeId parent,
      std::string_view name, const core::KvReader& reader) const override {
    auto raw = reader.get(
        core::CfId::cf_dentries,
        core::UnifiedMetadataStateMachine::dentry_key(parent, name));
    if (!raw || !raw.value().has_value() || raw.value()->size() < 8U) {
      return ports::Result<ports::InodeId>::failure(ports::PortErrc::not_found,
                                                    "missing");
    }
    ports::InodeId ino = 0;
    for (int i = 0; i < 8; ++i) {
      ino |= static_cast<ports::InodeId>(
                 std::to_integer<std::uint8_t>((*raw.value())[i]))
             << (i * 8);
    }
    return ports::Result<ports::InodeId>::success(ino);
  }
  ports::Result<core::InodeRecordV2> getattr_at_snapshot(
      std::uint64_t, std::uint64_t, ports::InodeId ino,
      const core::KvReader& reader) const override {
    auto raw = reader.get(core::CfId::cf_inodes,
                          core::UnifiedMetadataStateMachine::inode_key(ino));
    if (!raw || !raw.value().has_value()) {
      return ports::Result<core::InodeRecordV2>::failure(
          ports::PortErrc::not_found, "missing");
    }
    return core::UnifiedMetadataStateMachine::decode_inode(*raw.value());
  }
  bool is_snapshot_alive(std::uint64_t, const core::KvReader&) const override {
    return true;
  }
};

class CustomVersionReader final : public attrs::VersionMetadataReader {
 public:
  ports::Result<attrs::VersionXattrMetadata> read_version_metadata(
      const core::InodeRecordV2&, const core::KvReader*) const override {
    attrs::VersionXattrMetadata meta;
    meta.has_version_metadata = true;
    meta.head_version_id = make_digest(0xA1);
    meta.parent_version_id = make_digest(0xB2);
    meta.origin_version_id = make_digest(0xC3);
    meta.retained_version_count = 42ULL;
    meta.retention_policy_id = make_digest(0xD4);
    meta.tags = {"custom-alpha", "custom-beta"};
    return ports::Result<attrs::VersionXattrMetadata>::success(std::move(meta));
  }
};

void handles_v2_72b_hkdf_and_hfsc25_rotation() {
  auto kv = core::KvEngine9Cf::open_in_memory();
  const auto cluster_id = make_uuid(0x11);
  ports::AuthorityScope scope{cluster_id, make_uuid(0x22), make_digest(0x01), 1};
  auto sm_res = core::UnifiedMetadataStateMachine::open(kv, scope);
  expect(static_cast<bool>(sm_res), "state machine opens");
  if (!sm_res) return;
  auto sm = sm_res.value();

  auto file_res = sm->create_node(1, "secret.bin", core::InodeKindV2::regular,
                                  0640, 1000, 1000, 1);
  expect(static_cast<bool>(file_res), "canonical file creates");
  if (!file_res) return;
  const auto file_ino = file_res.value().ino;
  const auto file_gen = file_res.value().inode_gen;

  // Write security::ca's "trust_snapshot" sentinel into cf_cluster_security to
  // prove HandleAuthority never collides with or overwrites it.
  {
    core::KvWriteBatch ca_batch;
    const std::string sentinel = "trust-snapshot-payload-v2";
    const std::string key_str = "trust_snapshot";
    std::vector<std::byte> key_b, val_b;
    for (char c : key_str) key_b.push_back(static_cast<std::byte>(c));
    for (char c : sentinel) val_b.push_back(static_cast<std::byte>(c));
    ca_batch.put(core::CfId::cf_cluster_security, key_b, val_b);
    expect(static_cast<bool>(kv->write_batch(ca_batch, true)),
           "trust_snapshot sentinel writes to cf_cluster_security");
  }

  auto auth_res = handles::HandleAuthority::open_or_bootstrap(sm, cluster_id);
  expect(static_cast<bool>(auth_res), "HandleAuthority bootstraps epoch 1");
  if (!auth_res) return;
  auto auth = auth_res.value();
  auth->register_hfsc_handler();
  expect(auth->current_epoch() == std::optional<std::uint64_t>{1} &&
             !auth->previous_epoch().has_value(),
         "bootstrap initializes epoch 1 with no previous epoch");

  // Mint 72-byte LE EncodedHandle ("HFS-FH-v2").
  auto h1_res = auth->mint_v2(file_ino, file_gen);
  expect(static_cast<bool>(h1_res), "mint_v2 succeeds for epoch 1");
  if (!h1_res) return;
  const auto h1 = h1_res.value();
  static_assert(sizeof(h1) == 72U);
  expect(h1.cluster_id() == cluster_id && h1.key_epoch() == 1ULL &&
             h1.exposed_ino() == file_ino &&
             h1.exposed_generation() == file_gen,
         "72-byte LE EncodedHandle encodes exact claims");

  auto v1_res = auth->verify_v2(h1);
  expect(static_cast<bool>(v1_res) && v1_res.value().exposed_ino == file_ino,
         "verify_v2 accepts valid epoch 1 handle");

  // Forged HMAC must fail with EACCES.
  auto forged = h1;
  forged.bytes[40] ^= 0x80U;
  auto forged_res = auth->verify_v2(forged);
  expect(!forged_res && forged_res.error().sys_errno == EACCES,
         "forged handle MAC is rejected with EACCES");

  // Cross-domain substitution: cookie ("HFS-DC-v2") and receipt ("HFS-DR-v2")
  // tags cannot authenticate a FileHandle ("HFS-FH-v2").
  const cluster::DirectoryAuthInput d_in{
      cluster_id, 1ULL, file_ino, 1ULL, file_gen, 0ULL};
  const auto dc_tag = auth->keyring()->sign_directory_cookie(d_in);
  const auto dr_tag = auth->keyring()->sign_directory_receipt(d_in);
  expect(static_cast<bool>(dc_tag) && static_cast<bool>(dr_tag) &&
             dc_tag.value() != dr_tag.value(),
         "HKDF subkeys produce distinct tags for HFS-DC-v2 and HFS-DR-v2");
  if (dc_tag && dr_tag) {
    auto cross_dc = h1;
    std::copy(dc_tag.value().begin(), dc_tag.value().end(),
              cross_dc.bytes.begin() + 40);
    auto cross_dc_res = auth->verify_v2(cross_dc);
    expect(!cross_dc_res && cross_dc_res.error().sys_errno == EACCES,
           "HFS-DC-v2 tag rejected as HFS-FH-v2 handle");

    auto cross_dr = h1;
    std::copy(dr_tag.value().begin(), dr_tag.value().end(),
              cross_dr.bytes.begin() + 40);
    auto cross_dr_res = auth->verify_v2(cross_dr);
    expect(!cross_dr_res && cross_dr_res.error().sys_errno == EACCES,
           "HFS-DR-v2 tag rejected as HFS-FH-v2 handle");
  }
  expect(!auth->mint_v2(file_ino, file_gen,
                        handles::HandleDomain::directory_cookie_v2) &&
             !auth->verify_v2(h1, handles::HandleDomain::directory_receipt_v2),
         "directory domains rejected on file handle mint/verify");

  // Wave-6 scoped handle ("HFS-FH-v2.2").
  const auto scope_id = make_digest(0x77);
  expect(!auth->mint_v2(file_ino, file_gen,
                        handles::HandleDomain::scoped_file_handle_v22),
         "scoped handle requires non-zero authority_scope_id");
  auto sh_res = auth->mint_v2(file_ino, file_gen,
                              handles::HandleDomain::scoped_file_handle_v22,
                              scope_id);
  expect(static_cast<bool>(sh_res) &&
             static_cast<bool>(auth->verify_v2(
                 sh_res.value(), handles::HandleDomain::scoped_file_handle_v22,
                 scope_id)) &&
             !auth->verify_v2(sh_res.value(),
                              handles::HandleDomain::scoped_file_handle_v22,
                              make_digest(0x78)) &&
             !auth->verify_v2(sh_res.value(),
                              handles::HandleDomain::file_handle_v2),
         "HFS-FH-v2.2 scoped handle binds authority_scope_id and rejects v2");

  // MonotonicExposureGen UINT64_MAX overflow check.
  auto ovf = handles::MonotonicExposureGen::next(
      std::numeric_limits<std::uint64_t>::max());
  expect(!ovf && ovf.error().sys_errno == EOVERFLOW,
         "MonotonicExposureGen rejects UINT64_MAX with EOVERFLOW");

  // Rotate via HFSC opcode 25 through UnifiedMetadataStateMachine::apply_committed.
  const auto client_id = make_uuid(0x33);
  fmt::RaftCommandV2 rot_cmd{};
  rot_cmd.version = fmt::kRaftCommandV2Version;
  rot_cmd.cluster_uuid = cluster_id;
  rot_cmd.client_uuid = client_id;
  rot_cmd.session_epoch = 1;
  rot_cmd.request_sequence = 10;
  rot_cmd.opcode =
      static_cast<std::uint16_t>(fmt::RaftCommandKindV2::rotate_handle_key);
  rot_cmd.required_features =
      fmt::kBaseV11Feature | fmt::kFileVersionControlFeature;
  rot_cmd.body = handles::encode_rotate_handle_key_cmd(
      handles::RotateHandleKeyAction::rotate, 2ULL);

  auto apply_rot1 = sm->apply_committed({scope, 2, 1, rot_cmd});
  expect(static_cast<bool>(apply_rot1) &&
             apply_rot1.value().response_payload.size() == 8U &&
             read_le64_bytes(apply_rot1.value().response_payload) == 2ULL,
         "HFSC 25 rotates key_epoch to 2");

  // Idempotent replay of same Raft command.
  auto replay_rot1 = sm->apply_committed({scope, 3, 1, rot_cmd});
  expect(static_cast<bool>(replay_rot1) &&
             auth->current_epoch() == std::optional<std::uint64_t>{2},
         "HFSC 25 replay is idempotent");

  // Non-advancing epoch must be rejected.
  auto bad_cmd = rot_cmd;
  bad_cmd.request_sequence = 11;
  bad_cmd.body = handles::encode_rotate_handle_key_cmd(
      handles::RotateHandleKeyAction::rotate, 2ULL);
  expect(!sm->apply_committed({scope, 3, 1, bad_cmd}),
         "HFSC 25 rejects non-strictly-advancing key_epoch");

  // Epoch 1 handle remains valid across single rotation (dual-active).
  expect(static_cast<bool>(auth->verify_v2(h1)),
         "pre-rotation epoch 1 handle stays readable during dual-active window");
  auto h2_res = auth->mint_v2(file_ino, file_gen);
  expect(static_cast<bool>(h2_res) && h2_res.value().key_epoch() == 2ULL &&
             static_cast<bool>(auth->verify_v2(h2_res.value())),
         "new handle minted under epoch 2 verifies");

  // Restart simulation: reopen UnifiedMetadataStateMachine & HandleAuthority from same KV.
  auth.reset();
  sm.reset();
  auto sm2_res = core::UnifiedMetadataStateMachine::open(kv, scope);
  expect(static_cast<bool>(sm2_res), "state machine reopens");
  if (!sm2_res) return;
  sm = sm2_res.value();
  auto auth2_res = handles::HandleAuthority::open_or_bootstrap(sm, cluster_id);
  expect(static_cast<bool>(auth2_res), "HandleAuthority recovers from cf_cluster_security");
  if (!auth2_res) return;
  auth = auth2_res.value();
  auth->register_hfsc_handler();
  expect(auth->current_epoch() == std::optional<std::uint64_t>{2} &&
             auth->previous_epoch() == std::optional<std::uint64_t>{1} &&
             static_cast<bool>(auth->verify_v2(h1)) &&
             static_cast<bool>(auth->verify_v2(h2_res.value())),
         "recovered HandleAuthority restores both epoch 2 and previous epoch 1");

  // Verify trust_snapshot sentinel is still untouched.
  {
    const std::string key_str = "trust_snapshot";
    std::vector<std::byte> key_b;
    for (char c : key_str) key_b.push_back(static_cast<std::byte>(c));
    auto got = kv->get(core::CfId::cf_cluster_security, key_b);
    expect(got && got.value().has_value() && got.value()->size() == 25U,
           "cf_cluster_security trust_snapshot key remains untouched");
  }

  // Second rotation (epoch 2 -> 3) evicts epoch 1 -> ESTALE.
  auto rot2_cmd = rot_cmd;
  rot2_cmd.request_sequence = 12;
  rot2_cmd.body = handles::encode_rotate_handle_key_cmd(
      handles::RotateHandleKeyAction::rotate, 3ULL);
  auto apply_rot2 = sm->apply_committed({scope, 4, 1, rot2_cmd});
  expect(static_cast<bool>(apply_rot2) &&
             auth->current_epoch() == std::optional<std::uint64_t>{3} &&
             auth->previous_epoch() == std::optional<std::uint64_t>{2},
         "second HFSC 25 rotation moves epoch 2 to previous and installs epoch 3");
  auto v1_after_rot2 = auth->verify_v2(h1);
  expect(!v1_after_rot2 && v1_after_rot2.error().sys_errno == ESTALE &&
             static_cast<bool>(auth->verify_v2(h2_res.value())),
         "evicted epoch 1 fails with ESTALE while epoch 2 remains active");

  // Retire previous key (epoch 2) via HFSC 25.
  auto retire_cmd = rot_cmd;
  retire_cmd.request_sequence = 13;
  retire_cmd.body = handles::encode_rotate_handle_key_cmd(
      handles::RotateHandleKeyAction::retire_previous);
  expect(static_cast<bool>(sm->apply_committed({scope, 5, 1, retire_cmd})) &&
             !auth->previous_epoch().has_value(),
         "HFSC 25 retire_previous clears previous slot");
  auto v2_after_retire = auth->verify_v2(h2_res.value());
  expect(!v2_after_retire && v2_after_retire.error().sys_errno == ESTALE,
         "retired epoch 2 fails with ESTALE");

  // Canonical inode generation mismatch returns ESTALE.
  auto stale_gen_handle = auth->mint_v2(file_ino, file_gen + 99ULL);
  if (stale_gen_handle) {
    auto sg_res = auth->verify_v2(stale_gen_handle.value());
    expect(!sg_res && sg_res.error().sys_errno == ESTALE,
           "canonical inode_gen mismatch fails with ESTALE");
  }
}

void handles_v2_overlay_slot_reuse_and_overlay_readdir() {
  auto kv = core::KvEngine9Cf::open_in_memory();
  const auto cluster_id = make_uuid(0x44);
  ports::AuthorityScope scope{cluster_id, make_uuid(0x45), make_digest(0x02), 1};
  auto sm = core::UnifiedMetadataStateMachine::open(kv, scope).value();
  FixedSnapshotResolver resolver;
  sm->set_snapshot_resolver(&resolver);

  auto lower_dir =
      sm->create_node(1, "lower", core::InodeKindV2::directory, 0755, 0, 0, 1)
          .value();
  expect(static_cast<bool>(sm->create_node(
             lower_dir.ino, "z", core::InodeKindV2::regular, 0644, 0, 0, 2)),
         "z created");
  expect(static_cast<bool>(sm->create_node(lower_dir.ino, std::string(1, '\xff'),
                                           core::InodeKindV2::regular, 0644, 0,
                                           0, 3)),
         "0xff created");
  expect(static_cast<bool>(sm->create_node(
             lower_dir.ino, "a", core::InodeKindV2::regular, 0644, 0, 0, 4)),
         "a created");
  auto m_node =
      sm->create_node(lower_dir.ino, "m", core::InodeKindV2::regular, 0644, 0,
                      0, 5)
          .value();

  auto ov_res = sm->create_overlay(lower_dir.ino, 1, 5,
                                   core::OverlayResolverKind::native_direct_lt42, 4,
                                   make_digest(0x21), 6);
  expect(static_cast<bool>(ov_res), "overlay slot 1 creates");
  if (!ov_res) return;
  const std::uint32_t slot = ov_res.value().slot_id;

  const auto dir_exposed =
      cluster::encode_overlay_exposed_inode(slot, lower_dir.ino).value();
  const auto child_exposed =
      cluster::encode_overlay_exposed_inode(slot, m_node.ino).value();

  auto dir_attr = sm->read_inode(dir_exposed).value();
  auto child_attr = sm->read_inode(child_exposed).value();

  auto auth = handles::HandleAuthority::open_or_bootstrap(sm, cluster_id).value();
  auto child_handle = auth->mint_v2(child_exposed, child_attr.inode_gen).value();
  expect(static_cast<bool>(auth->verify_v2(child_handle)),
         "overlay exposed handle verifies before slot reuse");

  // Cold overlay readdir pagination must perform ZERO KV writes.
  const std::uint64_t writes_before = kv->stats().write_batches_committed;
  const handles::FileHandle ov_dir_fh{
      handles::from_platform_cluster_id(cluster_id), dir_exposed,
      dir_attr.inode_gen};
  auto p1 = dir::DirectoryIndex::readdir_overlay_or_canonical(
      *sm, ov_dir_fh, *auth->keyring(), std::nullopt, 2);
  expect(static_cast<bool>(p1) && p1.value().entries.size() == 2 &&
             p1.value().entries[0].name == "a" &&
             p1.value().entries[1].name == "m" &&
             p1.value().next_cookie.has_value(),
         "overlay readdir page 1 returns byte-sorted entries with cookie");
  if (p1 && p1.value().next_cookie) {
    auto p2 = dir::DirectoryIndex::readdir_overlay_or_canonical(
        *sm, ov_dir_fh, *auth->keyring(), *p1.value().next_cookie, 2);
    expect(static_cast<bool>(p2) && p2.value().entries.size() == 2 &&
               p2.value().entries[0].name == "z" &&
               p2.value().entries[1].name == std::string(1, '\xff') &&
               !p2.value().next_cookie.has_value(),
           "overlay readdir page 2 completes byte-sorted enumeration");

    auto bad_cookie = *p1.value().next_cookie;
    bad_cookie.authenticator[1] ^= 0x40U;
    auto bad_page = dir::DirectoryIndex::readdir_overlay_or_canonical(
        *sm, ov_dir_fh, *auth->keyring(), bad_cookie, 2);
    expect(!bad_page && bad_page.error() == ESTALE,
           "tampered overlay readdir cookie returns ESTALE");
  }
  expect(kv->stats().write_batches_committed == writes_before,
         "overlay readdir performs zero KV writes");

  // Slot reuse must immediately invalidate prior overlay handles with ESTALE.
  expect(static_cast<bool>(sm->retire_overlay(slot, 7)), "overlay retires");
  auto reused = sm->reuse_overlay_slot(slot, lower_dir.ino, 1, 5,
                                       core::OverlayResolverKind::native_direct_lt42,
                                       4, make_digest(0x22), 8);
  expect(static_cast<bool>(reused), "overlay slot reuses");
  auto after_reuse = auth->verify_v2(child_handle);
  expect(!after_reuse && after_reuse.error().sys_errno == ESTALE,
         "overlay handle minted before slot reuse fails with ESTALE");
}

void attributes_v2_virtual_xattrs_quotas_and_posix_acl() {
  auto kv = core::KvEngine9Cf::open_in_memory();
  const auto cluster_id = make_uuid(0x55);
  ports::AuthorityScope scope{cluster_id, make_uuid(0x56), make_digest(0x03), 1};
  auto sm = core::UnifiedMetadataStateMachine::open(kv, scope).value();

  auto file_rec =
      sm->create_node(1, "doc.txt", core::InodeKindV2::regular, 0644, 1000,
                      1000, 1)
          .value();

  // Unversioned inode: virtual version keys return ENODATA and are omitted from list_xattrs.
  expect(attrs::get_xattr(*sm, file_rec.ino, attrs::kVersionHeadXattr).error() ==
             ENODATA,
         "unversioned inode returns ENODATA for virtual version xattr");

  // Populate a VersionRecordV2 in cf_versions_hot, update InodeRecordV2 fields,
  // and install tags + a Wave-6 0x42 key in cf_version_refs.
  fmt::VersionRecordV2 vr{};
  vr.version = fmt::kVersionRecordV2Version;
  vr.origin_cluster_uuid = cluster_id;
  vr.ino = file_rec.ino;
  vr.inode_gen = file_rec.inode_gen;
  vr.data_gen = 2;
  vr.parent_vid = make_digest(0x12);
  vr.origin_vid = make_digest(0x34);
  vr.manifest_root = make_digest(0x56);
  vr.logical_bytes = 128;
  vr.content_digest = make_digest(0x78);
  vr.created_seq = 10;
  vr.created_ns = 1000000;
  vr.uid = 1000;
  vr.gid = 1000;
  vr.mode = 0644;
  auto head_vid = fmt::compute_version_id_v2(vr).value();
  auto vr_enc = fmt::encode_version_record_v2(vr).value();
  const auto policy_id = make_digest(0x9A);

  file_rec.head_version_id = head_vid;
  file_rec.history_chain_root = vr.parent_vid;
  file_rec.retention_policy_id = policy_id;
  file_rec.retained_version_count = 3;
  {
    core::KvWriteBatch wb;
    wb.put(core::CfId::cf_inodes,
           core::UnifiedMetadataStateMachine::inode_key(file_rec.ino),
           core::UnifiedMetadataStateMachine::encode_inode(file_rec));
    std::vector<std::byte> vid_key;
    for (std::uint8_t b : head_vid) vid_key.push_back(static_cast<std::byte>(b));
    std::vector<std::byte> vr_bytes;
    for (std::uint8_t b : vr_enc) vr_bytes.push_back(static_cast<std::byte>(b));
    wb.put(core::CfId::cf_versions_hot, vid_key, vr_bytes);

    wb.put(core::CfId::cf_version_refs,
           attrs::make_version_ref_tag_key(file_rec.ino, "v1.0"),
           vid_key);
    wb.put(core::CfId::cf_version_refs,
           attrs::make_version_ref_tag_key(file_rec.ino, "release"),
           vid_key);
    // Wave-6 key in 0x40..0x48 range must be skipped cleanly.
    core::KvBytes w6_key;
    core::kv_codec::append_u8(w6_key, 0x42);
    core::kv_codec::append_be64(w6_key, file_rec.ino);
    core::kv_codec::append_str(w6_key, "wave6-ignored");
    wb.put(core::CfId::cf_version_refs, w6_key, vid_key);
    expect(static_cast<bool>(kv->write_batch(wb, true)),
           "version record and refs persist");
  }

  auto g_head = attrs::get_xattr(*sm, file_rec.ino, attrs::kVersionHeadXattr);
  auto g_parent = attrs::get_xattr(*sm, file_rec.ino, attrs::kVersionParentXattr);
  auto g_origin = attrs::get_xattr(*sm, file_rec.ino, attrs::kVersionOriginXattr);
  auto g_count = attrs::get_xattr(*sm, file_rec.ino, attrs::kVersionCountXattr);
  auto g_policy = attrs::get_xattr(*sm, file_rec.ino, attrs::kVersionPolicyXattr);
  auto g_tags = attrs::get_xattr(*sm, file_rec.ino, attrs::kVersionTagsXattr);
  expect(g_head && bytes_to_str(g_head.value()) == hex_digest(head_vid) &&
             g_parent && bytes_to_str(g_parent.value()) == hex_digest(vr.parent_vid) &&
             g_origin && bytes_to_str(g_origin.value()) == hex_digest(vr.origin_vid) &&
             g_count && bytes_to_str(g_count.value()) == "3" &&
             g_policy && bytes_to_str(g_policy.value()) == hex_digest(policy_id) &&
             g_tags && bytes_to_str(g_tags.value()) == "release,v1.0",
         "all 6 virtual user.hfs.version.* xattrs resolve accurately");

  expect(attrs::get_xattr(*sm, file_rec.ino, "user.hfs.version.unknown").error() ==
             ENODATA,
         "unknown virtual version key fails with ENODATA");

  // Virtual keys are strictly read-only (EROFS on set/remove and v1 apply_change).
  expect(attrs::set_xattr(file_rec, attrs::kVersionHeadXattr,
                          str_to_bytes("forged")) == EROFS &&
             attrs::set_xattr(file_rec, "user.hfs.version.unknown",
                              str_to_bytes("x")) == EROFS &&
             attrs::remove_xattr(file_rec, attrs::kVersionCountXattr) == EROFS,
         "mutations to user.hfs.version.* reject with EROFS");
  {
    attrs::AttributeRecord v1_rec{
        {handles::ClusterId::tagged(1), 2, 1},
        attrs::InodeKind::regular,
        0644, 1000, 1000, 1, 0, 0, 1, 0, 1, 0, {}, std::nullopt, std::nullopt};
    attrs::AttributeChange v1_chg;
    v1_chg.xattrs.push_back(
        {"user.hfs.version.head", str_to_bytes("shadow")});
    auto v1_res = attrs::apply_change(v1_rec, v1_chg, 2);
    expect(!v1_res && v1_res.error() == EROFS,
           "v1 apply_change also rejects shadowing user.hfs.version.* with EROFS");
  }

  // Custom VersionMetadataReader hook.
  CustomVersionReader custom_vr;
  auto custom_count =
      attrs::get_xattr(*sm, file_rec.ino, attrs::kVersionCountXattr, &custom_vr);
  expect(custom_count && bytes_to_str(custom_count.value()) == "42",
         "VersionMetadataReader hook overrides default reader");

  // user.* limits, modes, permissions, and quotas.
  const cluster::CallerIdentity owner{1000, 1000, {}};
  const cluster::CallerIdentity stranger{2000, 2000, {}};
  expect(attrs::set_xattr(file_rec, "user.note", str_to_bytes("hello"),
                          attrs::XattrSetMode::create_only, &owner) == 0 &&
             attrs::set_xattr(file_rec, "user.note", str_to_bytes("dup"),
                              attrs::XattrSetMode::create_only, &owner) == EEXIST &&
             attrs::set_xattr(file_rec, "user.missing", str_to_bytes("x"),
                              attrs::XattrSetMode::replace_only, &owner) == ENODATA &&
             attrs::set_xattr(file_rec, "user.denied", str_to_bytes("x"),
                              attrs::XattrSetMode::create_or_replace, &stranger) == EACCES &&
             attrs::set_xattr(file_rec, "user." + std::string(255, 'a'),
                              str_to_bytes("x")) == EINVAL &&
             attrs::set_xattr(file_rec, "user.", str_to_bytes("x")) == EOPNOTSUPP &&
             attrs::set_xattr(file_rec, "user.big",
                              attrs::Bytes(attrs::kMaximumXattrValueBytes + 1)) == E2BIG,
         "user.* validation, modes, permissions, and ceilings enforce exact errnos");

  // 1024 entry limit -> 1025th fails with ENOSPC.
  core::InodeRecordV2 quota_inode = file_rec;
  quota_inode.xattrs.clear();
  for (std::size_t i = 0; i < attrs::kMaxXattrCountPerInode; ++i) {
    expect(attrs::set_xattr(quota_inode, "user.k" + std::to_string(i),
                            str_to_bytes("v")) == 0,
           "within 1024 xattr count limit succeeds");
  }
  expect(attrs::set_xattr(quota_inode, "user.overflow", str_to_bytes("v")) == ENOSPC,
         "1025th xattr returns ENOSPC");

  // 256 KiB total per-inode xattr byte limit -> ENOSPC.
  core::InodeRecordV2 byte_quota_inode = file_rec;
  byte_quota_inode.xattrs.clear();
  for (int i = 0; i < 4; ++i) {
    expect(attrs::set_xattr(byte_quota_inode, "user.blk" + std::to_string(i),
                            attrs::Bytes(64U * 1024U - 10U)) == 0,
           "64KiB chunk within 256KiB total succeeds");
  }
  expect(attrs::set_xattr(byte_quota_inode, "user.overbytes",
                          attrs::Bytes(1024U)) == ENOSPC,
         "exceeding 256KiB per-inode xattr bytes returns ENOSPC");

  // POSIX ACL v2 binary codec & symlink/directory rules.
  const attrs::AccessControlList acl{{{attrs::AclTag::user_object, std::nullopt, 7},
                                      {attrs::AclTag::named_user, 1001, 6},
                                      {attrs::AclTag::group_object, std::nullopt, 5},
                                      {attrs::AclTag::mask, std::nullopt, 6},
                                      {attrs::AclTag::other, std::nullopt, 4}}};
  auto acl_bin = attrs::encode_posix_acl_xattr(acl);
  expect(static_cast<bool>(acl_bin) &&
             acl_bin.value().size() == 4U + 5U * 8U,
         "Linux VFS v2 ACL encodes as 4-byte header + 8-byte entries");
  if (acl_bin) {
    auto acl_dec = attrs::decode_posix_acl_xattr(acl_bin.value());
    expect(acl_dec && acl_dec.value() == acl, "POSIX ACL binary round-trips");

    // Wrong version -> EOPNOTSUPP.
    auto bad_ver = acl_bin.value();
    bad_ver[0] = std::byte{1};
    expect(attrs::decode_posix_acl_xattr(bad_ver).error() == EOPNOTSUPP,
           "ACL version != 2 fails with EOPNOTSUPP");
    // Truncated -> EINVAL.
    expect(attrs::decode_posix_acl_xattr(
               std::span<const std::byte>(acl_bin.value()).first(6U))
               .error() == EINVAL,
           "truncated ACL binary fails with EINVAL");

    // Regular file accepts access ACL, rejects default ACL with ENOTDIR.
    expect(attrs::set_xattr(file_rec, attrs::kPosixAclAccessXattr,
                            acl_bin.value(), attrs::XattrSetMode::create_or_replace,
                            &owner) == 0 &&
               attrs::set_xattr(file_rec, attrs::kPosixAclDefaultXattr,
                                acl_bin.value(),
                                attrs::XattrSetMode::create_or_replace,
                                &owner) == ENOTDIR,
           "regular file accepts access ACL and rejects default ACL with ENOTDIR");

    // Directory accepts default ACL.
    core::InodeRecordV2 dir_rec = file_rec;
    dir_rec.kind = core::InodeKindV2::directory;
    expect(attrs::get_xattr(dir_rec, attrs::kPosixAclDefaultXattr).error() ==
               ENODATA &&
               attrs::set_xattr(dir_rec, attrs::kPosixAclDefaultXattr,
                                acl_bin.value()) == 0 &&
               attrs::get_xattr(dir_rec, attrs::kPosixAclDefaultXattr) &&
               attrs::remove_xattr(dir_rec, attrs::kPosixAclDefaultXattr) == 0,
           "directory supports system.posix_acl_default lifecycle");

    // Symlink rejects user.* with EPERM and posix_acl_access with EOPNOTSUPP.
    core::InodeRecordV2 sym_rec = file_rec;
    sym_rec.kind = core::InodeKindV2::symlink;
    expect(attrs::set_xattr(sym_rec, "user.sym", str_to_bytes("x")) == EPERM &&
               attrs::set_xattr(sym_rec, attrs::kPosixAclAccessXattr,
                                acl_bin.value()) == EOPNOTSUPP &&
               attrs::get_xattr(sym_rec, attrs::kPosixAclAccessXattr).error() ==
                   EOPNOTSUPP,
           "symlink rejects user.* (EPERM) and posix_acl_access (EOPNOTSUPP)");
  }

  // list_xattrs returns stored user.*, virtual user.hfs.version.*, and access ACL.
  auto listed = attrs::list_xattrs(file_rec, kv.get());
  expect(static_cast<bool>(listed), "list_xattrs succeeds");
  if (listed) {
    const auto& names = listed.value();
    auto has = [&](std::string_view n) {
      return std::find(names.begin(), names.end(), n) != names.end();
    };
    expect(has("user.note") && has(attrs::kPosixAclAccessXattr) &&
               has(attrs::kVersionHeadXattr) &&
               has(attrs::kVersionParentXattr) &&
               has(attrs::kVersionOriginXattr) &&
               has(attrs::kVersionCountXattr) &&
               has(attrs::kVersionPolicyXattr) &&
               has(attrs::kVersionTagsXattr) &&
               !has(attrs::kPosixAclDefaultXattr),
           "list_xattrs unifies stored user.*, active ACLs, and virtual version keys");
  }
}

attrs::Bytes make_raw_bytes(std::initializer_list<std::uint8_t> raw) {
  attrs::Bytes out;
  out.reserve(raw.size());
  for (std::uint8_t b : raw) out.push_back(static_cast<std::byte>(b));
  return out;
}

void attributes_v2_linux_vfs_acl_vectors_and_xattr_security() {
  // Minimal Linux VFS v2 binary vector (0x0001 / 0x0004 / 0x0020).
  const auto raw_min = make_raw_bytes({
      0x02, 0x00, 0x00, 0x00,
      0x01, 0x00, 0x07, 0x00, 0xff, 0xff, 0xff, 0xff,
      0x04, 0x00, 0x05, 0x00, 0xff, 0xff, 0xff, 0xff,
      0x20, 0x00, 0x05, 0x00, 0xff, 0xff, 0xff, 0xff,
  });
  auto dec_min = attrs::decode_posix_acl_xattr(raw_min);
  expect(dec_min && dec_min.value().entries.size() == 3U &&
             dec_min.value().entries[0].tag == attrs::AclTag::user_object &&
             dec_min.value().entries[1].tag == attrs::AclTag::group_object &&
             dec_min.value().entries[2].tag == attrs::AclTag::other,
         "raw minimal Linux VFS v2 ACL decodes 0x0001/0x0004/0x0020");
  if (dec_min) {
    auto reenc_min = attrs::encode_posix_acl_xattr(dec_min.value());
    expect(reenc_min && reenc_min.value() == raw_min,
           "encode_posix_acl_xattr emits exact minimal Linux VFS v2 wire bytes");
  }

  // Extended Linux VFS v2 vector covering all 6 bitmask tags (0x0001..0x0020).
  const auto raw_ext = make_raw_bytes({
      0x02, 0x00, 0x00, 0x00,
      0x01, 0x00, 0x07, 0x00, 0xff, 0xff, 0xff, 0xff,  // 0x0001 user_obj rwx
      0x02, 0x00, 0x06, 0x00, 0xe9, 0x03, 0x00, 0x00,  // 0x0002 named_user 1001 rw-
      0x04, 0x00, 0x05, 0x00, 0xff, 0xff, 0xff, 0xff,  // 0x0004 group_obj r-x
      0x08, 0x00, 0x04, 0x00, 0xd2, 0x07, 0x00, 0x00,  // 0x0008 named_group 2002 r--
      0x10, 0x00, 0x06, 0x00, 0xff, 0xff, 0xff, 0xff,  // 0x0010 mask rw-
      0x20, 0x00, 0x00, 0x00, 0xff, 0xff, 0xff, 0xff,  // 0x0020 other ---
  });
  auto dec_ext = attrs::decode_posix_acl_xattr(raw_ext);
  expect(dec_ext && dec_ext.value().entries.size() == 6U &&
             dec_ext.value().entries[1].tag == attrs::AclTag::named_user &&
             dec_ext.value().entries[1].qualifier == 1001U &&
             dec_ext.value().entries[3].tag == attrs::AclTag::named_group &&
             dec_ext.value().entries[3].qualifier == 2002U &&
             dec_ext.value().entries[4].tag == attrs::AclTag::mask,
         "raw extended Linux VFS v2 ACL decodes all 6 bitmask tags");
  if (dec_ext) {
    auto reenc_ext = attrs::encode_posix_acl_xattr(dec_ext.value());
    expect(reenc_ext && reenc_ext.value() == raw_ext,
           "encode_posix_acl_xattr emits exact 0x0001..0x0020 e_tag wire bytes");
  }

  // Sequential legacy wire tags {3, 5, 6} must fail with EINVAL.
  for (std::uint8_t bad_tag : {std::uint8_t{3}, std::uint8_t{5}, std::uint8_t{6}}) {
    auto bad_vec = raw_min;
    bad_vec[12] = static_cast<std::byte>(bad_tag);
    auto bad_dec = attrs::decode_posix_acl_xattr(bad_vec);
    expect(!bad_dec && bad_dec.error() == EINVAL,
           "sequential legacy ACL wire tag fails decode with EINVAL");
  }

  // ACL_USER write grant on mode=0600 + unauthorized create_only/replace_only EACCES.
  core::InodeRecordV2 acl_file{};
  acl_file.ino = 77;
  acl_file.inode_gen = 1;
  acl_file.kind = core::InodeKindV2::regular;
  acl_file.mode = 0600;
  acl_file.uid = 1000;
  acl_file.gid = 1000;
  const cluster::CallerIdentity owner{1000, 1000, {}};
  const cluster::CallerIdentity acl_user{1001, 1001, {}};
  const cluster::CallerIdentity stranger{3000, 3000, {}};
  expect(attrs::set_xattr(acl_file, attrs::kPosixAclAccessXattr, raw_ext,
                          attrs::XattrSetMode::create_or_replace, &owner) == 0,
         "owner installs raw Linux VFS v2 extended ACL");
  expect(attrs::set_xattr(acl_file, "user.acl_secret", str_to_bytes("ok"),
                          attrs::XattrSetMode::create_only, &acl_user) == 0,
         "load_access_entries grants ACL_USER write access on mode=0600");
  expect(attrs::set_xattr(acl_file, "user.acl_secret", str_to_bytes("x"),
                          attrs::XattrSetMode::create_only, &stranger) == EACCES,
         "unauthorized create_only on existing key returns EACCES (no oracle)");
  expect(attrs::set_xattr(acl_file, "user.absent_key", str_to_bytes("x"),
                          attrs::XattrSetMode::replace_only, &stranger) == EACCES,
         "unauthorized replace_only on absent key returns EACCES (no oracle)");

  // kInvalidUnixId must be rejected on ACL set/remove even if inode.uid == kInvalidUnixId.
  core::InodeRecordV2 bad_uid_inode = acl_file;
  bad_uid_inode.uid = cluster::kInvalidUnixId;
  const cluster::CallerIdentity invalid_caller{cluster::kInvalidUnixId, 1000, {}};
  expect(attrs::set_xattr(bad_uid_inode, attrs::kPosixAclAccessXattr, raw_min,
                          attrs::XattrSetMode::create_or_replace, &invalid_caller) == EPERM &&
             attrs::remove_xattr(bad_uid_inode, attrs::kPosixAclAccessXattr,
                                 &invalid_caller) == EPERM,
         "kInvalidUnixId caller rejected with EPERM on system.posix_acl_*");

  // 33-byte key with 32 leading zeros must be rejected by HandleAuthority & DirectoryIndex.
  std::array<std::uint8_t, 33> zero_prefix_key{};
  zero_prefix_key[32] = 0x42U;
  auto kv = core::KvEngine9Cf::open_in_memory();
  const auto cid = make_uuid(0x61);
  auto sm = core::UnifiedMetadataStateMachine::open(
                kv, ports::AuthorityScope{cid, make_uuid(0x62), make_digest(0x04), 1})
                .value();
  expect(!handles::HandleAuthority::open_or_bootstrap(sm, cid, zero_prefix_key),
         "HandleAuthority::open_or_bootstrap rejects all-zero 32B key prefix");
  auto valid_auth = handles::HandleAuthority::open_or_bootstrap(sm, cid).value();
  expect(!valid_auth->rotate_handle_key(2ULL, zero_prefix_key),
         "HandleAuthority::rotate_handle_key rejects all-zero 32B key prefix");
  auto mem_store = std::make_shared<core::MemoryStorage>();
  const handles::FileHandle root_fh{handles::from_platform_cluster_id(cid), 1, 1};
  auto dir_idx = dir::DirectoryIndex::open(root_fh, mem_store).value();
  std::array<std::byte, 33> zero_prefix_bytes{};
  zero_prefix_bytes[32] = std::byte{0x42};
  expect(dir_idx->rotate_handle_key(2ULL, zero_prefix_bytes) == EINVAL,
         "DirectoryIndex::rotate_handle_key rejects all-zero 32B key prefix");
}

void attributes_v2_overlay_version_k3_and_refs() {
  auto kv = core::KvEngine9Cf::open_in_memory();
  const auto cid = make_uuid(0x71);
  ports::AuthorityScope scope{cid, make_uuid(0x72), make_digest(0x05), 1};
  auto sm = core::UnifiedMetadataStateMachine::open(kv, scope).value();
  FixedSnapshotResolver resolver;
  sm->set_snapshot_resolver(&resolver);

  auto lower_dir = sm->create_node(1, "ovroot", core::InodeKindV2::directory,
                                   0755, 0, 0, 1).value();
  auto lower_file = sm->create_node(lower_dir.ino, "ver.txt",
                                    core::InodeKindV2::regular, 0644, 0, 0, 2).value();
  auto foreign_file = sm->create_node(lower_dir.ino, "other.txt",
                                      core::InodeKindV2::regular, 0644, 0, 0, 3).value();

  fmt::VersionRecordV2 vr1{};
  vr1.version = fmt::kVersionRecordV2Version;
  vr1.origin_cluster_uuid = cid;
  vr1.ino = lower_file.ino;
  vr1.inode_gen = lower_file.inode_gen;
  vr1.data_gen = 1;
  vr1.parent_vid = make_digest(0x21);
  vr1.origin_vid = make_digest(0x31);
  vr1.manifest_root = make_digest(0x41);
  vr1.logical_bytes = 64;
  vr1.content_digest = make_digest(0x51);
  vr1.created_seq = 4;
  vr1.created_ns = 1000;
  vr1.uid = 0;
  vr1.gid = 0;
  vr1.mode = 0644;
  const auto head_vid1 = fmt::compute_version_id_v2(vr1).value();
  const auto vr1_enc = fmt::encode_version_record_v2(vr1).value();
  const auto policy_id = make_digest(0x61);

  lower_file.head_version_id = head_vid1;
  lower_file.history_chain_root = vr1.parent_vid;
  lower_file.retention_policy_id = policy_id;
  lower_file.retained_version_count = 2;

  auto put_k3_and_tag = [&](ports::InodeId ino, const ports::Digest256& vid,
                            const std::vector<std::uint8_t>& enc,
                            std::string_view tag_name) {
    core::KvWriteBatch wb;
    core::KvBytes k3;
    core::kv_codec::append_u8(k3, 0x01);
    core::kv_codec::append_be64(k3, ino);
    for (std::uint8_t b : vid) k3.push_back(static_cast<std::byte>(b));
    core::KvBytes vr_bytes;
    for (std::uint8_t b : enc) vr_bytes.push_back(static_cast<std::byte>(b));
    wb.put(core::CfId::cf_versions_hot, k3, vr_bytes);
    core::KvBytes vid_val;
    for (std::uint8_t b : vid) vid_val.push_back(static_cast<std::byte>(b));
    wb.put(core::CfId::cf_version_refs,
           attrs::make_version_ref_tag_key(ino, tag_name), vid_val);
    expect(static_cast<bool>(kv->write_batch(wb, true)), "k3 and ref persist");
  };

  {
    core::KvWriteBatch wb;
    wb.put(core::CfId::cf_inodes,
           core::UnifiedMetadataStateMachine::inode_key(lower_file.ino),
           core::UnifiedMetadataStateMachine::encode_inode(lower_file));
    core::KvBytes w6_key;
    core::kv_codec::append_u8(w6_key, 0x43);
    core::kv_codec::append_be64(w6_key, lower_file.ino);
    core::kv_codec::append_str(w6_key, "w6-skip");
    wb.put(core::CfId::cf_version_refs, w6_key, make_raw_bytes({0x01}));
    wb.put(core::CfId::cf_version_refs,
           attrs::make_version_ref_tag_key(foreign_file.ino, "foreign-tag"),
           make_raw_bytes({0x02}));
    expect(static_cast<bool>(kv->write_batch(wb, true)),
           "lower inode and auxiliary refs persist");
  }
  put_k3_and_tag(lower_file.ino, head_vid1, vr1_enc, "v1.0-ov");

  auto ov = sm->create_overlay(lower_dir.ino, 1, 3,
                               core::OverlayResolverKind::native_direct_lt42, 2,
                               make_digest(0x71), 5).value();
  const auto ov_file =
      cluster::encode_overlay_exposed_inode(ov.slot_id, lower_file.ino).value();

  // Pre-copy-up: resolves k3 & cf_version_refs from canonical lower_identity.
  auto pre_parent = attrs::get_xattr(*sm, ov_file, attrs::kVersionParentXattr);
  auto pre_origin = attrs::get_xattr(*sm, ov_file, attrs::kVersionOriginXattr);
  auto pre_tags = attrs::get_xattr(*sm, ov_file, attrs::kVersionTagsXattr);
  auto pre_list = attrs::list_xattrs(*sm, ov_file);
  expect(pre_parent && bytes_to_str(pre_parent.value()) == hex_digest(vr1.parent_vid) &&
             pre_origin && bytes_to_str(pre_origin.value()) == hex_digest(vr1.origin_vid) &&
             pre_tags && bytes_to_str(pre_tags.value()) == "v1.0-ov" &&
             pre_list &&
             std::find(pre_list.value().begin(), pre_list.value().end(),
                       attrs::kVersionTagsXattr) != pre_list.value().end(),
         "pre-copy-up overlay inode serves k3 parent/origin and lower tags");

  // Post-copy-up before backing version write: falls back to lower_identity.
  auto cu = sm->copy_up_overlay_entry(ov_file, 6);
  expect(static_cast<bool>(cu), "overlay copy-up succeeds");
  if (!cu) return;
  auto post_parent = attrs::get_xattr(*sm, ov_file, attrs::kVersionParentXattr);
  auto post_tags = attrs::get_xattr(*sm, ov_file, attrs::kVersionTagsXattr);
  expect(post_parent && bytes_to_str(post_parent.value()) == hex_digest(vr1.parent_vid) &&
             post_tags && bytes_to_str(post_tags.value()) == "v1.0-ov",
         "post-copy-up overlay inode preserves lower k3/tags before new backing version");

  // Post-copy-up after new version written under backing_ino.
  fmt::VersionRecordV2 vr2 = vr1;
  vr2.ino = cu.value().backing_ino;
  vr2.inode_gen = cu.value().backing_gen;
  vr2.parent_vid = head_vid1;
  vr2.data_gen = 2;
  vr2.created_seq = 7;
  const auto head_vid2 = fmt::compute_version_id_v2(vr2).value();
  const auto vr2_enc = fmt::encode_version_record_v2(vr2).value();
  auto backing_rec =
      sm->read_inode(cu.value().backing_ino).value();
  backing_rec.head_version_id = head_vid2;
  backing_rec.retained_version_count = 3;
  {
    core::KvWriteBatch wb;
    wb.put(core::CfId::cf_inodes,
           core::UnifiedMetadataStateMachine::inode_key(backing_rec.ino),
           core::UnifiedMetadataStateMachine::encode_inode(backing_rec));
    expect(static_cast<bool>(kv->write_batch(wb, true)), "backing inode updates");
  }
  put_k3_and_tag(cu.value().backing_ino, head_vid2, vr2_enc, "v2.0-backed");
  auto backed_head = attrs::get_xattr(*sm, ov_file, attrs::kVersionHeadXattr);
  auto backed_parent = attrs::get_xattr(*sm, ov_file, attrs::kVersionParentXattr);
  auto backed_tags = attrs::get_xattr(*sm, ov_file, attrs::kVersionTagsXattr);
  expect(backed_head && bytes_to_str(backed_head.value()) == hex_digest(head_vid2) &&
             backed_parent && bytes_to_str(backed_parent.value()) == hex_digest(head_vid1) &&
             backed_tags && bytes_to_str(backed_tags.value()) == "v2.0-backed",
         "post-copy-up overlay inode resolves backing_ino k3 and tags");
}

}  // namespace

int main() {
  handles_v2_72b_hkdf_and_hfsc25_rotation();
  handles_v2_overlay_slot_reuse_and_overlay_readdir();
  attributes_v2_virtual_xattrs_quotas_and_posix_acl();
  attributes_v2_linux_vfs_acl_vectors_and_xattr_security();
  attributes_v2_overlay_version_k3_and_refs();
  if (failures != 0) {
    std::cerr << failures << " VER-008 v2 contract assertion(s) failed\n";
    return 1;
  }
  std::cout << "VER-008 v2 contract passed\n";
  return 0;
}
