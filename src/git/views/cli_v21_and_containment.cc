#include <harnessfs/git/views/cli_v21_and_containment.hpp>

#include <harnessfs/platform/crypto/blake3.hpp>

#include <dirent.h>
#include <fcntl.h>
#include <sys/stat.h>
#include <unistd.h>

#if defined(__linux__)
#include <sys/syscall.h>
#if defined(SYS_openat2)
#include <linux/openat2.h>
#endif
#endif

#include <algorithm>
#include <array>
#include <cctype>
#include <cerrno>
#include <cstdio>
#include <cstring>
#include <sstream>

namespace harnessfs::git::views {
namespace {

struct UniqueFd {
  int fd{-1};
  UniqueFd() = default;
  explicit UniqueFd(int f) noexcept : fd(f) {}
  ~UniqueFd() { reset(); }
  UniqueFd(const UniqueFd&) = delete;
  UniqueFd& operator=(const UniqueFd&) = delete;
  UniqueFd(UniqueFd&& o) noexcept : fd(o.fd) { o.fd = -1; }
  UniqueFd& operator=(UniqueFd&& o) noexcept {
    if (this != &o) {
      reset();
      fd = o.fd;
      o.fd = -1;
    }
    return *this;
  }
  void reset(int next = -1) noexcept {
    if (fd >= 0) ::close(fd);
    fd = next;
  }
  [[nodiscard]] bool valid() const noexcept { return fd >= 0; }
};

struct UniqueDir {
  DIR* d{nullptr};
  explicit UniqueDir(DIR* ptr) noexcept : d(ptr) {}
  ~UniqueDir() {
    if (d != nullptr) ::closedir(d);
  }
  UniqueDir(const UniqueDir&) = delete;
  UniqueDir& operator=(const UniqueDir&) = delete;
};

// Strips HFS+ ignorable Unicode formatting codepoints (U+200C..200F, U+206A..206F,
// U+FEFF, U+00AD) so hidden-character `.git` aliases cannot bypass detection.
[[nodiscard]] std::string strip_ignorable_unicode_and_lower(
    std::span<const Byte> raw) {
  std::string out;
  out.reserve(raw.size());
  std::size_t i = 0U;
  while (i < raw.size()) {
    // 2-byte UTF-8 U+00AD: C2 AD
    if (i + 1U < raw.size() && raw[i] == 0xC2U && raw[i + 1U] == 0xADU) {
      i += 2U;
      continue;
    }
    // 3-byte UTF-8 U+200C..U+200F: E2 80 8C..8F
    if (i + 2U < raw.size() && raw[i] == 0xE2U && raw[i + 1U] == 0x80U &&
        raw[i + 2U] >= 0x8CU && raw[i + 2U] <= 0x8FU) {
      i += 3U;
      continue;
    }
    // 3-byte UTF-8 U+206A..U+206F: E2 81 AA..AF
    if (i + 2U < raw.size() && raw[i] == 0xE2U && raw[i + 1U] == 0x81U &&
        raw[i + 2U] >= 0xAAU && raw[i + 2U] <= 0xAFU) {
      i += 3U;
      continue;
    }
    // 3-byte UTF-8 U+FEFF: EF BB BF
    if (i + 2U < raw.size() && raw[i] == 0xEFU && raw[i + 1U] == 0xBBU &&
        raw[i + 2U] == 0xBFU) {
      i += 3U;
      continue;
    }
    const unsigned char c = raw[i++];
    out.push_back(static_cast<char>(std::tolower(c)));
  }
  while (!out.empty() && (out.back() == '.' || out.back() == ' ')) {
    out.pop_back();
  }
  return out;
}

[[nodiscard]] bool is_windows_git_shortname(std::string_view lowered) noexcept {
  // Matches `git~<digits>` or `gi~<digits>` (NTFS/VFAT 8.3 aliases for `.git`).
  const std::size_t tilde = lowered.find('~');
  if (tilde == std::string_view::npos || tilde + 1U >= lowered.size()) {
    return false;
  }
  const std::string_view pfx = lowered.substr(0U, tilde);
  if (pfx != "git" && pfx != "gi") return false;
  const std::string_view suffix = lowered.substr(tilde + 1U);
  for (const unsigned char ch : suffix) {
    if (ch < '0' || ch > '9') return false;
  }
  return true;
}

[[nodiscard]] int open_contained_segment(int dir_fd, const char* seg,
                                         int flags, mode_t mode,
                                         bool& used_openat2) noexcept {
#if defined(__linux__) && defined(SYS_openat2)
  struct open_how how{};
  how.flags = static_cast<std::uint64_t>(flags | O_NOFOLLOW | O_CLOEXEC);
  how.mode = (flags & O_CREAT) != 0 ? static_cast<std::uint64_t>(mode) : 0ULL;
  how.resolve = RESOLVE_BENEATH | RESOLVE_NO_SYMLINKS | RESOLVE_NO_MAGICLINKS;
  const long rc = ::syscall(SYS_openat2, dir_fd, seg, &how, sizeof(how));
  if (rc >= 0 || errno != ENOSYS) {
    used_openat2 = true;
    return static_cast<int>(rc);
  }
#endif
  used_openat2 = false;
  return ::openat(dir_fd, seg, flags | O_NOFOLLOW | O_CLOEXEC, mode);
}

[[nodiscard]] bool is_symlink_at(int dir_fd, const char* name) noexcept {
  struct stat st{};
  if (::fstatat(dir_fd, name, &st, AT_SYMLINK_NOFOLLOW) != 0) return false;
  return S_ISLNK(st.st_mode);
}

[[nodiscard]] bool write_all_fd(int fd, std::span<const Byte> data) noexcept {
  std::size_t off = 0U;
  while (off < data.size()) {
    const ssize_t w = ::write(fd, data.data() + off, data.size() - off);
    if (w < 0) {
      if (errno == EINTR) continue;
      return false;
    }
    off += static_cast<std::size_t>(w);
  }
  return true;
}

[[nodiscard]] ViewsError export_dir_recursive(
    const tree::HfdtTreeStore& tree_store, const Digest256& dir_id,
    const BlobPayloadLookupFn& read_blob, int dir_fd,
    SymlinkExportMode symlink_mode, TreeExportReport& report,
    std::uint32_t depth) {
  if (depth > 128U) {
    return {ViewsErrc::unsafe_path_rejected, ELOOP,
            "directory nesting depth exceeded containment bound"};
  }
  const auto entries_res = tree_store.list_entries(dir_id);
  if (!entries_res) {
    return {ViewsErrc::format_invalid, EINVAL, "failed to list HFDT directory"};
  }

  for (const auto& ev : entries_res.value()) {
    if (is_forbidden_git_or_hfs_segment(ev.name)) {
      return {ViewsErrc::git_dir_injection_rejected, EPERM,
              "rejected forbidden .git/.hfs or alias entry during export"};
    }
    const std::string seg(reinterpret_cast<const char*>(ev.name.data()),
                          ev.name.size());

    if (ev.entry_kind == format::w6::HfdtEntryKind::dir) {
      if (is_symlink_at(dir_fd, seg.c_str())) {
        return {ViewsErrc::symlink_traversal_escape, ELOOP,
                "pre-existing symlink trap detected at directory target"};
      }
      if (::mkdirat(dir_fd, seg.c_str(), 0755) != 0 && errno != EEXIST) {
        return {ViewsErrc::io_error, errno, "mkdirat failed during export"};
      }
      if (is_symlink_at(dir_fd, seg.c_str())) {
        return {ViewsErrc::symlink_traversal_escape, ELOOP,
                "symlink trap detected after mkdirat"};
      }
      bool used_oa2 = false;
      UniqueFd child_fd(open_contained_segment(
          dir_fd, seg.c_str(), O_RDONLY | O_DIRECTORY, 0, used_oa2));
      report.used_openat2_syscall = report.used_openat2_syscall || used_oa2;
      if (!child_fd.valid()) {
        const int err = errno;
        if (err == ELOOP || err == ENOTDIR || err == EMLINK || err == EXDEV) {
          return {ViewsErrc::symlink_traversal_escape, err,
                  "symlink directory traversal blocked by openat/O_NOFOLLOW"};
        }
        return {ViewsErrc::io_error, err, "openat child directory failed"};
      }
      struct stat st{};
      if (::fstat(child_fd.fd, &st) != 0 || !S_ISDIR(st.st_mode)) {
        return {ViewsErrc::symlink_traversal_escape, ENOTDIR,
                "opened child descriptor is not a real directory"};
      }
      ++report.directories_created;
      const auto sub_err = export_dir_recursive(
          tree_store, ev.target_digest, read_blob, child_fd.fd, symlink_mode,
          report, depth + 1U);
      if (!sub_err.ok()) return sub_err;
      continue;
    }

    if (ev.entry_kind == format::w6::HfdtEntryKind::gitlink) {
      ++report.gitlinks_skipped;
      continue;
    }

    const auto payload_opt = read_blob(ev.target_digest);
    if (!payload_opt.has_value()) {
      return {ViewsErrc::not_found, ENOENT,
              "missing BlobCID payload during contained export"};
    }
    const Bytes& payload = *payload_opt;

    if (ev.entry_kind == format::w6::HfdtEntryKind::symlink) {
      if (is_symlink_at(dir_fd, seg.c_str())) {
        return {ViewsErrc::symlink_traversal_escape, EEXIST,
                "refusing overwrite of pre-existing symlink during export"};
      }
      if (symlink_mode == SymlinkExportMode::create_unfollowed_symlink) {
        if (payload.empty() ||
            std::find(payload.begin(), payload.end(), Byte{0}) !=
                payload.end()) {
          return {ViewsErrc::unsafe_path_rejected, EINVAL,
                  "invalid NUL or empty symlink target bytes"};
        }
        const std::string target_str(
            reinterpret_cast<const char*>(payload.data()), payload.size());
        if (::symlinkat(target_str.c_str(), dir_fd, seg.c_str()) != 0) {
          return {ViewsErrc::io_error, errno, "symlinkat failed during export"};
        }
      } else {
        bool used_oa2 = false;
        UniqueFd out_fd(open_contained_segment(
            dir_fd, seg.c_str(), O_WRONLY | O_CREAT | O_EXCL, 0644, used_oa2));
        report.used_openat2_syscall = report.used_openat2_syscall || used_oa2;
        if (!out_fd.valid()) {
          const int err = errno;
          return {err == ELOOP ? ViewsErrc::symlink_traversal_escape
                               : ViewsErrc::io_error,
                  err, "failed to create inert symlink byte file"};
        }
        if (!write_all_fd(out_fd.fd, payload)) {
          return {ViewsErrc::io_error, errno,
                  "failed writing inert symlink target bytes"};
        }
      }
      ++report.symlinks_exported;
      report.total_bytes_written += payload.size();
      continue;
    }

    // Regular file entry
    if (is_symlink_at(dir_fd, seg.c_str())) {
      return {ViewsErrc::symlink_traversal_escape, ELOOP,
              "pre-existing symlink trap at regular file target"};
    }
    const mode_t fmode = (ev.executable != 0U) ? 0755 : 0644;
    bool used_oa2 = false;
    UniqueFd file_fd(open_contained_segment(
        dir_fd, seg.c_str(), O_WRONLY | O_CREAT | O_EXCL, fmode, used_oa2));
    report.used_openat2_syscall = report.used_openat2_syscall || used_oa2;
    if (!file_fd.valid()) {
      const int err = errno;
      if (err == ELOOP || err == EMLINK || err == EXDEV) {
        return {ViewsErrc::symlink_traversal_escape, err,
                "symlink trap blocked on regular file export"};
      }
      return {ViewsErrc::io_error, err, "openat file create failed"};
    }
    struct stat fst{};
    if (::fstat(file_fd.fd, &fst) != 0 || !S_ISREG(fst.st_mode)) {
      return {ViewsErrc::non_regular_file_rejected, EPERM,
              "exported file descriptor is not a regular file"};
    }
    if (!write_all_fd(file_fd.fd, payload)) {
      return {ViewsErrc::io_error, errno, "write failed during file export"};
    }
    ++report.files_exported;
    report.total_bytes_written += payload.size();
  }
  return {};
}

[[nodiscard]] ViewsError collect_artifacts_recursive(
    int dir_fd, const Bytes& rel_prefix, std::size_t max_file_bytes,
    bool allow_inert_leaf_symlinks, std::uint32_t depth,
    ArtifactCollectionReport& out) {
  if (depth > 128U) {
    return {ViewsErrc::unsafe_path_rejected, ELOOP,
            "artifact collection directory depth exceeded"};
  }
  const int dup_fd = ::dup(dir_fd);
  if (dup_fd < 0) {
    return {ViewsErrc::io_error, errno, "dup(dir_fd) failed"};
  }
  DIR* raw_dir = ::fdopendir(dup_fd);
  if (raw_dir == nullptr) {
    ::close(dup_fd);
    return {ViewsErrc::io_error, errno, "fdopendir failed"};
  }
  UniqueDir dir_guard(raw_dir);

  std::vector<std::string> names;
  for (;;) {
    errno = 0;
    struct dirent* ent = ::readdir(raw_dir);
    if (ent == nullptr) {
      if (errno != 0) {
        return {ViewsErrc::io_error, errno, "readdir failed"};
      }
      break;
    }
    const std::string_view n(ent->d_name);
    if (n == "." || n == "..") continue;
    names.emplace_back(n);
  }
  std::sort(names.begin(), names.end());

  for (const auto& name : names) {
    const std::span<const Byte> name_bytes(
        reinterpret_cast<const Byte*>(name.data()), name.size());
    if (is_forbidden_git_or_hfs_segment(name_bytes)) {
      return {ViewsErrc::git_dir_injection_rejected, EPERM,
              "artifact collection rejected forbidden .git/.hfs or alias path"};
    }

    Bytes child_rel = rel_prefix;
    if (!child_rel.empty()) child_rel.push_back(Byte{'/'});
    child_rel.insert(child_rel.end(), name_bytes.begin(), name_bytes.end());

    struct stat lst{};
    if (::fstatat(dir_fd, name.c_str(), &lst, AT_SYMLINK_NOFOLLOW) != 0) {
      return {ViewsErrc::io_error, errno, "fstatat failed during collection"};
    }

    if (S_ISLNK(lst.st_mode)) {
      if (!allow_inert_leaf_symlinks) {
        return {ViewsErrc::symlink_traversal_escape, ELOOP,
                "symlink rejected during strict CI artifact collection"};
      }
      std::array<char, 4096> link_buf{};
      const ssize_t n =
          ::readlinkat(dir_fd, name.c_str(), link_buf.data(), link_buf.size());
      if (n <= 0 || static_cast<std::size_t>(n) >= link_buf.size()) {
        return {ViewsErrc::unsafe_path_rejected, EINVAL,
                "readlinkat failed or symlink target exceeded 4095 B"};
      }
      Bytes target_bytes(
          reinterpret_cast<const Byte*>(link_buf.data()),
          reinterpret_cast<const Byte*>(link_buf.data()) +
              static_cast<std::size_t>(n));
      tree::LogicalExtentSlice slice{0ULL, target_bytes.size(),
                                     tree::LogicalExtentKind::data,
                                     target_bytes};
      const auto cid = tree::compute_blob_cid_from_extents(
          target_bytes.size(), std::span<const tree::LogicalExtentSlice>(&slice, 1U));
      if (!cid) {
        return {ViewsErrc::format_invalid, EINVAL,
                "failed computing symlink BlobCID"};
      }
      out.items.push_back({child_rel, format::w6::HfdtEntryKind::symlink, 0U,
                           cid.value().blob_cid, std::move(target_bytes)});
      out.manifest.entries.push_back(
          {child_rel, cid.value().blob_cid, static_cast<std::uint64_t>(n),
           0U});
      continue;
    }

    if (S_ISDIR(lst.st_mode)) {
      bool used_oa2 = false;
      UniqueFd sub_fd(open_contained_segment(
          dir_fd, name.c_str(), O_RDONLY | O_DIRECTORY, 0, used_oa2));
      out.used_openat2_syscall = out.used_openat2_syscall || used_oa2;
      if (!sub_fd.valid()) {
        const int err = errno;
        if (err == ELOOP || err == ENOTDIR || err == EMLINK || err == EXDEV) {
          return {ViewsErrc::symlink_traversal_escape, err,
                  "symlink directory race blocked during artifact collection"};
        }
        return {ViewsErrc::io_error, err, "openat subdirectory failed"};
      }
      struct stat dst{};
      if (::fstat(sub_fd.fd, &dst) != 0 || !S_ISDIR(dst.st_mode) ||
          dst.st_dev != lst.st_dev || dst.st_ino != lst.st_ino) {
        return {ViewsErrc::symlink_traversal_escape, ELOOP,
                "TOCTOU directory identity mismatch during artifact collection"};
      }
      const auto sub_err = collect_artifacts_recursive(
          sub_fd.fd, child_rel, max_file_bytes, allow_inert_leaf_symlinks,
          depth + 1U, out);
      if (!sub_err.ok()) return sub_err;
      continue;
    }

    if (!S_ISREG(lst.st_mode)) {
      return {ViewsErrc::non_regular_file_rejected, EPERM,
              "non-regular file (FIFO/device/socket) rejected"};
    }

    bool used_oa2 = false;
    UniqueFd file_fd(
        open_contained_segment(dir_fd, name.c_str(), O_RDONLY, 0, used_oa2));
    out.used_openat2_syscall = out.used_openat2_syscall || used_oa2;
    if (!file_fd.valid()) {
      const int err = errno;
      if (err == ELOOP || err == EMLINK || err == EXDEV) {
        return {ViewsErrc::symlink_traversal_escape, err,
                "symlink race blocked on artifact file open"};
      }
      return {ViewsErrc::io_error, err, "openat artifact file failed"};
    }
    struct stat fst{};
    if (::fstat(file_fd.fd, &fst) != 0 || !S_ISREG(fst.st_mode)) {
      return {ViewsErrc::non_regular_file_rejected, EPERM,
              "opened artifact fd is not a regular file"};
    }
    if (static_cast<std::uint64_t>(fst.st_size) > max_file_bytes) {
      return {ViewsErrc::invalid_argument, EFBIG,
              "artifact file exceeds max_file_bytes cap"};
    }

    Bytes content;
    content.reserve(static_cast<std::size_t>(fst.st_size));
    std::array<Byte, 16384> buf{};
    for (;;) {
      const ssize_t r = ::read(file_fd.fd, buf.data(), buf.size());
      if (r < 0) {
        if (errno == EINTR) continue;
        return {ViewsErrc::io_error, errno, "read artifact file failed"};
      }
      if (r == 0) break;
      if (content.size() + static_cast<std::size_t>(r) > max_file_bytes) {
        return {ViewsErrc::invalid_argument, EFBIG,
                "artifact file grew past max_file_bytes cap"};
      }
      content.insert(content.end(), buf.data(),
                     buf.data() + static_cast<std::size_t>(r));
    }

    tree::LogicalExtentSlice slice{0ULL, content.size(),
                                   tree::LogicalExtentKind::data, content};
    const auto cid = tree::compute_blob_cid_from_extents(
        content.size(),
        content.empty() ? std::span<const tree::LogicalExtentSlice>{}
                        : std::span<const tree::LogicalExtentSlice>(&slice, 1U));
    if (!cid) {
      return {ViewsErrc::format_invalid, EINVAL,
              "failed computing artifact BlobCID"};
    }
    const std::uint8_t exec_bit = ((fst.st_mode & 0111U) != 0U) ? 1U : 0U;
    const std::uint64_t sz = content.size();
    out.items.push_back({child_rel, format::w6::HfdtEntryKind::file, exec_bit,
                         cid.value().blob_cid, std::move(content)});
    out.manifest.entries.push_back({child_rel, cid.value().blob_cid, sz, exec_bit});
  }
  return {};
}

[[nodiscard]] ViewsResult<Bytes> materialize_logical_bytes_from_extents(
    std::uint64_t logical_bytes,
    std::span<const tree::LogicalExtentSlice> extents) {
  if (const auto err =
          tree::validate_logical_extent_layout(logical_bytes, extents);
      err.code != format::FormatErrc::none) {
    return ViewsResult<Bytes>::failure(ViewsErrc::format_invalid,
                                       "invalid logical extent layout");
  }
  Bytes out(static_cast<std::size_t>(logical_bytes), Byte{0});
  for (const auto& s : extents) {
    if (s.kind == tree::LogicalExtentKind::data) {
      std::copy(s.bytes.begin(), s.bytes.end(),
                out.begin() + static_cast<std::ptrdiff_t>(s.logical_offset));
    }
  }
  return ViewsResult<Bytes>::success(std::move(out));
}

[[nodiscard]] ViewsResult<LogicalIdentitySnapshotV21>
evaluate_physical_encoding_identity(
    const Uuid& repository_id, const format::VersionRecordV2& version_record,
    const format::w6::CommitRecordV21& base_commit_template,
    std::span<const Byte> file_repo_path,
    const PhysicalObjectEncodingV22& enc) {
  if (const auto gerr = format::w6::validate_hfpr_v22(enc.geometry);
      gerr.code != format::FormatErrc::none) {
    return ViewsResult<LogicalIdentitySnapshotV21>::failure(
        ViewsErrc::physical_transition_invalid, "invalid HFPR geometry");
  }
  if (const auto xerr =
          format::w6::validate_hfpx_against_geometry(enc.hfpx_layout,
                                                     enc.geometry);
      xerr.code != format::FormatErrc::none) {
    return ViewsResult<LogicalIdentitySnapshotV21>::failure(
        ViewsErrc::physical_transition_invalid,
        "HFPX layout invalid against HFPR geometry");
  }
  const auto ldig_res = format::w6::compute_hfpx_layout_digest(enc.hfpx_layout);
  if (!ldig_res || ldig_res.value() != enc.hfpx_layout_digest) {
    return ViewsResult<LogicalIdentitySnapshotV21>::failure(
        ViewsErrc::physical_transition_invalid,
        "HFPX layout_digest mismatch");
  }
  if (enc.hfpx_layout.container_kind ==
      format::w6::HfpxContainerKind::packed_container_hfpc) {
    if (!enc.packed_container.has_value()) {
      return ViewsResult<LogicalIdentitySnapshotV21>::failure(
          ViewsErrc::physical_transition_invalid,
          "HFPC packed container missing descriptor");
    }
    const auto pkr =
        format::w6::compute_hfpx_packed_index_root(enc.packed_container->entries, enc.packed_container->stripe_capacity_bytes);
    if (!pkr || pkr.value() != enc.hfpx_layout.packed_index_root) {
      return ViewsResult<LogicalIdentitySnapshotV21>::failure(
          ViewsErrc::physical_transition_invalid,
          "HFPC packed_index_root mismatch");
    }
  }

  const auto raw_res = materialize_logical_bytes_from_extents(
      version_record.logical_bytes, enc.extent_layout);
  if (!raw_res) return ViewsResult<LogicalIdentitySnapshotV21>::failure(raw_res.error());
  const Digest256 hfpx_data_digest =
      format::w6::compute_hfpx_logical_content_digest(raw_res.value());
  if (hfpx_data_digest != enc.hfpx_layout.logical_content_digest) {
    return ViewsResult<LogicalIdentitySnapshotV21>::failure(
        ViewsErrc::logical_identity_mismatch,
        "physical stripe payload corrupted vs HFPX logical_content_digest");
  }

  const auto blob_res = tree::compute_blob_cid_from_extents(
      version_record.logical_bytes, enc.extent_layout);
  if (!blob_res) {
    return ViewsResult<LogicalIdentitySnapshotV21>::failure(
        ViewsErrc::format_invalid, "BlobCID computation failed");
  }
  if (blob_res.value().blob_cid != version_record.content_digest) {
    return ViewsResult<LogicalIdentitySnapshotV21>::failure(
        ViewsErrc::logical_identity_mismatch,
        "reconstructed BlobCID mismatches VersionRecordV2 content_digest");
  }

  const auto vid_res = format::compute_version_id_v2(version_record);
  if (!vid_res) {
    return ViewsResult<LogicalIdentitySnapshotV21>::failure(
        ViewsErrc::format_invalid, "VersionID v2 computation failed");
  }

  tree::HfdtTreeStore tmp_trees;
  tree::HfdtEntrySpec spec;
  spec.entry_kind = format::w6::HfdtEntryKind::file;
  spec.executable = 0U;
  spec.target_digest = blob_res.value().blob_cid;
  const auto tree_res =
      tmp_trees.upsert_path(tmp_trees.empty_tree_id(), file_repo_path, spec);
  if (!tree_res) {
    return ViewsResult<LogicalIdentitySnapshotV21>::failure(
        ViewsErrc::format_invalid, "HFDT tree construction failed");
  }

  format::w6::CommitRecordV21 commit = base_commit_template;
  commit.repository_id = repository_id;
  commit.tree_root = tree_res.value();
  tree::HfcmCommitDag tmp_dag;
  const auto cid_res =
      tmp_dag.ingest_commit(commit, false, &tmp_trees);
  if (!cid_res) {
    return ViewsResult<LogicalIdentitySnapshotV21>::failure(
        ViewsErrc::format_invalid, "HFCM commit construction failed");
  }

  LogicalIdentitySnapshotV21 snap;
  snap.blob_cid = blob_res.value().blob_cid;
  snap.version_id = vid_res.value();
  snap.tree_id = tree_res.value();
  snap.commit_id = cid_res.value();
  snap.physical_layout_digest = enc.hfpx_layout_digest;
  snap.physical_layout_epoch = enc.hfpx_layout.layout_epoch;
  snap.active_cell_uuid = enc.hfpx_layout.cell_uuid;
  return ViewsResult<LogicalIdentitySnapshotV21>::success(snap);
}

}  // namespace

std::string encode_base64(std::span<const Byte> raw) {
  static constexpr char kAlphabet[] =
      "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";
  std::string out;
  out.reserve(((raw.size() + 2U) / 3U) * 4U);
  std::size_t i = 0U;
  while (i + 2U < raw.size()) {
    const std::uint32_t v =
        (static_cast<std::uint32_t>(raw[i]) << 16U) |
        (static_cast<std::uint32_t>(raw[i + 1U]) << 8U) |
        static_cast<std::uint32_t>(raw[i + 2U]);
    out.push_back(kAlphabet[(v >> 18U) & 0x3FU]);
    out.push_back(kAlphabet[(v >> 12U) & 0x3FU]);
    out.push_back(kAlphabet[(v >> 6U) & 0x3FU]);
    out.push_back(kAlphabet[v & 0x3FU]);
    i += 3U;
  }
  const std::size_t rem = raw.size() - i;
  if (rem == 1U) {
    const std::uint32_t v = static_cast<std::uint32_t>(raw[i]) << 16U;
    out.push_back(kAlphabet[(v >> 18U) & 0x3FU]);
    out.push_back(kAlphabet[(v >> 12U) & 0x3FU]);
    out.push_back('=');
    out.push_back('=');
  } else if (rem == 2U) {
    const std::uint32_t v =
        (static_cast<std::uint32_t>(raw[i]) << 16U) |
        (static_cast<std::uint32_t>(raw[i + 1U]) << 8U);
    out.push_back(kAlphabet[(v >> 18U) & 0x3FU]);
    out.push_back(kAlphabet[(v >> 12U) & 0x3FU]);
    out.push_back(kAlphabet[(v >> 6U) & 0x3FU]);
    out.push_back('=');
  }
  return out;
}

std::string encode_base64(std::string_view raw) {
  return encode_base64(std::span<const Byte>(
      reinterpret_cast<const Byte*>(raw.data()), raw.size()));
}

std::optional<Bytes> decode_base64(std::string_view b64) {
  if ((b64.size() % 4U) != 0U) return std::nullopt;
  auto val = [](unsigned char c) -> int {
    if (c >= 'A' && c <= 'Z') return c - 'A';
    if (c >= 'a' && c <= 'z') return c - 'a' + 26;
    if (c >= '0' && c <= '9') return c - '0' + 52;
    if (c == '+') return 62;
    if (c == '/') return 63;
    return -1;
  };
  Bytes out;
  out.reserve((b64.size() / 4U) * 3U);
  for (std::size_t i = 0U; i < b64.size(); i += 4U) {
    const int a = val(static_cast<unsigned char>(b64[i]));
    const int b = val(static_cast<unsigned char>(b64[i + 1U]));
    const bool pad2 = (b64[i + 2U] == '=');
    const bool pad3 = (b64[i + 3U] == '=');
    if (a < 0 || b < 0) return std::nullopt;
    if (pad2 && !pad3) return std::nullopt;
    if ((pad2 || pad3) && (i + 4U != b64.size())) return std::nullopt;
    const int c = pad2 ? 0 : val(static_cast<unsigned char>(b64[i + 2U]));
    const int d = pad3 ? 0 : val(static_cast<unsigned char>(b64[i + 3U]));
    if (c < 0 || d < 0) return std::nullopt;
    const std::uint32_t v =
        (static_cast<std::uint32_t>(a) << 18U) |
        (static_cast<std::uint32_t>(b) << 12U) |
        (static_cast<std::uint32_t>(c) << 6U) | static_cast<std::uint32_t>(d);
    out.push_back(static_cast<Byte>((v >> 16U) & 0xFFU));
    if (!pad2) out.push_back(static_cast<Byte>((v >> 8U) & 0xFFU));
    if (!pad3) out.push_back(static_cast<Byte>(v & 0xFFU));
  }
  return out;
}

std::string format_hex_lower(std::span<const Byte> raw) {
  static constexpr char kHex[] = "0123456789abcdef";
  std::string out;
  out.reserve(raw.size() * 2U);
  for (const Byte b : raw) {
    out.push_back(kHex[(b >> 4U) & 0x0FU]);
    out.push_back(kHex[b & 0x0FU]);
  }
  return out;
}

std::string format_uuid_canonical(const Uuid& uuid) {
  const std::string h = format_hex_lower(uuid);
  return h.substr(0U, 8U) + "-" + h.substr(8U, 4U) + "-" + h.substr(12U, 4U) +
         "-" + h.substr(16U, 4U) + "-" + h.substr(20U, 12U);
}

std::string json_quote_string(std::string_view sv) {
  std::string out;
  out.reserve(sv.size() + 2U);
  out.push_back('"');
  for (const unsigned char ch : sv) {
    switch (ch) {
      case '"': out.append("\\\""); break;
      case '\\': out.append("\\\\"); break;
      case '\b': out.append("\\b"); break;
      case '\f': out.append("\\f"); break;
      case '\n': out.append("\\n"); break;
      case '\r': out.append("\\r"); break;
      case '\t': out.append("\\t"); break;
      default:
        if (ch < 0x20U) {
          char buf[7];
          std::snprintf(buf, sizeof(buf), "\\u%04x", static_cast<unsigned>(ch));
          out.append(buf);
        } else {
          out.push_back(static_cast<char>(ch));
        }
        break;
    }
  }
  out.push_back('"');
  return out;
}

std::string json_u64_decimal_string(std::uint64_t v) {
  return "\"" + std::to_string(v) + "\"";
}

std::string views_errc_name(ViewsErrc code) noexcept {
  switch (code) {
    case ViewsErrc::none: return "";
    case ViewsErrc::invalid_argument: return "INVALID_ARGUMENT";
    case ViewsErrc::not_found: return "NOT_FOUND";
    case ViewsErrc::already_exists: return "ALREADY_EXISTS";
    case ViewsErrc::permission_denied: return "PERMISSION_DENIED";
    case ViewsErrc::cas_or_merge_conflict: return "CAS_OR_MERGE_CONFLICT";
    case ViewsErrc::overflow_42bit_rank: return "EOVERFLOW_42BIT_RANK";
    case ViewsErrc::overlay_slots_exhausted: return "ENOSPC_OVERLAY_SLOTS";
    case ViewsErrc::read_only_virtual_view: return "EROFS_VIRTUAL_VIEW";
    case ViewsErrc::unsafe_path_rejected: return "UNSAFE_PATH_REJECTED";
    case ViewsErrc::git_dir_injection_rejected: return "GIT_DIR_INJECTION_REJECTED";
    case ViewsErrc::symlink_traversal_escape: return "SYMLINK_TRAVERSAL_ESCAPE";
    case ViewsErrc::non_regular_file_rejected: return "NON_REGULAR_FILE_REJECTED";
    case ViewsErrc::io_error: return "IO_ERROR";
    case ViewsErrc::format_invalid: return "FORMAT_INVALID";
    case ViewsErrc::logical_identity_mismatch: return "LOGICAL_IDENTITY_MISMATCH";
    case ViewsErrc::physical_transition_invalid: return "PHYSICAL_TRANSITION_INVALID";
    case ViewsErrc::command_body_too_large: return "COMMAND_BODY_TOO_LARGE";
  }
  return "INTERNAL_ERROR";
}

CliV21ExitCode views_errc_to_cli_exit(ViewsErrc code) noexcept {
  switch (code) {
    case ViewsErrc::none: return CliV21ExitCode::ok;
    case ViewsErrc::cas_or_merge_conflict:
    case ViewsErrc::already_exists:
      return CliV21ExitCode::conflict_or_cas;
    case ViewsErrc::permission_denied:
    case ViewsErrc::read_only_virtual_view:
    case ViewsErrc::git_dir_injection_rejected:
    case ViewsErrc::symlink_traversal_escape:
      return CliV21ExitCode::auth_or_permission;
    case ViewsErrc::overlay_slots_exhausted:
    case ViewsErrc::io_error:
      return CliV21ExitCode::transient_or_overloaded;
    default:
      return CliV21ExitCode::invalid_argument;
  }
}

std::string encode_cli_v21_envelope_json(const CliV21Envelope& env) {
  std::ostringstream os;
  os << "{"
     << "\"schema_version\":" << json_quote_string(kCliSchemaVersionV21)
     << ",\"command\":" << json_quote_string(env.command)
     << ",\"ok\":" << (env.ok ? "true" : "false")
     << ",\"exit_code\":" << static_cast<int>(env.exit_code)
     << ",\"error_code\":" << json_quote_string(env.error_code)
     << ",\"cluster_uuid\":"
     << json_quote_string(format_uuid_canonical(env.authority_scope.cluster_uuid))
     << ",\"authority_scope\":{"
     << "\"cluster_uuid\":"
     << json_quote_string(format_uuid_canonical(env.authority_scope.cluster_uuid))
     << ",\"cell_uuid\":"
     << json_quote_string(format_uuid_canonical(env.authority_scope.cell_uuid))
     << ",\"authority_scope_id\":"
     << json_quote_string(format_hex_lower(env.authority_scope.authority_scope_id))
     << ",\"authority_epoch\":"
     << json_u64_decimal_string(env.authority_scope.authority_epoch) << "}"
     << ",\"cluster_epoch\":" << json_u64_decimal_string(env.cluster_epoch)
     << ",\"raft_index\":" << json_u64_decimal_string(env.raft_index)
     << ",\"elapsed_ms\":" << json_u64_decimal_string(env.elapsed_ms)
     << ",\"data\":" << (env.data_json.empty() ? "{}" : env.data_json) << "}";
  return os.str();
}

bool is_forbidden_git_or_hfs_segment(std::span<const Byte> segment) noexcept {
  if (!tree::is_safe_repo_entry_name(segment)) return true;
  const std::string norm = strip_ignorable_unicode_and_lower(segment);
  if (norm.empty() || norm == "." || norm == ".." || norm == ".git" ||
      norm == ".hfs") {
    return true;
  }
  return is_windows_git_shortname(norm);
}

ViewsResult<std::vector<Bytes>> split_and_validate_contained_path(
    std::span<const Byte> raw_path) {
  if (raw_path.empty() || raw_path.size() > 4096U) {
    return ViewsResult<std::vector<Bytes>>::failure(
        ViewsErrc::unsafe_path_rejected, "empty or oversized relative path");
  }
  if (raw_path.front() == Byte{'/'} || raw_path.back() == Byte{'/'}) {
    return ViewsResult<std::vector<Bytes>>::failure(
        ViewsErrc::unsafe_path_rejected, "leading or trailing slash rejected");
  }
  std::vector<Bytes> segs;
  std::size_t pos = 0U;
  while (pos < raw_path.size()) {
    std::size_t slash = pos;
    while (slash < raw_path.size() && raw_path[slash] != Byte{'/'}) {
      if (raw_path[slash] == Byte{0}) {
        return ViewsResult<std::vector<Bytes>>::failure(
            ViewsErrc::unsafe_path_rejected, "embedded NUL byte in path");
      }
      ++slash;
    }
    const std::span<const Byte> seg = raw_path.subspan(pos, slash - pos);
    if (seg.empty()) {
      return ViewsResult<std::vector<Bytes>>::failure(
          ViewsErrc::unsafe_path_rejected, "empty path segment");
    }
    if ((seg.size() == 1U && seg[0] == Byte{'.'}) ||
        (seg.size() == 2U && seg[0] == Byte{'.'} && seg[1] == Byte{'.'})) {
      return ViewsResult<std::vector<Bytes>>::failure(
          ViewsErrc::unsafe_path_rejected, "dot traversal segment rejected");
    }
    if (is_forbidden_git_or_hfs_segment(seg)) {
      return ViewsResult<std::vector<Bytes>>::failure(
          ViewsErrc::git_dir_injection_rejected,
          "forbidden .git/.hfs or alias path segment rejected");
    }
    segs.emplace_back(seg.begin(), seg.end());
    pos = (slash == raw_path.size()) ? raw_path.size() : (slash + 1U);
  }
  return ViewsResult<std::vector<Bytes>>::success(std::move(segs));
}

ViewsResult<TreeExportReport> export_hfdt_tree_contained(
    const tree::HfdtTreeStore& tree_store, const Digest256& tree_root_id,
    const BlobPayloadLookupFn& read_blob,
    const std::filesystem::path& root_dir, SymlinkExportMode symlink_mode) {
  if (!read_blob || root_dir.empty()) {
    return ViewsResult<TreeExportReport>::failure(
        ViewsErrc::invalid_argument, "missing blob reader or root_dir");
  }
  if (const auto verr = tree_store.validate_directory_trie(tree_root_id, true);
      verr.code != format::FormatErrc::none) {
    return ViewsResult<TreeExportReport>::failure(
        ViewsErrc::format_invalid, "HFDT tree failed canonical validation");
  }

  UniqueFd root_fd(
      ::open(root_dir.c_str(), O_RDONLY | O_DIRECTORY | O_NOFOLLOW | O_CLOEXEC));
  if (!root_fd.valid()) {
    const int err = errno;
    if (err == ELOOP || err == ENOTDIR || err == EMLINK) {
      return ViewsResult<TreeExportReport>::failure(
          ViewsErrc::symlink_traversal_escape,
          "export root_dir is a symlink or non-directory", err);
    }
    return ViewsResult<TreeExportReport>::failure(
        ViewsErrc::io_error, "failed to open export root_dir", err);
  }

  TreeExportReport rep;
  const auto err = export_dir_recursive(tree_store, tree_root_id, read_blob,
                                        root_fd.fd, symlink_mode, rep, 0U);
  if (!err.ok()) return ViewsResult<TreeExportReport>::failure(err);
  return ViewsResult<TreeExportReport>::success(rep);
}

ViewsResult<ArtifactCollectionReport> collect_ci_artifacts_contained(
    const std::filesystem::path& artifact_root_dir, const Uuid& repository_id,
    const Uuid& job_id, std::uint32_t attempt, std::uint64_t created_unix_s,
    std::size_t max_file_bytes, bool allow_inert_leaf_symlinks) {
  if (artifact_root_dir.empty() || attempt == 0U) {
    return ViewsResult<ArtifactCollectionReport>::failure(
        ViewsErrc::invalid_argument, "invalid artifact collection arguments");
  }
  UniqueFd root_fd(::open(artifact_root_dir.c_str(),
                          O_RDONLY | O_DIRECTORY | O_NOFOLLOW | O_CLOEXEC));
  if (!root_fd.valid()) {
    const int err = errno;
    if (err == ELOOP || err == ENOTDIR || err == EMLINK) {
      return ViewsResult<ArtifactCollectionReport>::failure(
          ViewsErrc::symlink_traversal_escape,
          "artifact root_dir is a symlink or non-directory", err);
    }
    return ViewsResult<ArtifactCollectionReport>::failure(
        ViewsErrc::io_error, "failed to open artifact root_dir", err);
  }

  ArtifactCollectionReport rep;
  rep.manifest.repository_id = repository_id;
  rep.manifest.job_id = job_id;
  (void)created_unix_s;
  rep.manifest.attempt = attempt;

  const auto err = collect_artifacts_recursive(
      root_fd.fd, Bytes{}, max_file_bytes, allow_inert_leaf_symlinks, 0U, rep);
  if (!err.ok()) return ViewsResult<ArtifactCollectionReport>::failure(err);

  std::sort(rep.manifest.entries.begin(), rep.manifest.entries.end(),
            [](const auto& a, const auto& b) {
              return a.relative_path < b.relative_path;
            });
  const auto mroot = checks::compute_ci_artifact_manifest_root_v21(rep.manifest);
  if (!mroot) {
    return ViewsResult<ArtifactCollectionReport>::failure(
        ViewsErrc::format_invalid, mroot.error().detail);
  }
  rep.manifest.manifest_root = mroot.value();
  rep.manifest_root = mroot.value();
  return ViewsResult<ArtifactCollectionReport>::success(std::move(rep));
}

ViewsResult<TransitionInvarianceReportV22>
verify_hfpt_logical_identity_invariance(
    const Uuid& repository_id, const format::VersionRecordV2& version_record,
    const format::w6::CommitRecordV21& base_commit_template,
    std::span<const Byte> file_repo_path,
    const PhysicalObjectEncodingV22& source_encoding,
    const PhysicalObjectEncodingV22& target_encoding,
    const format::w6::ProductTransitionPlanV22& planned_hfpt,
    std::span<const format::w6::HfptPhase> phase_progression) {
  if (const auto seg_check = split_and_validate_contained_path(file_repo_path);
      !seg_check) {
    return ViewsResult<TransitionInvarianceReportV22>::failure(
        seg_check.error());
  }
  if (phase_progression.size() < 2U) {
    return ViewsResult<TransitionInvarianceReportV22>::failure(
        ViewsErrc::physical_transition_invalid,
        "HFPT phase progression requires >= 2 phases");
  }

  // Validate HFPT state machine progression step-by-step and confirm cutover.
  format::w6::ProductTransitionPlanV22 cur_plan = planned_hfpt;
  cur_plan.phase = phase_progression.front();
  if (const auto herr = format::w6::validate_hfpt_v22(cur_plan);
      herr.code != format::FormatErrc::none) {
    return ViewsResult<TransitionInvarianceReportV22>::failure(
        ViewsErrc::physical_transition_invalid,
        "initial HFPT transition plan failed v2.2 validation");
  }
  const auto src_gid = format::w6::compute_hfpr_geometry_id(source_encoding.geometry);
  const auto dst_gid = format::w6::compute_hfpr_geometry_id(target_encoding.geometry);
  if (!src_gid || !dst_gid || cur_plan.source_geometry_id != src_gid.value() ||
      cur_plan.target_geometry_id != dst_gid.value()) {
    return ViewsResult<TransitionInvarianceReportV22>::failure(
        ViewsErrc::physical_transition_invalid,
        "HFPT geometry IDs mismatch source/target HFPR geometries");
  }
  if (cur_plan.source_layout_epoch != source_encoding.hfpx_layout.layout_epoch ||
      cur_plan.target_layout_epoch != target_encoding.hfpx_layout.layout_epoch) {
    return ViewsResult<TransitionInvarianceReportV22>::failure(
        ViewsErrc::physical_transition_invalid,
        "HFPT layout epochs mismatch source/target HFPX epochs");
  }

  bool reached_cutover = false;
  for (std::size_t i = 1U; i < phase_progression.size(); ++i) {
    if (!format::w6::is_legal_hfpt_phase_transition(phase_progression[i - 1U],
                                                    phase_progression[i])) {
      return ViewsResult<TransitionInvarianceReportV22>::failure(
          ViewsErrc::physical_transition_invalid,
          "illegal HFPT phase transition in progression");
    }
    cur_plan.phase = phase_progression[i];
    if (cur_plan.phase == format::w6::HfptPhase::committed ||
        cur_plan.phase == format::w6::HfptPhase::done) {
      reached_cutover = true;
    }
  }
  if (!reached_cutover) {
    return ViewsResult<TransitionInvarianceReportV22>::failure(
        ViewsErrc::physical_transition_invalid,
        "HFPT progression never reached cutover_committed/retired");
  }
  const auto p_dig = format::w6::compute_hfpt_plan_digest(cur_plan);
  if (!p_dig) {
    return ViewsResult<TransitionInvarianceReportV22>::failure(
        ViewsErrc::physical_transition_invalid,
        "failed computing final HFPT plan digest");
  }

  const auto before_res = evaluate_physical_encoding_identity(
      repository_id, version_record, base_commit_template, file_repo_path,
      source_encoding);
  if (!before_res) {
    return ViewsResult<TransitionInvarianceReportV22>::failure(
        before_res.error());
  }
  const auto after_res = evaluate_physical_encoding_identity(
      repository_id, version_record, base_commit_template, file_repo_path,
      target_encoding);
  if (!after_res) {
    return ViewsResult<TransitionInvarianceReportV22>::failure(
        after_res.error());
  }

  TransitionInvarianceReportV22 rep;
  rep.before = before_res.value();
  rep.after = after_res.value();
  rep.transition_plan_digest = p_dig.value();
  rep.operation = planned_hfpt.operation;
  rep.physical_layout_changed =
      (rep.before.physical_layout_digest != rep.after.physical_layout_digest) &&
      (rep.after.physical_layout_epoch > rep.before.physical_layout_epoch);
  rep.all_four_logical_ids_invariant =
      (rep.before.blob_cid == rep.after.blob_cid) &&
      (rep.before.version_id == rep.after.version_id) &&
      (rep.before.tree_id == rep.after.tree_id) &&
      (rep.before.commit_id == rep.after.commit_id);

  if (!rep.physical_layout_changed) {
    return ViewsResult<TransitionInvarianceReportV22>::failure(
        ViewsErrc::physical_transition_invalid,
        "physical layout digest or epoch did not advance across transition");
  }
  if (!rep.all_four_logical_ids_invariant) {
    return ViewsResult<TransitionInvarianceReportV22>::failure(
        ViewsErrc::logical_identity_mismatch,
        "logical BlobCID/VersionID/TreeID/CommitID changed across HFPT transition");
  }
  return ViewsResult<TransitionInvarianceReportV22>::success(rep);
}

}  // namespace harnessfs::git::views
