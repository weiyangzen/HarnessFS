#include <algorithm>
#include <array>
#include <cctype>
#include <cerrno>
#include <charconv>
#include <chrono>
#include <cstdlib>
#include <cstring>
#include <filesystem>
#include <fstream>
#include <iostream>
#include <map>
#include <set>
#include <sstream>
#include <stdexcept>
#include <string>
#include <string_view>
#include <system_error>
#include <utility>
#include <vector>

#include <fcntl.h>
#include <linux/falloc.h>
#include <linux/fs.h>
#include <sys/mman.h>
#include <sys/stat.h>
#include <sys/statvfs.h>
#include <sys/syscall.h>
#include <sys/types.h>
#include <sys/wait.h>
#include <sys/xattr.h>
#include <unistd.h>

#ifndef HFS_POSIX_INVENTORY_DIR
#error HFS_POSIX_INVENTORY_DIR must name the frozen profile directory
#endif

namespace fs = std::filesystem;

namespace {

struct Reason {
  std::string classification;
  std::string explanation;
};

struct IncludedTest {
  std::string id;
  std::string purpose;
};

struct Inventory {
  std::map<std::string, std::string> metadata;
  std::map<std::string, Reason> reasons;
  std::map<std::string, std::string> operations;
  std::vector<unsigned> seeds;
  std::vector<IncludedTest> included;
  std::map<std::string, std::pair<std::string, std::string>> exclusions;
};

struct FileDescriptor {
  int value{-1};
  explicit FileDescriptor(int descriptor = -1) : value(descriptor) {}
  ~FileDescriptor() {
    if (value >= 0) (void)::close(value);
  }
  FileDescriptor(const FileDescriptor&) = delete;
  FileDescriptor& operator=(const FileDescriptor&) = delete;
  FileDescriptor(FileDescriptor&& other) noexcept
      : value(std::exchange(other.value, -1)) {}
  FileDescriptor& operator=(FileDescriptor&& other) noexcept {
    if (this != &other) {
      if (value >= 0) (void)::close(value);
      value = std::exchange(other.value, -1);
    }
    return *this;
  }
};

struct TemporaryTree {
  fs::path path;
  ~TemporaryTree() {
    std::error_code error;
    fs::remove_all(path, error);
  }
};

struct ProcessResult {
  int exit_code{};
  std::string output;
};

void write_exact(int descriptor, std::string_view bytes);

[[noreturn]] void fail(std::string message) {
  throw std::runtime_error(std::move(message));
}

void require(bool condition, std::string_view message) {
  if (!condition) fail(std::string(message));
}

[[noreturn]] void fail_errno(std::string_view operation) {
  const int number = errno;
  fail(std::string(operation) + ": " + std::strerror(number));
}

std::vector<std::string> split(std::string_view value, char separator) {
  std::vector<std::string> fields;
  std::size_t begin = 0;
  for (;;) {
    const auto end = value.find(separator, begin);
    fields.emplace_back(value.substr(begin, end - begin));
    if (end == std::string_view::npos) break;
    begin = end + 1;
  }
  return fields;
}

unsigned number(std::string_view value, std::string_view field) {
  unsigned result{};
  const auto converted =
      std::from_chars(value.data(), value.data() + value.size(), result);
  if (converted.ec != std::errc{} ||
      converted.ptr != value.data() + value.size()) {
    fail("invalid unsigned " + std::string(field) + ": " + std::string(value));
  }
  return result;
}

std::vector<std::vector<std::string>> read_tsv(const fs::path& path) {
  std::ifstream input(path);
  require(input.good(), "unable to read frozen TSV inventory");
  std::vector<std::vector<std::string>> records;
  std::string line;
  while (std::getline(input, line)) {
    if (line.empty() || line.front() == '#') continue;
    auto fields = split(line, '\t');
    require(std::none_of(fields.begin(), fields.end(),
                         [](const auto& field) { return field.empty(); }),
            "TSV inventory contains an empty field");
    records.push_back(std::move(fields));
  }
  require(input.eof(), "failed while reading frozen TSV inventory");
  return records;
}

Inventory load_inventory(const fs::path& directory) {
  Inventory inventory;
  for (const auto& fields : read_tsv(directory / "suite.tsv")) {
    const auto& kind = fields.front();
    if (kind == "meta") {
      require(fields.size() == 3, "meta record must have three fields");
      require(inventory.metadata.emplace(fields[1], fields[2]).second,
              "duplicate metadata key");
    } else if (kind == "reason") {
      require(fields.size() == 4, "reason record must have four fields");
      require(inventory.reasons
                  .emplace(fields[1], Reason{fields[2], fields[3]})
                  .second,
              "duplicate exclusion reason");
    } else if (kind == "fsx_operation") {
      require(fields.size() == 3,
              "fsx operation record must have three fields");
      require(inventory.operations.emplace(fields[1], fields[2]).second,
              "duplicate fsx operation");
    } else if (kind == "fsx_seed") {
      require(fields.size() == 2, "fsx seed record must have two fields");
      inventory.seeds.push_back(number(fields[1], "fsx seed"));
    } else if (kind == "include") {
      require(fields.size() == 3, "include record must have three fields");
      inventory.included.push_back({fields[1], fields[2]});
    } else if (kind == "exclude") {
      require(fields.size() == 4, "exclude record must have four fields");
      require(inventory.exclusions
                  .emplace(fields[1], std::pair{fields[2], fields[3]})
                  .second,
              "duplicate notable exclusion");
    } else {
      fail("unknown suite inventory record: " + kind);
    }
  }
  return inventory;
}

const std::string& metadata(const Inventory& inventory, std::string_view key) {
  const auto found = inventory.metadata.find(std::string(key));
  if (found == inventory.metadata.end()) {
    fail("missing frozen metadata: " + std::string(key));
  }
  return found->second;
}

std::string test_id(unsigned value) {
  require(value <= 999, "generic test number exceeds frozen format");
  std::string result = std::to_string(value);
  result.insert(result.begin(), 3 - result.size(), '0');
  return result;
}

void validate_inventory(const Inventory& inventory, const fs::path& directory) {
  static constexpr std::array required_metadata{
      "upstream_revision", "upstream_fsx_source_sha256",
      "upstream_generic_count", "xfstests_iterations",
      "fsx_operations_per_repetition", "fsx_max_file_bytes",
      "fsx_max_operation_bytes", "required_fstype",
      "default_exclusion_reason"};
  for (const auto* key : required_metadata) (void)metadata(inventory, key);

  require(metadata(inventory, "upstream_revision").size() == 40,
          "upstream revision must be a full object ID");
  require(metadata(inventory, "upstream_fsx_source_sha256").size() == 64,
          "fsx source digest must be SHA-256");
  const unsigned generic_count =
      number(metadata(inventory, "upstream_generic_count"), "generic count");
  require(generic_count > 0, "generic inventory must be nonempty");
  require(number(metadata(inventory, "xfstests_iterations"), "iterations") > 0,
          "xfstests iteration count must be nonzero");
  require(number(metadata(inventory, "fsx_operations_per_repetition"),
                 "fsx operations") > 0,
          "fsx operation count must be nonzero");
  require(!inventory.operations.empty() && !inventory.seeds.empty() &&
              !inventory.included.empty(),
          "operation, repetition, and test inventories must be nonempty");
  require(std::none_of(inventory.seeds.begin(), inventory.seeds.end(),
                       [](unsigned seed) { return seed == 0; }),
          "time-derived fsx seed zero is forbidden");
  require(std::set<unsigned>(inventory.seeds.begin(), inventory.seeds.end())
                  .size() == inventory.seeds.size(),
          "fsx seeds must be unique");

  const auto default_reason =
      metadata(inventory, "default_exclusion_reason");
  require(inventory.reasons.contains(default_reason),
          "default exclusion reason is undefined");
  for (const auto& [id, reason] : inventory.reasons) {
    (void)id;
    require(reason.classification == "non_goal" ||
                reason.classification == "kernel_limitation",
            "exclusion reasons must be non-goals or kernel limitations");
    require(!reason.explanation.empty(), "exclusion reason is undocumented");
  }

  std::set<std::string> included;
  for (const auto& test : inventory.included) {
    require(test.id.size() == 3 &&
                test.id == test_id(number(test.id, "included test")),
            "included test ID must be three canonical digits");
    require(number(test.id, "included test") <= generic_count,
            "included test exceeds frozen generic inventory");
    require(included.insert(test.id).second, "duplicate included test");
    require(!test.purpose.empty(), "included test purpose is empty");
  }
  for (const auto& [id, exclusion] : inventory.exclusions) {
    require(id.size() == 3 && id == test_id(number(id, "excluded test")),
            "excluded test ID must be three canonical digits");
    require(number(id, "excluded test") <= generic_count,
            "excluded test exceeds frozen generic inventory");
    require(!included.contains(id), "test cannot be included and excluded");
    require(inventory.reasons.contains(exclusion.first),
            "notable exclusion uses an undefined reason");
    require(!exclusion.second.empty(), "notable exclusion lacks review note");
  }
  for (unsigned id = 1; id <= generic_count; ++id) {
    const auto value = test_id(id);
    require(included.contains(value) || inventory.exclusions.contains(value) ||
                inventory.reasons.contains(default_reason),
            "generic test lacks an inclusion or documented exclusion");
  }

  static constexpr std::array probes{"file", "locks", "metadata", "namespace",
                                      "sync"};
  std::set<std::string> contracts;
  for (const auto& fields : read_tsv(directory / "contract.tsv")) {
    require(fields.size() == 2, "contract record must have two fields");
    require(contracts.insert(fields[0]).second, "duplicate contract behavior");
    const auto evidence = split(fields[1], ',');
    require(!evidence.empty(), "contract behavior lacks evidence");
    for (const auto& entry : evidence) {
      const auto parts = split(entry, ':');
      require(parts.size() == 2, "malformed contract evidence reference");
      if (parts[0] == "probe") {
        require(std::find(probes.begin(), probes.end(), parts[1]) != probes.end(),
                "contract references an unknown native probe");
      } else if (parts[0] == "fsx") {
        require(inventory.operations.contains(parts[1]),
                "contract references an unknown fsx operation");
      } else if (parts[0] == "xfstest") {
        require(included.contains(parts[1]),
                "contract references a test outside the included subset");
      } else if (parts[0] == "exclusion") {
        require(inventory.reasons.contains(parts[1]),
                "contract references an unknown exclusion reason");
      } else if (parts[0] == "dependency") {
        require(parts[1] == "HFS-C-0071" || parts[1] == "HFS-C-0073" ||
                    parts[1] == "HFS-C-0076",
                "contract references an undeclared dependency");
      } else {
        fail("unknown contract evidence kind: " + parts[0]);
      }
    }
  }
  require(contracts.size() == 31,
          "Design 11 contract inventory must retain all 31 frozen behaviors");
}

std::vector<char*> arguments(std::vector<std::string>& values) {
  std::vector<char*> result;
  result.reserve(values.size() + 1);
  for (auto& value : values) result.push_back(value.data());
  result.push_back(nullptr);
  return result;
}

ProcessResult run_process(std::vector<std::string> argv, const fs::path& cwd,
                          const std::map<std::string, std::string>& environment,
                          const fs::path& log) {
  require(!argv.empty(), "cannot run an empty command");
  const int descriptor =
      ::open(log.c_str(), O_WRONLY | O_CREAT | O_EXCL | O_CLOEXEC, 0644);
  if (descriptor < 0) fail_errno("create process log");
  FileDescriptor output(descriptor);
  std::array<int, 2> pipe_descriptors{};
  if (::pipe2(pipe_descriptors.data(), O_CLOEXEC) != 0) fail_errno("pipe2");
  FileDescriptor output_read(pipe_descriptors[0]);
  FileDescriptor output_write(pipe_descriptors[1]);
  const pid_t child = ::fork();
  if (child < 0) fail_errno("fork");
  if (child == 0) {
    output_read = FileDescriptor{};
    output = FileDescriptor{};
    if (::chdir(cwd.c_str()) != 0 ||
        ::dup2(output_write.value, STDOUT_FILENO) < 0 ||
        ::dup2(output_write.value, STDERR_FILENO) < 0) {
      _exit(126);
    }
    output_write = FileDescriptor{};
    for (const auto& [key, value] : environment) {
      if (::setenv(key.c_str(), value.c_str(), 1) != 0) _exit(126);
    }
    auto raw = arguments(argv);
    ::execvp(raw[0], raw.data());
    _exit(127);
  }
  output_write = FileDescriptor{};
  std::array<char, 16384> buffer{};
  for (;;) {
    const auto bytes = ::read(output_read.value, buffer.data(), buffer.size());
    if (bytes == 0) break;
    if (bytes < 0) {
      if (errno == EINTR) continue;
      fail_errno("read process output");
    }
    write_exact(output.value,
                std::string_view(buffer.data(), static_cast<std::size_t>(bytes)));
  }
  output_read = FileDescriptor{};
  int status{};
  while (::waitpid(child, &status, 0) < 0) {
    if (errno != EINTR) fail_errno("waitpid");
  }
  output = FileDescriptor{};
  std::ifstream input(log);
  std::string text((std::istreambuf_iterator<char>(input)),
                   std::istreambuf_iterator<char>());
  const int exit_code = WIFEXITED(status) ? WEXITSTATUS(status) : 128;
  return {exit_code, std::move(text)};
}

ProcessResult capture(std::vector<std::string> argv, const fs::path& cwd,
                      const fs::path& directory, std::string_view name) {
  return run_process(std::move(argv), cwd, {}, directory / std::string(name));
}

void write_exact(int descriptor, std::string_view bytes) {
  std::size_t offset = 0;
  while (offset != bytes.size()) {
    const auto written = ::write(descriptor, bytes.data() + offset,
                                 bytes.size() - offset);
    if (written < 0) fail_errno("write");
    offset += static_cast<std::size_t>(written);
  }
}

std::string pread_exact(int descriptor, std::size_t size, off_t offset) {
  std::string result(size, '\0');
  std::size_t consumed = 0;
  while (consumed != size) {
    const auto count = ::pread(descriptor, result.data() + consumed,
                               size - consumed,
                               offset + static_cast<off_t>(consumed));
    if (count < 0) fail_errno("pread");
    require(count != 0, "unexpected EOF during exact read");
    consumed += static_cast<std::size_t>(count);
  }
  return result;
}

void probe_namespace(const fs::path& root, std::ostream& log) {
  const auto directory = root / "namespace";
  if (::mkdir(directory.c_str(), 0755) != 0) fail_errno("mkdir");
  const auto first = directory / "first";
  FileDescriptor file(::open(first.c_str(), O_RDWR | O_CREAT | O_EXCL, 0644));
  if (file.value < 0) fail_errno("create namespace file");
  write_exact(file.value, "one");
  struct stat original {};
  if (::fstat(file.value, &original) != 0) fail_errno("fstat namespace file");
  const auto hard = directory / "hard";
  if (::link(first.c_str(), hard.c_str()) != 0) fail_errno("link");
  struct stat linked {};
  if (::stat(hard.c_str(), &linked) != 0) fail_errno("stat hard link");
  require(linked.st_ino == original.st_ino && linked.st_nlink == 2,
          "hard link did not preserve stable inode identity");
  const auto symbolic = directory / "symbolic";
  if (::symlink("first", symbolic.c_str()) != 0) fail_errno("symlink");
  std::array<char, 32> target{};
  const auto target_size = ::readlink(symbolic.c_str(), target.data(), target.size());
  require(target_size == 5 && std::string_view(target.data(), 5) == "first",
          "symlink target changed");

  const auto left = directory / "left";
  const auto right = directory / "right";
  FileDescriptor left_fd(::open(left.c_str(), O_WRONLY | O_CREAT | O_EXCL, 0644));
  FileDescriptor right_fd(::open(right.c_str(), O_WRONLY | O_CREAT | O_EXCL, 0644));
  if (left_fd.value < 0 || right_fd.value < 0) fail_errno("create rename files");
  write_exact(left_fd.value, "L");
  write_exact(right_fd.value, "R");
  errno = 0;
  const auto no_replace = ::syscall(SYS_renameat2, AT_FDCWD, left.c_str(),
                                    AT_FDCWD, right.c_str(), RENAME_NOREPLACE);
  require(no_replace == -1 && errno == EEXIST,
          "RENAME_NOREPLACE did not preserve an existing destination");
  if (::syscall(SYS_renameat2, AT_FDCWD, left.c_str(), AT_FDCWD,
                right.c_str(), RENAME_EXCHANGE) != 0) {
    fail_errno("RENAME_EXCHANGE");
  }
  FileDescriptor exchanged(::open(left.c_str(), O_RDONLY));
  if (exchanged.value < 0) fail_errno("open exchanged file");
  require(pread_exact(exchanged.value, 1, 0) == "R",
          "RENAME_EXCHANGE did not exchange file identities");
  const auto renamed = directory / "renamed";
  if (::rename(right.c_str(), renamed.c_str()) != 0) fail_errno("rename");

  std::set<std::string> names;
  for (const auto& entry : fs::directory_iterator(directory)) {
    names.insert(entry.path().filename().string());
  }
  require(names.contains("first") && names.contains("hard") &&
              names.contains("symbolic") && names.contains("renamed") &&
              names.contains("left"),
          "readdir omitted a stable namespace entry");
  log << "PASS namespace: files directories links stable-inodes renameat2 readdir\n";
}

void probe_file(const fs::path& root, std::ostream& log) {
  const auto path = root / "file";
  FileDescriptor file(::open(path.c_str(), O_RDWR | O_CREAT | O_EXCL, 0644));
  if (file.value < 0) fail_errno("create file probe");
  write_exact(file.value, "abc");
  if (::pwrite(file.value, "Z", 1, 8192) != 1) fail_errno("sparse pwrite");
  const auto hole = pread_exact(file.value, 32, 4096);
  require(std::all_of(hole.begin(), hole.end(), [](char byte) { return byte == 0; }),
          "sparse write exposed nonzero bytes");
  if (::ftruncate(file.value, 16384) != 0) fail_errno("grow truncate");
  require(pread_exact(file.value, 32, 12000) == std::string(32, '\0'),
          "truncate growth exposed nonzero bytes");
  if (::fallocate(file.value, 0, 16384, 4096) != 0) fail_errno("fallocate");
  if (::pwrite(file.value, std::string(4096, 'P').data(), 4096, 4096) != 4096) {
    fail_errno("prepare punch range");
  }
  if (::fallocate(file.value, FALLOC_FL_PUNCH_HOLE | FALLOC_FL_KEEP_SIZE,
                  4096, 4096) != 0) {
    fail_errno("punch hole");
  }
  require(pread_exact(file.value, 4096, 4096) == std::string(4096, '\0'),
          "punched range did not read as zeroes");

  void* mapping = ::mmap(nullptr, 4096, PROT_READ | PROT_WRITE, MAP_SHARED,
                         file.value, 0);
  if (mapping == MAP_FAILED) fail_errno("mmap");
  static_cast<char*>(mapping)[0] = 'M';
  if (::msync(mapping, 4096, MS_SYNC) != 0) fail_errno("msync");
  require(static_cast<char*>(mapping)[0] == 'M', "mapped read/write changed data");
  if (::munmap(mapping, 4096) != 0) fail_errno("munmap");

  const auto append_path = root / "append";
  FileDescriptor initial(::open(append_path.c_str(), O_WRONLY | O_CREAT | O_EXCL,
                                0644));
  if (initial.value < 0) fail_errno("create append file");
  write_exact(initial.value, "A");
  FileDescriptor append(::open(append_path.c_str(), O_WRONLY | O_APPEND));
  if (append.value < 0) fail_errno("open O_APPEND");
  write_exact(append.value, "B");
  FileDescriptor appended(::open(append_path.c_str(), O_RDONLY));
  if (appended.value < 0) fail_errno("read append file");
  require(pread_exact(appended.value, 2, 0) == "AB", "O_APPEND overwrote data");

  const auto trunc_path = root / "truncate";
  FileDescriptor old(::open(trunc_path.c_str(), O_RDWR | O_CREAT | O_EXCL, 0644));
  if (old.value < 0) fail_errno("create truncate file");
  write_exact(old.value, "old generation");
  FileDescriptor truncated(::open(trunc_path.c_str(), O_RDWR | O_TRUNC));
  if (truncated.value < 0) fail_errno("open O_TRUNC");
  struct stat empty {};
  if (::stat(trunc_path.c_str(), &empty) != 0) fail_errno("stat O_TRUNC file");
  require(empty.st_size == 0, "successful O_TRUNC did not expose zero length");

  const auto unlinked_path = root / "open-unlink";
  FileDescriptor unlinked(
      ::open(unlinked_path.c_str(), O_RDWR | O_CREAT | O_EXCL, 0644));
  if (unlinked.value < 0) fail_errno("create open-unlink file");
  write_exact(unlinked.value, "pinned");
  if (::unlink(unlinked_path.c_str()) != 0) fail_errno("unlink open file");
  require(pread_exact(unlinked.value, 6, 0) == "pinned",
          "open file did not survive unlink");
  write_exact(unlinked.value, "!");
  log << "PASS file: sparse truncate fallocate punch mmap append O_TRUNC open-unlink\n";
}

void probe_metadata(const fs::path& root, std::ostream& log) {
  const auto path = root / "metadata";
  FileDescriptor file(::open(path.c_str(), O_RDWR | O_CREAT | O_EXCL, 0640));
  if (file.value < 0) fail_errno("create metadata file");
  if (::fchmod(file.value, 0604) != 0) fail_errno("fchmod");
  struct stat status {};
  if (::fstat(file.value, &status) != 0) fail_errno("fstat metadata file");
  require((status.st_mode & 0777) == 0604 && status.st_uid == ::geteuid() &&
              status.st_gid == ::getegid(),
          "mode/uid/gid metadata mismatch");
  constexpr std::string_view name = "user.harnessfs.posix";
  constexpr std::string_view value = "value";
  if (::fsetxattr(file.value, name.data(), value.data(), value.size(), 0) != 0) {
    fail_errno("fsetxattr");
  }
  std::array<char, 32> attribute{};
  const auto attribute_size =
      ::fgetxattr(file.value, name.data(), attribute.data(), attribute.size());
  require(attribute_size == static_cast<ssize_t>(value.size()) &&
              std::string_view(attribute.data(), value.size()) == value,
          "user xattr value mismatch");
  std::array<char, 256> names{};
  const auto names_size = ::flistxattr(file.value, names.data(), names.size());
  require(names_size > 0 &&
              std::string_view(names.data(), static_cast<std::size_t>(names_size))
                      .find(name) != std::string_view::npos,
          "user xattr missing from listxattr");
  if (::fremovexattr(file.value, name.data()) != 0) fail_errno("fremovexattr");
  struct statvfs filesystem {};
  if (::statvfs(root.c_str(), &filesystem) != 0) fail_errno("statvfs");
  require(filesystem.f_bsize > 0 && filesystem.f_blocks > 0 &&
              filesystem.f_namemax > 0,
          "statfs returned unusable capacity endpoints");
  log << "PASS metadata: mode uid gid user-xattr statfs\n";
}

void probe_locks(const fs::path& root, std::ostream& log) {
  const auto path = root / "locks";
  FileDescriptor file(::open(path.c_str(), O_RDWR | O_CREAT | O_EXCL, 0644));
  if (file.value < 0) fail_errno("create lock file");
  write_exact(file.value, "lock");
  struct flock lock {};
  lock.l_type = F_WRLCK;
  lock.l_whence = SEEK_SET;
  lock.l_start = 1;
  lock.l_len = 2;
  if (::fcntl(file.value, F_SETLK, &lock) != 0) fail_errno("parent F_SETLK");
  const pid_t child = ::fork();
  if (child < 0) fail_errno("fork lock contender");
  if (child == 0) {
    FileDescriptor contender(::open(path.c_str(), O_RDWR));
    struct flock conflicting = lock;
    const int result = contender.value < 0
                           ? -2
                           : ::fcntl(contender.value, F_SETLK, &conflicting);
    _exit(result == -1 && (errno == EACCES || errno == EAGAIN) ? 0 : 1);
  }
  int status{};
  while (::waitpid(child, &status, 0) < 0) {
    if (errno != EINTR) fail_errno("wait lock contender");
  }
  require(WIFEXITED(status) && WEXITSTATUS(status) == 0,
          "conflicting byte-range lock was not rejected");
  lock.l_type = F_UNLCK;
  if (::fcntl(file.value, F_SETLK, &lock) != 0) fail_errno("unlock");
  log << "PASS locks: conflicting fcntl byte range rejected\n";
}

void probe_sync(const fs::path& root, std::ostream& log) {
  const auto path = root / "sync";
  FileDescriptor file(::open(path.c_str(), O_RDWR | O_CREAT | O_EXCL, 0644));
  if (file.value < 0) fail_errno("create sync file");
  write_exact(file.value, "data");
  if (::fdatasync(file.value) != 0) fail_errno("fdatasync");
  if (::fsync(file.value) != 0) fail_errno("fsync");
  FileDescriptor synchronous(::open(path.c_str(), O_WRONLY | O_SYNC));
  if (synchronous.value < 0) fail_errno("open O_SYNC");
  write_exact(synchronous.value, "S");
  FileDescriptor data_sync(::open(path.c_str(), O_WRONLY | O_DSYNC));
  if (data_sync.value < 0) fail_errno("open O_DSYNC");
  write_exact(data_sync.value, "D");
  FileDescriptor directory(::open(root.c_str(), O_RDONLY | O_DIRECTORY));
  if (directory.value < 0) fail_errno("open directory for fsync");
  if (::fsync(directory.value) != 0) fail_errno("directory fsync");
  log << "PASS sync: fsync fdatasync O_SYNC O_DSYNC directory-fsync\n";
}

void run_native_probes(const fs::path& target, std::ostream& log) {
  const auto nonce = std::chrono::steady_clock::now().time_since_epoch().count();
  TemporaryTree tree{target / (".hfs-posix-" + std::to_string(::getpid()) + "-" +
                               std::to_string(nonce))};
  if (::mkdir(tree.path.c_str(), 0700) != 0) fail_errno("create probe root");
  probe_namespace(tree.path, log);
  probe_file(tree.path, log);
  probe_metadata(tree.path, log);
  probe_locks(tree.path, log);
  probe_sync(tree.path, log);
}

bool xfstests_passed(std::string_view output, unsigned expected) {
  if (output.find("Not run:") != std::string_view::npos ||
      output.find("Failures:") != std::string_view::npos ||
      output.find("Interrupted!") != std::string_view::npos) {
    return false;
  }
  constexpr std::string_view prefix = "Passed all ";
  constexpr std::string_view suffix = " tests";
  unsigned completed = 0;
  std::istringstream lines{std::string(output)};
  for (std::string line; std::getline(lines, line);) {
    if (!line.empty() && line.back() == '\r') line.pop_back();
    if (!line.starts_with(prefix) || !line.ends_with(suffix)) continue;
    const auto count_text = std::string_view(line).substr(
        prefix.size(), line.size() - prefix.size() - suffix.size());
    unsigned count = 0;
    const auto [end, error] =
        std::from_chars(count_text.data(), count_text.data() + count_text.size(), count);
    if (error != std::errc{} || end != count_text.data() + count_text.size() ||
        count > expected - std::min(expected, completed)) {
      return false;
    }
    completed += count;
  }
  return completed == expected;
}

std::set<std::string> completed_fsx_operations(const fs::path& path) {
  std::ifstream input(path);
  require(input.good(), "fsx operation record is missing");
  std::set<std::string> completed;
  std::string line;
  while (std::getline(input, line)) {
    if (line.starts_with("skip ")) continue;
    const auto separator = line.find(' ');
    completed.insert(line.substr(0, separator));
  }
  require(input.eof(), "failed while reading fsx operation record");
  return completed;
}

std::map<std::string, std::string> simple_config(const fs::path& path) {
  std::ifstream input(path);
  require(input.good(), "xfstests config is unreadable");
  std::map<std::string, std::string> values;
  std::string line;
  while (std::getline(input, line)) {
    if (line.empty() || line.front() == '#') continue;
    if (line.starts_with("export ")) line.erase(0, 7);
    const auto equals = line.find('=');
    require(equals != std::string::npos && equals != 0,
            "xfstests config must contain simple KEY=value records");
    std::string value = line.substr(equals + 1);
    if (value.size() >= 2 &&
        ((value.front() == '"' && value.back() == '"') ||
         (value.front() == '\'' && value.back() == '\''))) {
      value = value.substr(1, value.size() - 2);
    }
    require(values.emplace(line.substr(0, equals), std::move(value)).second,
            "xfstests config contains a duplicate key");
  }
  return values;
}

std::string unescape_mount(std::string value) {
  const std::array replacements{std::pair{"\\040", " "},
                                std::pair{"\\011", "\t"},
                                std::pair{"\\134", "\\"}};
  for (const auto& [encoded, decoded] : replacements) {
    std::size_t position = 0;
    while ((position = value.find(encoded, position)) != std::string::npos) {
      value.replace(position, std::strlen(encoded), decoded);
      position += std::strlen(decoded);
    }
  }
  return value;
}

std::string mounted_filesystem_type(const fs::path& target) {
  std::ifstream input("/proc/self/mountinfo");
  require(input.good(), "cannot inspect mount namespace");
  const auto canonical = fs::canonical(target).string();
  std::string line;
  while (std::getline(input, line)) {
    const auto fields = split(line, ' ');
    const auto separator = std::find(fields.begin(), fields.end(), "-");
    if (fields.size() < 7 || separator == fields.end() ||
        separator + 1 == fields.end()) {
      continue;
    }
    if (unescape_mount(fields[4]) == canonical) return *(separator + 1);
  }
  fail("target is not an exact mount point in this mount namespace");
}

struct Options {
  fs::path target;
  fs::path xfstests_root;
  fs::path xfstests_config;
  fs::path artifacts;
};

Options parse_options(int argc, char** argv) {
  require(argc >= 2 && std::string_view(argv[1]) == "run",
          "usage: hfs_posix_profile run --target DIR --xfstests-root DIR "
          "--xfstests-config FILE --artifacts NEW_DIR");
  std::map<std::string, fs::path*> destinations{
      {"--target", nullptr}, {"--xfstests-root", nullptr},
      {"--xfstests-config", nullptr}, {"--artifacts", nullptr}};
  Options options;
  destinations["--target"] = &options.target;
  destinations["--xfstests-root"] = &options.xfstests_root;
  destinations["--xfstests-config"] = &options.xfstests_config;
  destinations["--artifacts"] = &options.artifacts;
  for (int index = 2; index < argc; index += 2) {
    require(index + 1 < argc, "profile option lacks a value");
    const auto found = destinations.find(argv[index]);
    require(found != destinations.end(), "unknown profile option");
    require(found->second->empty(), "duplicate profile option");
    *found->second = argv[index + 1];
  }
  require(std::all_of(destinations.begin(), destinations.end(),
                      [](const auto& entry) { return !entry.second->empty(); }),
          "all profile options are required");
  return options;
}

void validate_upstream(const Inventory& inventory, const Options& options,
                       const fs::path& logs) {
  require(fs::is_directory(options.xfstests_root),
          "xfstests root is not a directory");
  auto revision = capture({"/usr/bin/git", "-C", options.xfstests_root.string(),
                           "rev-parse", "HEAD"},
                          options.xfstests_root, logs, "upstream-revision.log");
  require(revision.exit_code == 0 &&
              revision.output.starts_with(metadata(inventory, "upstream_revision")),
          "xfstests checkout is not the pinned revision");
  auto dirty = capture({"/usr/bin/git", "-C", options.xfstests_root.string(), "diff",
                        "--quiet", "HEAD", "--", "check", "common", "src",
                        "ltp/fsx.c", "tests/generic"},
                       options.xfstests_root, logs, "upstream-diff.log");
  require(dirty.exit_code == 0, "xfstests tracked inputs differ from the pin");
  const auto fsx_source = options.xfstests_root / "ltp/fsx.c";
  auto digest = capture({"/usr/bin/sha256sum", fsx_source.string()},
                        options.xfstests_root, logs, "fsx-source-digest.log");
  require(digest.exit_code == 0 &&
              digest.output.starts_with(
                  metadata(inventory, "upstream_fsx_source_sha256")),
          "pinned fsx source digest mismatch");
  unsigned generic_count{};
  for (const auto& entry :
       fs::directory_iterator(options.xfstests_root / "tests/generic")) {
    const auto name = entry.path().filename().string();
    if (entry.is_regular_file() && name.size() == 3 &&
        std::all_of(name.begin(), name.end(), [](unsigned char byte) {
          return std::isdigit(byte) != 0;
        })) {
      ++generic_count;
    }
  }
  require(generic_count ==
              number(metadata(inventory, "upstream_generic_count"),
                     "generic count"),
          "pinned generic test inventory count drifted");
  for (const auto& test : inventory.included) {
    require(fs::is_regular_file(options.xfstests_root / "tests/generic" / test.id),
            "included generic test is missing");
  }
  require(fs::is_regular_file(options.xfstests_root / "check"),
          "xfstests check driver is missing");
  require(::access((options.xfstests_root / "ltp/fsx").c_str(), X_OK) == 0,
          "pinned ltp/fsx has not been built");
}

void run_fsx(const Inventory& inventory, const Options& options,
             const fs::path& artifacts) {
  const auto root = artifacts / "fsx";
  fs::create_directory(root);
  const auto program = options.xfstests_root / "ltp/fsx";
  for (const unsigned seed : inventory.seeds) {
    const auto prefix = "seed-" + std::to_string(seed);
    const auto file = options.target / (".hfs-fsx-" + std::to_string(seed));
    const auto operations = root / (prefix + ".ops");
    std::vector<std::string> command{
        program.string(), "-q", "-a", "-T", "-u", "-z", "-Y", "-C",
        "-I", "-J", "-B", "-E", "-0", "-y", "-c", "97", "-N",
        metadata(inventory, "fsx_operations_per_repetition"), "-l",
        metadata(inventory, "fsx_max_file_bytes"), "-o",
        metadata(inventory, "fsx_max_operation_bytes"), "-S",
        std::to_string(seed), "-P", root.string(),
        "--record-ops=" + operations.string(), file.string()};
    const auto result =
        run_process(std::move(command), options.xfstests_root, {},
                    root / (prefix + ".log"));
    std::error_code remove_error;
    fs::remove(file, remove_error);
    require(result.exit_code == 0, "fsx repetition failed: seed " +
                                       std::to_string(seed));
    const auto completed = completed_fsx_operations(operations);
    for (const auto& [operation, purpose] : inventory.operations) {
      (void)purpose;
      require(completed.contains(operation),
              "fsx seed " + std::to_string(seed) +
                  " did not complete required operation " + operation);
    }
  }
}

void run_xfstests(const Inventory& inventory, const Options& options,
                  const fs::path& artifacts) {
  const auto result_root = fs::absolute(artifacts / "xfstests");
  fs::create_directory(result_root);
  std::vector<std::string> command{
      (options.xfstests_root / "check").string(), "-fuse", "-I",
      metadata(inventory, "xfstests_iterations"), "--exact-order"};
  for (const auto& test : inventory.included) {
    command.push_back("generic/" + test.id);
  }
  const auto result = run_process(
      std::move(command), options.xfstests_root,
      {{"HOST_OPTIONS", fs::absolute(options.xfstests_config).string()},
       {"RESULT_BASE", result_root.string()}, {"LC_ALL", "C"}, {"TZ", "UTC"}},
      artifacts / "xfstests.log");
  const unsigned expected =
      static_cast<unsigned>(inventory.included.size()) *
      number(metadata(inventory, "xfstests_iterations"), "iterations");
  require(result.exit_code == 0 && xfstests_passed(result.output, expected),
          "xfstests did not pass every included case without skips");
}

int self_test(const Inventory& inventory, const fs::path& directory) {
  validate_inventory(inventory, directory);
  const auto root = fs::temp_directory_path() /
                    ("hfs-posix-self-test-" + std::to_string(::getpid()));
  TemporaryTree temporary{root};
  require(fs::create_directory(root), "unable to create self-test directory");
  std::ostringstream probes;
  run_native_probes(root, probes);
  require(probes.str().find("PASS namespace") != std::string::npos &&
              probes.str().find("PASS sync") != std::string::npos,
          "native probe self-test was incomplete");
  require(xfstests_passed("Passed all 44 tests\n", 44),
          "xfstests success parser rejected exact success");
  require(xfstests_passed("Passed all 22 tests\nPassed all 22 tests\n", 44),
          "xfstests success parser rejected complete iteration summaries");
  require(!xfstests_passed("Not run: generic/105\nPassed all 43 tests\n", 44) &&
              !xfstests_passed("Failures: generic/001\nPassed all 44 tests\n", 44) &&
              !xfstests_passed("Passed all 22 tests\n", 44),
          "xfstests result parser accepted a skip or failure");
  const auto delayed = run_process(
      {"/bin/sh", "-c",
       "(sleep 0.05; printf 'Passed all 44 tests\\n') &"},
      root, {}, root / "delayed-output.log");
  require(delayed.exit_code == 0 &&
              delayed.output == "Passed all 44 tests\n" &&
              xfstests_passed(delayed.output, 44),
          "process capture returned before a descendant closed its output");
  const auto operations = root / "operations";
  {
    std::ofstream output(operations);
    for (const auto& [operation, purpose] : inventory.operations) {
      (void)purpose;
      output << operation << " 0x0 0x1 0x1\n";
    }
    output << "skip write 0x0 0x1 0x1\n";
  }
  const auto completed = completed_fsx_operations(operations);
  for (const auto& [operation, purpose] : inventory.operations) {
    (void)purpose;
    require(completed.contains(operation),
            "fsx operation parser lost a completed operation");
  }
  std::cout << "posix profile contract passed: " << inventory.operations.size()
            << " fsx operations, " << inventory.seeds.size() << " seeds, "
            << inventory.included.size() << " xfstests, 797 classified\n";
  return 0;
}

int run_profile(const Inventory& inventory, int argc, char** argv,
                const fs::path& directory) {
  validate_inventory(inventory, directory);
  require(::geteuid() == 0,
          "full xfstests profile requires root in an isolated test environment");
  auto options = parse_options(argc, argv);
  options.target = fs::canonical(options.target);
  options.xfstests_root = fs::canonical(options.xfstests_root);
  options.xfstests_config = fs::canonical(options.xfstests_config);
  options.artifacts = fs::absolute(options.artifacts);
  require(!fs::exists(options.artifacts),
          "artifact directory already exists; results are immutable");
  require(fs::create_directory(options.artifacts),
          "unable to create artifact directory");
  require(mounted_filesystem_type(options.target) ==
              metadata(inventory, "required_fstype"),
          "profile target is not a fuse.harnessfs mount");
  const auto config = simple_config(options.xfstests_config);
  require(config.contains("FSTYP") && config.at("FSTYP") == "fuse" &&
              config.contains("FUSE_SUBTYP") &&
              config.at("FUSE_SUBTYP") == ".harnessfs" &&
              config.contains("TEST_DIR") &&
              fs::canonical(config.at("TEST_DIR")) == options.target,
          "xfstests config does not bind the exact HarnessFS target");
  validate_upstream(inventory, options, options.artifacts);
  {
    std::ofstream probe_log(options.artifacts / "native-probes.log");
    require(probe_log.good(), "unable to create native probe log");
    run_native_probes(options.target, probe_log);
  }
  run_fsx(inventory, options, options.artifacts);
  run_xfstests(inventory, options, options.artifacts);
  {
    std::ofstream summary(options.artifacts / "summary.tsv");
    summary << "status\tpass\n"
            << "upstream_revision\t"
            << metadata(inventory, "upstream_revision") << '\n'
            << "fsx_repetitions\t" << inventory.seeds.size() << '\n'
            << "fsx_operations_each\t"
            << metadata(inventory, "fsx_operations_per_repetition") << '\n'
            << "xfstests_cases\t" << inventory.included.size() << '\n'
            << "xfstests_iterations\t"
            << metadata(inventory, "xfstests_iterations") << '\n';
    require(summary.good(), "unable to write profile summary");
  }
  std::cout << "HarnessFS POSIX profile passed; artifacts="
            << options.artifacts << '\n';
  return 0;
}

}  // namespace

int main(int argc, char** argv) {
  try {
    const fs::path inventory_directory(HFS_POSIX_INVENTORY_DIR);
    const auto inventory = load_inventory(inventory_directory);
    if (argc == 1 || (argc == 2 && std::string_view(argv[1]) == "--self-test")) {
      return self_test(inventory, inventory_directory);
    }
    return run_profile(inventory, argc, argv, inventory_directory);
  } catch (const std::exception& error) {
    std::cerr << "posix-profile: " << error.what() << '\n';
    return 1;
  }
}
