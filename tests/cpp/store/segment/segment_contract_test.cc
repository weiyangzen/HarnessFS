#include <harnessfs/store/segment/segment.hpp>

#include <algorithm>
#include <array>
#include <cerrno>
#include <cstddef>
#include <cstdint>
#include <cstdlib>
#include <filesystem>
#include <iostream>
#include <span>
#include <string>
#include <string_view>
#include <system_error>
#include <utility>
#include <vector>

#include <fcntl.h>
#include <sys/stat.h>
#include <sys/types.h>
#include <unistd.h>

namespace segment = harnessfs::store::segment;

namespace {

int failures = 0;

void expect(bool condition, std::string_view message) {
  if (!condition) {
    std::cerr << "FAIL: " << message << '\n';
    ++failures;
  }
}

class TemporaryDirectory {
 public:
  TemporaryDirectory() {
    std::array<char, 64> pattern{};
    constexpr std::string_view prefix = "/tmp/hfs-segment-contract-XXXXXX";
    std::copy(prefix.begin(), prefix.end(), pattern.begin());
    const auto result = ::mkdtemp(pattern.data());
    if (result == nullptr) {
      std::cerr << "mkdtemp failed: " << errno << '\n';
      std::exit(2);
    }
    path_ = result;
  }

  ~TemporaryDirectory() {
    std::error_code error;
    std::filesystem::remove_all(path_, error);
  }

  TemporaryDirectory(const TemporaryDirectory&) = delete;
  TemporaryDirectory& operator=(const TemporaryDirectory&) = delete;

  [[nodiscard]] const std::filesystem::path& path() const noexcept {
    return path_;
  }

 private:
  std::filesystem::path path_;
};

segment::RecordId id(std::uint8_t seed) {
  segment::RecordId result{};
  for (std::size_t index = 0; index != result.size(); ++index) {
    result[index] = static_cast<segment::Byte>(seed + index * 17U);
  }
  return result;
}

segment::Bytes bytes(std::size_t size, std::uint8_t seed) {
  segment::Bytes result(size);
  for (std::size_t index = 0; index != result.size(); ++index) {
    result[index] = static_cast<segment::Byte>(seed + index * 29U + index / 7U);
  }
  return result;
}

bool mutate(const std::filesystem::path& path, std::uint64_t offset,
            bool restore_read_only) {
  if (restore_read_only && ::chmod(path.c_str(), 0644) != 0) {
    return false;
  }
  const int descriptor = ::open(path.c_str(), O_RDWR | O_CLOEXEC);
  if (descriptor < 0) {
    return false;
  }
  segment::Byte value = 0;
  const bool read = ::pread(descriptor, &value, 1, static_cast<off_t>(offset)) == 1;
  value ^= 0x80U;
  const bool written =
      read && ::pwrite(descriptor, &value, 1, static_cast<off_t>(offset)) == 1;
  const bool synced = written && ::fsync(descriptor) == 0;
  ::close(descriptor);
  if (restore_read_only && ::chmod(path.c_str(), 0444) != 0) {
    return false;
  }
  return synced;
}

std::array<segment::Byte, 4> read_magic(const std::filesystem::path& path,
                                        std::uint64_t offset) {
  std::array<segment::Byte, 4> result{};
  const int descriptor = ::open(path.c_str(), O_RDONLY | O_CLOEXEC);
  if (descriptor >= 0) {
    static_cast<void>(
        ::pread(descriptor, result.data(), result.size(), static_cast<off_t>(offset)));
    ::close(descriptor);
  }
  return result;
}

segment::SealInfo write_one(const std::filesystem::path& directory,
                            std::uint64_t segment_id,
                            const segment::RecordId& record_id,
                            std::span<const segment::Byte> payload,
                            segment::RecordLocator* locator = nullptr) {
  auto writer = segment::SegmentWriter::create(directory, segment_id);
  expect(static_cast<bool>(writer), "one-record writer is created");
  if (!writer) {
    return {};
  }
  auto appended = writer.value().append(record_id, payload);
  expect(static_cast<bool>(appended), "one-record append succeeds");
  if (!appended) {
    return {};
  }
  if (locator != nullptr) {
    *locator = appended.value();
  }
  auto sealed = writer.value().seal();
  expect(static_cast<bool>(sealed), "one-record segment seals");
  return sealed ? sealed.value() : segment::SealInfo{};
}

void healthy_round_trip_and_visibility() {
  TemporaryDirectory directory;
  const auto first_id = id(3);
  const auto second_id = id(91);
  const auto first_payload = bytes(73'919, 11);
  segment::Bytes second_payload{0, 1, 0, 2, 0, 3, 0xff, 0, 4};

  auto writer = segment::SegmentWriter::create(directory.path(), 0x2a);
  expect(static_cast<bool>(writer), "writer creates a private temporary file");
  if (!writer) {
    return;
  }
  const auto temporary_path = writer.value().temporary_path();
  expect(std::filesystem::exists(temporary_path), "temporary append object exists");
  expect(temporary_path.extension() != ".hfsseg",
         "temporary append object has no sealed extension");

  auto first = writer.value().append(first_id, first_payload);
  auto second = writer.value().append(second_id, second_payload);
  expect(static_cast<bool>(first) && static_cast<bool>(second),
         "multiple records append to one segment");
  expect(first && second && first.value().sequence == 0 &&
             second.value().sequence == 1,
         "append assigns ordered index sequences");

  auto duplicate = writer.value().append(first_id, first_payload);
  expect(!duplicate && duplicate.error().code == segment::SegmentErrc::duplicate_record,
         "duplicate record identity is rejected");
  auto empty = writer.value().append(id(101), {});
  expect(!empty && empty.error().code == segment::SegmentErrc::invalid_argument,
         "empty records are rejected");

  auto before = segment::SegmentReader::discover(directory.path());
  expect(before && before.value().empty(),
         "incomplete temporary objects are invisible to discovery");
  auto temporary_reader = segment::SegmentReader::open(temporary_path);
  expect(!temporary_reader &&
             temporary_reader.error().code == segment::SegmentErrc::incomplete_segment,
         "a temporary object cannot be opened as a sealed segment");

  auto sealed = writer.value().seal();
  expect(static_cast<bool>(sealed), "healthy temporary segment seals");
  if (!sealed || !first || !second) {
    return;
  }
  expect(sealed.value().record_count == 2 &&
             sealed.value().size <= segment::kMaximumSegmentSize,
         "seal reports bounded immutable segment geometry");
  expect(!std::filesystem::exists(temporary_path) &&
             std::filesystem::exists(sealed.value().path),
         "seal atomically replaces temporary visibility with final visibility");
  struct stat metadata {};
  expect(::stat(sealed.value().path.c_str(), &metadata) == 0 &&
             (metadata.st_mode & (S_IWUSR | S_IWGRP | S_IWOTH)) == 0,
         "sealed segment is read-only");

  auto after = segment::SegmentReader::discover(directory.path());
  expect(after && after.value() ==
                      std::vector<std::filesystem::path>{sealed.value().path},
         "discovery returns exactly the sealed segment");
  auto reader = segment::SegmentReader::open(sealed.value().path);
  expect(static_cast<bool>(reader), "sealed segment validates and opens");
  if (!reader) {
    return;
  }
  expect(reader.value().segment_id() == 0x2a &&
             reader.value().records().size() == 2 &&
             reader.value().size() == sealed.value().size,
         "reader exposes the validated footer index");
  auto first_read = reader.value().read(first_id);
  auto second_read = reader.value().read(second.value());
  expect(first_read && first_read.value() == first_payload,
         "healthy append reads byte-identically by record identity");
  expect(second_read && second_read.value() == second_payload,
         "healthy append reads byte-identically by locator");
  auto missing = reader.value().read(id(207));
  expect(!missing && missing.error().code == segment::SegmentErrc::not_found,
         "missing record lookup fails explicitly");
  auto forged = second.value();
  ++forged.payload_offset;
  auto forged_read = reader.value().read(forged);
  expect(!forged_read &&
             forged_read.error().code == segment::SegmentErrc::invalid_argument,
         "untrusted locators cannot redirect reads");

  expect(read_magic(sealed.value().path, first.value().header_offset) ==
             std::array<segment::Byte, 4>{'H', 'F', 'S', 'R'} &&
             read_magic(sealed.value().path,
                        first.value().payload_offset +
                            first.value().payload_length) ==
                 std::array<segment::Byte, 4>{'H', 'F', 'S', 'E'},
         "checksummed record headers and footers delimit every sealed record");

  auto replacement = segment::SegmentWriter::create(directory.path(), 0x2a);
  expect(!replacement &&
             replacement.error().code == segment::SegmentErrc::already_exists,
         "a sealed segment cannot be reopened for append");
}

void corruption_is_rejected_before_bytes_return() {
  TemporaryDirectory directory;

  const auto temporary_payload = bytes(4097, 1);
  auto temporary_writer = segment::SegmentWriter::create(directory.path(), 1);
  expect(static_cast<bool>(temporary_writer), "corruption test writer creates");
  if (temporary_writer) {
    auto locator = temporary_writer.value().append(id(1), temporary_payload);
    expect(static_cast<bool>(locator), "corruption test append succeeds");
    if (locator) {
      expect(mutate(temporary_writer.value().temporary_path(),
                    locator.value().payload_offset + 3, false),
             "temporary payload is fault-injected");
      auto seal = temporary_writer.value().seal();
      expect(static_cast<bool>(seal),
             "seal() performs zero payload read-back and publishes without re-reading payload");
      if (seal) {
        auto reader = segment::SegmentReader::open(seal.value().path);
        expect(static_cast<bool>(reader),
               "zero-readback sealed segment opens index cleanly");
        if (reader) {
          auto read = reader.value().read(id(1));
          expect(!read &&
                     read.error().code ==
                         segment::SegmentErrc::payload_checksum_mismatch,
                 "SegmentReader::read() detects payload corruption in single pread");
        }
      }
    }
  }

  segment::RecordLocator header_locator;
  const auto header_info = write_one(directory.path(), 2, id(2), bytes(257, 2),
                                     &header_locator);
  if (!header_info.path.empty()) {
    expect(mutate(header_info.path, header_locator.header_offset + 20, true),
           "sealed record header is fault-injected");
    auto reader = segment::SegmentReader::open(header_info.path);
    expect(!reader && reader.error().code ==
                          segment::SegmentErrc::header_checksum_mismatch,
           "record header corruption is rejected while opening the index");
  }

  segment::RecordLocator payload_locator;
  const auto original_payload = bytes(8193, 3);
  const auto payload_info = write_one(directory.path(), 3, id(3), original_payload,
                                      &payload_locator);
  if (!payload_info.path.empty()) {
    auto reader_before_corruption = segment::SegmentReader::open(payload_info.path);
    expect(static_cast<bool>(reader_before_corruption),
           "payload segment opens before fault injection");
    expect(mutate(payload_info.path, payload_locator.payload_offset + 4000, true),
           "sealed payload is fault-injected");
    auto reader_after_corruption = segment::SegmentReader::open(payload_info.path);
    expect(static_cast<bool>(reader_after_corruption),
           "payload corruption does not masquerade as index corruption");
    if (reader_before_corruption) {
      auto result = reader_before_corruption.value().read(id(3));
      expect(!result && result.error().code ==
                            segment::SegmentErrc::payload_checksum_mismatch,
             "an already-open reader detects payload corruption before return");
    }
    if (reader_after_corruption) {
      auto result = reader_after_corruption.value().read(id(3));
      expect(!result && result.error().code ==
                            segment::SegmentErrc::payload_checksum_mismatch,
             "a newly-opened reader returns no corrupted payload bytes");
    }
  }

  segment::RecordLocator footer_locator;
  const auto footer_info = write_one(directory.path(), 4, id(4), bytes(513, 4),
                                     &footer_locator);
  if (!footer_info.path.empty()) {
    expect(mutate(footer_info.path,
                  footer_locator.payload_offset + footer_locator.payload_length + 9,
                  true),
           "record footer is fault-injected");
    auto reader = segment::SegmentReader::open(footer_info.path);
    expect(!reader && reader.error().code ==
                          segment::SegmentErrc::footer_checksum_mismatch,
           "record footer corruption is rejected");
  }

  segment::RecordLocator index_locator;
  const auto index_info = write_one(directory.path(), 5, id(5), bytes(129, 5),
                                    &index_locator);
  if (!index_info.path.empty()) {
    const auto index_offset = index_locator.payload_offset +
                              index_locator.payload_length +
                              segment::kRecordFooterSize;
    expect(mutate(index_info.path, index_offset + 2, true),
           "footer index is fault-injected");
    auto reader = segment::SegmentReader::open(index_info.path);
    expect(!reader && reader.error().code ==
                          segment::SegmentErrc::index_checksum_mismatch,
           "footer-index corruption is rejected before lookup");
  }
}

void bounds_cleanup_and_atomic_no_replace() {
  TemporaryDirectory directory;
  segment::RecordId zero{};
  expect(!segment::SegmentWriter::create(directory.path(), 0),
         "zero segment identity is rejected");

  const auto too_large = bytes(
      static_cast<std::size_t>(segment::kMaximumRecordSize) + 1, 7);
  auto limits = segment::SegmentWriter::create(directory.path(), 10);
  expect(static_cast<bool>(limits), "bounds writer creates");
  if (limits) {
    auto invalid_id = limits.value().append(zero, std::span(too_large).first(1));
    expect(!invalid_id &&
               invalid_id.error().code == segment::SegmentErrc::invalid_argument,
           "zero record identity is rejected");
    auto oversized = limits.value().append(id(10), too_large);
    expect(!oversized &&
               oversized.error().code == segment::SegmentErrc::record_too_large,
           "records larger than 4 MiB are rejected");
    auto empty_seal = limits.value().seal();
    expect(!empty_seal &&
               empty_seal.error().code == segment::SegmentErrc::invalid_argument,
           "empty segments cannot become visible");
    const auto path = limits.value().temporary_path();
    auto status = limits.value().abort();
    expect(static_cast<bool>(status) && !std::filesystem::exists(path),
           "abort removes an incomplete temporary object");
  }

  std::filesystem::path abandoned;
  {
    auto writer = segment::SegmentWriter::create(directory.path(), 11);
    expect(static_cast<bool>(writer), "destructor cleanup writer creates");
    if (writer) {
      abandoned = writer.value().temporary_path();
      expect(writer.value().append(id(11), bytes(32, 11)).has_value(),
             "destructor cleanup append succeeds");
    }
  }
  expect(!std::filesystem::exists(abandoned),
         "orderly writer destruction removes its temporary file");

  auto first = segment::SegmentWriter::create(directory.path(), 12);
  auto second = segment::SegmentWriter::create(directory.path(), 12);
  expect(first && second, "concurrent temporary writers may race safely");
  if (first && second) {
    expect(first.value().append(id(12), bytes(64, 12)).has_value() &&
               second.value().append(id(13), bytes(65, 13)).has_value(),
           "racing writers append privately");
    auto first_seal = first.value().seal();
    auto second_seal = second.value().seal();
    expect(first_seal && !second_seal &&
               second_seal.error().code == segment::SegmentErrc::already_exists,
           "atomic sealing never overwrites an existing immutable segment");
    if (first_seal) {
      auto reader = segment::SegmentReader::open(first_seal.value().path);
      auto result = reader ? reader.value().read(id(12))
                           : segment::Result<segment::Bytes>::failure(
                                 segment::SegmentErrc::io_error);
      expect(result && result.value() == bytes(64, 12),
             "the winning atomic publication remains byte-identical");
    }
  }
}

}  // namespace

int main() {
  healthy_round_trip_and_visibility();
  corruption_is_rejected_before_bytes_return();
  bounds_cleanup_and_atomic_no_replace();
  if (failures != 0) {
    std::cerr << failures << " segment contract assertion(s) failed\n";
    return 1;
  }
  std::cout << "segment append/seal/read contract passed\n";
  return 0;
}
