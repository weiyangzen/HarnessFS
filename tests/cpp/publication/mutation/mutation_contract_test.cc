#include <harnessfs/file/mutation/mutation.hpp>

#include <algorithm>
#include <array>
#include <atomic>
#include <cstdint>
#include <iostream>
#include <map>
#include <span>
#include <string>
#include <thread>
#include <utility>
#include <vector>

namespace {

namespace core = harnessfs::file::core;
namespace mutation = harnessfs::file::mutation;

int failures = 0;

void expect(bool condition, const std::string& description) {
  if (!condition) {
    std::cerr << "FAIL: " << description << '\n';
    ++failures;
  }
}

core::Bytes bytes(std::string value) {
  return core::Bytes(value.begin(), value.end());
}

core::Bytes zeros(std::size_t count) { return core::Bytes(count, 0); }

mutation::OperationId operation(std::uint64_t value) {
  mutation::OperationId result{};
  for (std::size_t index = 0; index != 8; ++index) {
    result[index] = static_cast<core::Byte>(value >> (index * 8U));
  }
  return result;
}

class Hasher {
 public:
  explicit Hasher(std::uint64_t tag)
      : lanes_{0xcbf29ce484222325ULL ^ tag,
               0x9e3779b97f4a7c15ULL + tag,
               0x94d049bb133111ebULL ^ (tag << 1U),
               0x2545f4914f6cdd1dULL + (tag << 2U)} {}

  void byte(core::Byte value) {
    for (std::size_t lane = 0; lane != lanes_.size(); ++lane) {
      lanes_[lane] ^= static_cast<std::uint64_t>(value + lane * 37U);
      lanes_[lane] *= 0x100000001b3ULL + lane * 2U;
      lanes_[lane] ^= lanes_[lane] >> 29U;
    }
  }

  void u64(std::uint64_t value) {
    for (unsigned shift = 0; shift != 64; shift += 8) {
      byte(static_cast<core::Byte>(value >> shift));
    }
  }

  void object(const core::ObjectId& value) {
    for (const auto element : value) {
      byte(element);
    }
  }

  void data(std::span<const core::Byte> value) {
    u64(value.size());
    for (const auto element : value) {
      byte(element);
    }
  }

  core::ObjectId finish() const {
    core::ObjectId result{};
    for (std::size_t lane = 0; lane != lanes_.size(); ++lane) {
      for (std::size_t index = 0; index != 8; ++index) {
        result[lane * 8 + index] =
            static_cast<core::Byte>(lanes_[lane] >> (index * 8U));
      }
    }
    return result;
  }

 private:
  std::array<std::uint64_t, 4> lanes_;
};

class TestIntegrity final : public mutation::IntegrityProvider {
 public:
  core::Result<core::ExtentObject> seal_extent(
      core::Bytes payload) override {
    Hasher content(1);
    content.data(payload);
    Hasher root(2);
    root.data(payload);
    core::ExtentObject object{{content.finish(), 1}, root.finish(),
                              std::move(payload)};
    objects_[object.key] = object;
    return core::Result<core::ExtentObject>::success(std::move(object));
  }

  core::Result<core::ObjectId> identify_manifest(
      const mutation::MutationManifest& manifest) override {
    Hasher hash(3);
    hash.u64(manifest.data.logical_size);
    hash.u64(manifest.data.leaves.size());
    for (const auto& leaf : manifest.data.leaves) {
      hash.object(leaf.extent.content_id);
      hash.u64(leaf.extent.object_generation);
      hash.u64(leaf.logical_offset);
      hash.u64(leaf.logical_length);
      hash.object(leaf.content_root);
    }
    hash.u64(manifest.allocations.size());
    for (const auto& range : manifest.allocations) {
      hash.u64(range.offset);
      hash.u64(range.length);
    }
    return core::Result<core::ObjectId>::success(hash.finish());
  }

  void register_objects(core::PublicationCore& publication) const {
    for (const auto& [key, object] : objects_) {
      (void)key;
      const auto registered = publication.register_extent(object);
      expect(static_cast<bool>(registered),
             "reference publication accepts mutation extent");
    }
  }

 private:
  std::map<core::ObjectKey, core::ExtentObject> objects_;
};

mutation::MutationCoordinator new_coordinator(
    TestIntegrity& integrity, mutation::MutationConfig config = {}) {
  auto created = mutation::MutationCoordinator::create(integrity, config);
  expect(static_cast<bool>(created), "valid mutation coordinator creates");
  return created ? std::move(created).value()
                 : mutation::MutationCoordinator{};
}

struct Fixture {
  TestIntegrity integrity;
  mutation::MutationCoordinator coordinator;
  core::WriteAuthority writer;
  std::uint64_t next_operation{1};
  std::uint64_t inode{17};
  std::array<std::uint64_t, 2> domains{11, 12};

  explicit Fixture(core::Bytes initial = {})
      : coordinator(new_coordinator(integrity)) {
    auto authority = coordinator.acquire_write(inode);
    expect(static_cast<bool>(authority), "fixture writer acquires");
    if (!authority) {
      return;
    }
    writer = authority.value();
    auto opened = coordinator.synchronized_open_truncate(
        operation(next_operation++), inode, writer, domains, domains);
    expect(static_cast<bool>(opened), "fixture empty generation publishes");
    if (!initial.empty()) {
      auto written = coordinator.synchronized_write(
          operation(next_operation++),
          mutation::MutationRequest::sparse_write(inode, 0,
                                                  std::move(initial)),
          writer, domains, domains);
      expect(static_cast<bool>(written), "fixture initial bytes publish");
    }
  }

  mutation::Result<mutation::CommitResult> sync(
      mutation::MutationRequest request) {
    return coordinator.synchronize(operation(next_operation++),
                                   std::move(request), writer, domains,
                                   domains);
  }
};

void synchronized_open_append_sparse_and_truncate() {
  TestIntegrity integrity;
  auto coordinator = new_coordinator(integrity);
  constexpr std::uint64_t inode = 41;
  const std::array<std::uint64_t, 2> domains{1, 2};
  const std::array<std::uint64_t, 1> first_receipt{1};
  auto writer = coordinator.acquire_write(inode);
  expect(static_cast<bool>(writer), "O_TRUNC writer acquires");
  if (!writer) {
    return;
  }

  const auto open_id = operation(1);
  auto incomplete = coordinator.synchronized_open_truncate(
      open_id, inode, writer.value(), domains, first_receipt);
  expect(!incomplete &&
             incomplete.error().publication.code ==
                 core::PublicationErrc::incomplete_protection &&
             !coordinator.visible(inode),
         "O_TRUNC cannot return before the zero generation is protected");
  const std::array<std::uint64_t, 1> final_receipt{2};
  auto opened = coordinator.synchronized_open_truncate(
      open_id, inode, writer.value(), domains, final_receipt);
  expect(opened && opened.value().visible.generation.data_generation == 1 &&
             opened.value().visible.generation.manifest.logical_size == 0,
         "O_TRUNC retry publishes exactly one zero-length generation");
  auto open_retry = coordinator.synchronized_open_truncate(
      open_id, inode, writer.value(), domains, domains);
  expect(open_retry && open_retry.value().replayed &&
             open_retry.value().visible.generation.data_generation == 1,
         "lost successful O_TRUNC reply replays without another generation");

  auto sparse = coordinator.synchronized_write(
      operation(2),
      mutation::MutationRequest::sparse_write(inode, 4, bytes("AB")),
      writer.value(), domains, domains);
  auto sparse_read = coordinator.read(inode, 0, 6);
  auto sparse_expected = zeros(4);
  sparse_expected.insert(sparse_expected.end(), {'A', 'B'});
  expect(sparse && sparse_read && sparse_read.value() == sparse_expected &&
             sparse.value().visible.allocations ==
                 std::vector<mutation::AllocationRange>{{4, 2}},
         "sparse write leaves a zero, unallocated gap and one atomic map");
  const auto preserved =
      sparse.value().visible.generation.manifest.leaves.front().extent;

  auto appended = coordinator.synchronized_write(
      operation(3), mutation::MutationRequest::append(inode, bytes("CD")),
      writer.value(), domains, domains);
  auto append_read = coordinator.read(inode, 0, 8);
  sparse_expected.insert(sparse_expected.end(), {'C', 'D'});
  expect(appended && append_read && append_read.value() == sparse_expected &&
             appended.value().visible.generation.manifest.leaves.front()
                     .extent == preserved,
         "append uses the committed EOF and preserves untouched extent identity");

  auto shrunk = coordinator.synchronize(
      operation(4), mutation::MutationRequest::truncate(inode, 5),
      writer.value(), domains, domains);
  auto shrink_read = coordinator.read(inode, 0, 8);
  expect(shrunk && shrink_read &&
             shrink_read.value() == core::Bytes({0, 0, 0, 0, 'A'}) &&
             shrunk.value().visible.allocations ==
                 std::vector<mutation::AllocationRange>{{4, 1}},
         "truncate shrink cuts bytes and allocation in one generation");
  auto expanded = coordinator.synchronize(
      operation(5), mutation::MutationRequest::truncate(inode, 9),
      writer.value(), domains, domains);
  auto expand_read = coordinator.read(inode, 0, 9);
  auto expanded_expected = core::Bytes({0, 0, 0, 0, 'A'});
  expanded_expected.insert(expanded_expected.end(), 4, 0);
  expect(expanded && expand_read && expand_read.value() == expanded_expected &&
             expanded.value().visible.allocations ==
                 std::vector<mutation::AllocationRange>{{4, 1}},
         "truncate expansion exposes zeros without claiming allocation");
  auto empty_write = coordinator.synchronized_write(
      operation(6),
      mutation::MutationRequest::sparse_write(inode, UINT64_MAX, {}),
      writer.value(), domains, domains);
  expect(empty_write &&
             empty_write.value().visible.generation.manifest.logical_size == 9 &&
             empty_write.value().visible.allocations ==
                 std::vector<mutation::AllocationRange>{{4, 1}},
         "zero-length sparse write does not extend EOF or allocation");
}

void all_supported_fallocate_modes_and_boundaries() {
  Fixture fixture(bytes("abcdef"));
  auto allocated = fixture.sync(mutation::MutationRequest::fallocate(
      fixture.inode, 8, 3, mutation::FallocateMode::allocate));
  auto allocation_read = fixture.coordinator.read(fixture.inode, 0, 11);
  auto expected = bytes("abcdef");
  expected.insert(expected.end(), 5, 0);
  expect(allocated && allocation_read && allocation_read.value() == expected &&
             allocated.value().visible.allocations ==
                 std::vector<mutation::AllocationRange>{{0, 6}, {8, 3}},
         "default fallocate extends size and reserves a zero-safe range");

  auto kept = fixture.sync(mutation::MutationRequest::fallocate(
      fixture.inode, 20, 2, mutation::FallocateMode::keep_size));
  expect(kept && kept.value().visible.generation.manifest.logical_size == 11 &&
             kept.value().visible.allocations.back() ==
                 mutation::AllocationRange{20, 2},
         "KEEP_SIZE preserves EOF while reserving logical and raw admission");

  auto punched = fixture.sync(mutation::MutationRequest::fallocate(
      fixture.inode, 1, 3,
      mutation::FallocateMode::punch_hole |
          mutation::FallocateMode::keep_size));
  auto punch_read = fixture.coordinator.read(fixture.inode, 0, 6);
  expect(punched && punch_read &&
             punch_read.value() == core::Bytes({'a', 0, 0, 0, 'e', 'f'}) &&
             punched.value().visible.generation.manifest.logical_size == 11,
         "PUNCH_HOLE|KEEP_SIZE removes data and allocation without changing EOF");

  auto zeroed = fixture.sync(mutation::MutationRequest::fallocate(
      fixture.inode, 4, 2, mutation::FallocateMode::zero_range));
  auto zero_read = fixture.coordinator.read(fixture.inode, 0, 6);
  expect(zeroed && zero_read &&
             zero_read.value() == core::Bytes({'a', 0, 0, 0, 0, 0}) &&
             zeroed.value().visible.allocations.front() ==
                 mutation::AllocationRange{0, 1},
         "ZERO_RANGE replaces covered data with allocated zeros");
  auto zero_kept = fixture.sync(mutation::MutationRequest::fallocate(
      fixture.inode, 30, 2,
      mutation::FallocateMode::zero_range |
          mutation::FallocateMode::keep_size));
  expect(zero_kept &&
             zero_kept.value().visible.generation.manifest.logical_size == 11 &&
             zero_kept.value().visible.allocations.back() ==
                 mutation::AllocationRange{30, 2},
         "ZERO_RANGE|KEEP_SIZE reserves zeros beyond unchanged EOF");

  Fixture shifting(bytes("abcdef"));
  auto collapsed = shifting.sync(mutation::MutationRequest::fallocate(
      shifting.inode, 2, 2, mutation::FallocateMode::collapse_range));
  auto collapse_read = shifting.coordinator.read(shifting.inode, 0, 4);
  expect(collapsed && collapse_read && collapse_read.value() == bytes("abef") &&
             collapsed.value().visible.allocations ==
                 std::vector<mutation::AllocationRange>{{0, 4}},
         "COLLAPSE_RANGE shifts data and allocation left together");
  auto inserted = shifting.sync(mutation::MutationRequest::fallocate(
      shifting.inode, 2, 2, mutation::FallocateMode::insert_range));
  auto insert_read = shifting.coordinator.read(shifting.inode, 0, 6);
  expect(inserted && insert_read &&
             insert_read.value() ==
                 core::Bytes({'a', 'b', 0, 0, 'e', 'f'}) &&
             inserted.value().visible.allocations ==
                 std::vector<mutation::AllocationRange>{{0, 2}, {4, 2}},
         "INSERT_RANGE shifts old bytes and inserts an unallocated hole");

  const auto before_invalid =
      shifting.coordinator.canonical_publication_bytes();
  const std::array invalid_requests{
      mutation::MutationRequest::fallocate(
          shifting.inode, 0, 1, mutation::FallocateMode::punch_hole),
      mutation::MutationRequest::fallocate(
          shifting.inode, 0, 1,
          mutation::FallocateMode::collapse_range |
              mutation::FallocateMode::keep_size),
      mutation::MutationRequest::fallocate(
          shifting.inode, 0, 0, mutation::FallocateMode::allocate),
      mutation::MutationRequest::fallocate(
          shifting.inode, 5, 1, mutation::FallocateMode::collapse_range),
      mutation::MutationRequest::fallocate(
          shifting.inode, 6, 1, mutation::FallocateMode::insert_range)};
  for (std::size_t index = 0; index != invalid_requests.size(); ++index) {
    const auto rejected = shifting.coordinator.prepare(
        operation(100 + index), invalid_requests[index], shifting.writer,
        shifting.domains);
    expect(!rejected, "invalid fallocate boundary or flag set is rejected");
  }
  expect(shifting.coordinator.canonical_publication_bytes() == before_invalid,
         "rejected fallocate requests stage no intermediate state");

  const auto overflowing_write = shifting.coordinator.prepare(
      operation(200),
      mutation::MutationRequest::sparse_write(shifting.inode, UINT64_MAX,
                                              bytes("xx")),
      shifting.writer, shifting.domains);
  const auto overflowing_fallocate = shifting.coordinator.prepare(
      operation(201),
      mutation::MutationRequest::fallocate(
          shifting.inode, UINT64_MAX, 2,
          mutation::FallocateMode::allocate),
      shifting.writer, shifting.domains);
  expect(!overflowing_write && !overflowing_fallocate &&
             overflowing_write.error().code ==
                 mutation::MutationErrc::range_overflow &&
             overflowing_fallocate.error().code ==
                 mutation::MutationErrc::range_overflow &&
             shifting.coordinator.canonical_publication_bytes() == before_invalid,
         "offset-plus-length overflow fails before staging");
}

void retry_fencing_abort_and_admission() {
  Fixture fixture(bytes("old"));
  const auto id = operation(50);
  const auto request =
      mutation::MutationRequest::sparse_write(fixture.inode, 0, bytes("new"));
  auto prepared = fixture.coordinator.prepare(id, request, fixture.writer,
                                              fixture.domains);
  auto repeated = fixture.coordinator.prepare(id, request, fixture.writer,
                                              fixture.domains);
  expect(prepared && repeated && repeated.value().replayed &&
             prepared.value().stage == repeated.value().stage,
         "same operation retry reuses one immutable staged generation");
  auto conflict = fixture.coordinator.prepare(
      id,
      mutation::MutationRequest::sparse_write(fixture.inode, 0, bytes("bad")),
      fixture.writer, fixture.domains);
  expect(!conflict &&
             conflict.error().code == mutation::MutationErrc::operation_conflict,
         "one operation ID cannot be rebound to different bytes");
  auto first = fixture.coordinator.record_receipt(id, 11);
  auto duplicate = fixture.coordinator.record_receipt(id, 11);
  const auto before_incomplete = fixture.coordinator.visible(fixture.inode);
  auto incomplete = fixture.coordinator.commit(id);
  const auto after_incomplete = fixture.coordinator.visible(fixture.inode);
  expect(first && first.value() && duplicate && !duplicate.value() &&
             !incomplete && before_incomplete && after_incomplete &&
             before_incomplete.value() == after_incomplete.value(),
         "receipt and premature publish retries leave the old view intact");
  expect(static_cast<bool>(fixture.coordinator.record_receipt(id, 12)),
         "final receipt records");
  auto committed = fixture.coordinator.commit(id);
  auto commit_retry = fixture.coordinator.commit(id);
  expect(committed && commit_retry && commit_retry.value().replayed &&
             committed.value().visible.generation.data_generation ==
                 commit_retry.value().visible.generation.data_generation,
         "lost commit reply deduplicates to the original generation");

  const auto stale_id = operation(51);
  auto stale = fixture.coordinator.prepare(
      stale_id, mutation::MutationRequest::append(fixture.inode, bytes("!")),
      fixture.writer, fixture.domains);
  auto replacement = fixture.coordinator.acquire_write(fixture.inode);
  expect(stale && replacement &&
             static_cast<bool>(fixture.coordinator.record_receipt(stale_id, 11)) &&
             static_cast<bool>(fixture.coordinator.record_receipt(stale_id, 12)),
         "stale-authority candidate reaches fully protected state");
  const auto before_stale = fixture.coordinator.visible(fixture.inode);
  auto fenced = fixture.coordinator.commit(stale_id);
  const auto after_stale = fixture.coordinator.visible(fixture.inode);
  expect(!fenced &&
             fenced.error().publication.code ==
                 core::PublicationErrc::stale_write_epoch &&
             before_stale && after_stale &&
             before_stale.value() == after_stale.value(),
         "new writer epoch fences a fully durable old candidate atomically");
  auto aborted = fixture.coordinator.abort(stale_id);
  auto abort_retry = fixture.coordinator.abort(stale_id);
  expect(aborted && aborted.value() && abort_retry && !abort_retry.value(),
         "aborting a staged mutation is idempotent");

  TestIntegrity limited_integrity;
  mutation::MutationConfig limited_config;
  limited_config.maximum_file_size = 16;
  limited_config.maximum_logical_allocation = 5;
  limited_config.maximum_raw_allocation = 8;
  limited_config.raw_bytes_per_logical_byte = 2;
  auto limited = new_coordinator(limited_integrity, limited_config);
  auto limited_writer = limited.acquire_write(5);
  const std::array<std::uint64_t, 1> domain{1};
  expect(limited_writer &&
             static_cast<bool>(limited.synchronized_open_truncate(
                 operation(60), 5, limited_writer.value(), domain, domain)),
         "admission fixture creates empty file");
  const auto before_space = limited.canonical_publication_bytes();
  auto no_space = limited.prepare(
      operation(61),
      mutation::MutationRequest::sparse_write(5, 0, bytes("12345")),
      limited_writer.value(), domain);
  expect(!no_space && no_space.error().code == mutation::MutationErrc::no_space &&
             limited.canonical_publication_bytes() == before_space,
         "raw ENOSPC is decided before extent staging or root publication");
}

struct CrashScenario {
  std::string name;
  mutation::MutationRequest request;
  core::Bytes expected_bytes;
  std::vector<mutation::AllocationRange> expected_allocations;
};

void every_mutation_crash_cut_has_one_complete_view() {
  constexpr std::uint64_t inode = 17;
  auto old_bytes = bytes("ABCDEFGH");
  auto append_expected = old_bytes;
  append_expected.insert(append_expected.end(), {'x', 'y'});
  auto sparse_expected = old_bytes;
  sparse_expected.insert(sparse_expected.end(), {0, 0, 'z'});
  auto default_expected = old_bytes;
  default_expected.insert(default_expected.end(), 4, 0);
  const std::vector scenarios{
      CrashScenario{"O_TRUNC", mutation::MutationRequest::open_truncate(inode),
                    {}, {}},
      CrashScenario{"truncate", mutation::MutationRequest::truncate(inode, 3),
                    bytes("ABC"), {{0, 3}}},
      CrashScenario{"append", mutation::MutationRequest::append(inode, bytes("xy")),
                    append_expected, {{0, 10}}},
      CrashScenario{"sparse-write",
                    mutation::MutationRequest::sparse_write(inode, 10,
                                                            bytes("z")),
                    sparse_expected, {{0, 8}, {10, 1}}},
      CrashScenario{"allocate",
                    mutation::MutationRequest::fallocate(
                        inode, 10, 2, mutation::FallocateMode::allocate),
                    default_expected, {{0, 8}, {10, 2}}},
      CrashScenario{"keep-size",
                    mutation::MutationRequest::fallocate(
                        inode, 10, 2, mutation::FallocateMode::keep_size),
                    old_bytes, {{0, 8}, {10, 2}}},
      CrashScenario{"punch-hole",
                    mutation::MutationRequest::fallocate(
                        inode, 2, 3,
                        mutation::FallocateMode::punch_hole |
                            mutation::FallocateMode::keep_size),
                    core::Bytes({'A', 'B', 0, 0, 0, 'F', 'G', 'H'}),
                    {{0, 2}, {5, 3}}},
      CrashScenario{"zero-range",
                    mutation::MutationRequest::fallocate(
                        inode, 2, 3, mutation::FallocateMode::zero_range),
                    core::Bytes({'A', 'B', 0, 0, 0, 'F', 'G', 'H'}),
                    {{0, 8}}},
      CrashScenario{"zero-range-keep-size",
                    mutation::MutationRequest::fallocate(
                        inode, 10, 2,
                        mutation::FallocateMode::zero_range |
                            mutation::FallocateMode::keep_size),
                    old_bytes, {{0, 8}, {10, 2}}},
      CrashScenario{"collapse-range",
                    mutation::MutationRequest::fallocate(
                        inode, 2, 2, mutation::FallocateMode::collapse_range),
                    bytes("ABEFGH"), {{0, 6}}},
      CrashScenario{"insert-range",
                    mutation::MutationRequest::fallocate(
                        inode, 2, 2, mutation::FallocateMode::insert_range),
                    core::Bytes({'A', 'B', 0, 0, 'C', 'D', 'E', 'F', 'G', 'H'}),
                    {{0, 2}, {4, 6}}},
  };

  for (const auto& scenario : scenarios) {
    for (int cut = 0; cut <= 4; ++cut) {
      Fixture fixture(old_bytes);
      const auto id = operation(900);
      if (cut >= 1) {
        expect(static_cast<bool>(fixture.coordinator.prepare(
                   id, scenario.request, fixture.writer, fixture.domains)),
               scenario.name + " prepare prefix replays");
      }
      if (cut >= 2) {
        expect(static_cast<bool>(fixture.coordinator.record_receipt(id, 11)),
               scenario.name + " first receipt prefix replays");
      }
      if (cut >= 3) {
        expect(static_cast<bool>(fixture.coordinator.record_receipt(id, 12)),
               scenario.name + " final receipt prefix replays");
      }
      if (cut >= 4) {
        expect(static_cast<bool>(fixture.coordinator.commit(id)),
               scenario.name + " root commit prefix replays");
      }
      const auto view = fixture.coordinator.visible(inode);
      const auto read = fixture.coordinator.read(inode, 0, 64);
      if (cut < 4) {
        expect(view && read && read.value() == old_bytes &&
                   view.value().allocations ==
                       std::vector<mutation::AllocationRange>{{0, 8}},
               scenario.name +
                   " crash before root commit exposes the whole old map");
      } else {
        expect(view && read && read.value() == scenario.expected_bytes &&
                   view.value().allocations == scenario.expected_allocations,
               scenario.name +
                   " crash after root commit exposes the whole new map");
      }
    }
  }
}

void publication_trace_agrees_byte_for_byte_with_core_model() {
  TestIntegrity integrity;
  auto coordinator = new_coordinator(integrity);
  auto reference_result = core::PublicationCore::create();
  expect(static_cast<bool>(reference_result), "reference core creates");
  if (!reference_result) {
    return;
  }
  auto reference = std::move(reference_result).value();
  constexpr std::uint64_t inode = 88;
  const std::array<std::uint64_t, 2> domains{3, 4};
  auto writer = coordinator.acquire_write(inode);
  auto reference_writer = reference.acquire_write(inode);
  expect(writer && reference_writer &&
             coordinator.canonical_publication_bytes() ==
                 reference.canonical_bytes(),
         "write authority acquisition agrees with publication model");

  const auto open_id = operation(1000);
  auto open = coordinator.prepare(open_id,
                                  mutation::MutationRequest::open_truncate(inode),
                                  writer.value(), domains);
  auto reference_open =
      reference.stage(inode, open.value().candidate.data, domains);
  expect(open && reference_open &&
             coordinator.canonical_publication_bytes() ==
                 reference.canonical_bytes(),
         "mutation preparation is exactly one publication-model stage");
  for (const auto domain : domains) {
    expect(static_cast<bool>(coordinator.record_receipt(open_id, domain)) &&
               static_cast<bool>(
                   reference.record_receipt(reference_open.value().id, domain)),
           "open receipts record in both models");
  }
  expect(static_cast<bool>(coordinator.commit(open_id)) &&
             static_cast<bool>(reference.publish(reference_open.value().id, 0,
                                                 reference_writer.value())) &&
             coordinator.canonical_publication_bytes() ==
                 reference.canonical_bytes(),
         "O_TRUNC root commit agrees byte-for-byte with publication model");

  const auto append_id = operation(1001);
  auto append = coordinator.prepare(
      append_id, mutation::MutationRequest::append(inode, bytes("model")),
      writer.value(), domains);
  integrity.register_objects(reference);
  auto reference_append =
      reference.stage(inode, append.value().candidate.data, domains);
  for (const auto domain : domains) {
    (void)coordinator.record_receipt(append_id, domain);
    (void)reference.record_receipt(reference_append.value().id, domain);
  }
  expect(append && reference_append &&
             static_cast<bool>(coordinator.commit(append_id)) &&
             static_cast<bool>(reference.publish(reference_append.value().id, 1,
                                                 reference_writer.value())) &&
             coordinator.canonical_publication_bytes() ==
                 reference.canonical_bytes(),
         "data mutation history is byte-identical to publication model");

  const auto allocation_id = operation(1002);
  auto allocation = coordinator.prepare(
      allocation_id,
      mutation::MutationRequest::fallocate(
          inode, 20, 4, mutation::FallocateMode::keep_size),
      writer.value(), domains);
  auto reference_allocation =
      reference.stage(inode, allocation.value().candidate.data, domains);
  for (const auto domain : domains) {
    (void)coordinator.record_receipt(allocation_id, domain);
    (void)reference.record_receipt(reference_allocation.value().id, domain);
  }
  expect(allocation && reference_allocation &&
             static_cast<bool>(coordinator.commit(allocation_id)) &&
             static_cast<bool>(reference.publish(
                 reference_allocation.value().id, 2,
                 reference_writer.value())) &&
             coordinator.canonical_publication_bytes() ==
                 reference.canonical_bytes(),
         "allocation-only generation agrees byte-for-byte with publication model");
}

void concurrent_observers_never_see_a_torn_generation() {
  Fixture fixture(core::Bytes(128, 'A'));
  const auto all_a = core::Bytes(128, 'A');
  const auto all_b = core::Bytes(128, 'B');
  std::atomic<bool> stop{false};
  std::atomic<bool> torn{false};
  std::thread reader([&] {
    while (!stop.load()) {
      const auto value = fixture.coordinator.read(fixture.inode, 0, 128);
      if (!value || (value.value() != all_a && value.value() != all_b)) {
        torn.store(true);
        return;
      }
    }
  });
  for (std::uint64_t index = 0; index != 100; ++index) {
    const auto& value = index % 2 == 0 ? all_b : all_a;
    auto committed = fixture.coordinator.synchronized_write(
        operation(2000 + index),
        mutation::MutationRequest::sparse_write(fixture.inode, 0, value),
        fixture.writer, fixture.domains, fixture.domains);
    expect(static_cast<bool>(committed),
           "concurrent full-range generation publishes");
  }
  stop.store(true);
  reader.join();
  expect(!torn.load(),
         "concurrent readers observe only complete old or new extent maps");
}

}  // namespace

int main() {
  synchronized_open_append_sparse_and_truncate();
  all_supported_fallocate_modes_and_boundaries();
  retry_fencing_abort_and_admission();
  every_mutation_crash_cut_has_one_complete_view();
  publication_trace_agrees_byte_for_byte_with_core_model();
  concurrent_observers_never_see_a_torn_generation();
  if (failures != 0) {
    std::cerr << failures << " mutation contract assertion(s) failed\n";
    return 1;
  }
  std::cout << "mutation contract passed\n";
  return 0;
}
