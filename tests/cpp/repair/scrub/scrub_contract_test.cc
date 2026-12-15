#include <harnessfs/repair/scrub/scrub.hpp>

#include "../verify/test_support.hpp"

#include <array>
#include <cstdint>
#include <filesystem>
#include <iostream>
#include <limits>
#include <string_view>
#include <unistd.h>

namespace scrub = harnessfs::repair::scrub;
namespace verify = harnessfs::repair::verify;
namespace support = harnessfs::repair::verify::test_support;

namespace {

int failures = 0;

void check(bool condition, std::string_view expression, int line) {
  if (!condition) {
    std::cerr << "line " << line << ": check failed: " << expression << '\n';
    ++failures;
  }
}

#define CHECK(expression) \
  check(static_cast<bool>(expression), #expression, __LINE__)

scrub::FrozenRecord frozen(harnessfs::codec::MatrixId matrix,
                           std::uint8_t seed) {
  auto value = support::fixture(matrix, seed);
  return {std::move(value.expected), std::move(value.candidates)};
}

void scheduled_and_operator_runs_make_bounded_read_only_progress() {
  scrub::FrozenCatalog catalog;
  catalog.catalog_epoch = 10;
  for (std::uint8_t seed = 1; seed != 6; ++seed) {
    catalog.records.push_back(
        frozen(harnessfs::codec::MatrixId::rep3_v1, seed));
  }
  const auto before = catalog;
  auto created = scrub::ScrubEngine::create(
      {2, 6, 100, 50, 100}, support::erasure_codec());
  CHECK(created);
  if (!created) return;
  auto engine = std::move(created).value();

  auto early = engine.run_scheduled(catalog, 99);
  CHECK(!early);
  CHECK(early.error().code == scrub::ScrubErrc::not_due);
  CHECK(engine.cursor() == 0);

  auto first = engine.run_scheduled(catalog, 100);
  CHECK(first);
  CHECK(first.value().invocation == scrub::Invocation::scheduled);
  CHECK(first.value().records_examined == 2);
  CHECK(first.value().shards_examined == 6);
  CHECK(first.value().clean_records == 2);
  CHECK(first.value().damage.empty());
  CHECK(first.value().repairs.empty());
  CHECK(first.value().storage_mutations == 0);
  CHECK(!first.value().cycle_complete);
  CHECK(first.value().next_cursor == 2);
  CHECK(first.value().next_scheduled_tick == 150);
  CHECK(engine.cursor() == 2);
  CHECK(catalog == before);

  auto still_early = engine.run_scheduled(catalog, 149);
  CHECK(!still_early);
  CHECK(still_early.error().code == scrub::ScrubErrc::not_due);
  auto invoked = engine.run_operator(catalog);
  CHECK(invoked);
  CHECK(invoked.value().invocation == scrub::Invocation::operator_requested);
  CHECK(invoked.value().records_examined == 2);
  CHECK(invoked.value().start_cursor == 2);
  CHECK(invoked.value().next_cursor == 4);
  CHECK(invoked.value().next_scheduled_tick == 150);

  auto final = engine.run_scheduled(catalog, 150);
  CHECK(final);
  CHECK(final.value().records_examined == 1);
  CHECK(final.value().shards_examined == 3);
  CHECK(final.value().cycle_complete);
  CHECK(final.value().next_cursor == 0);
  CHECK(engine.cursor() == 0);
  CHECK(catalog == before);
}

void every_declared_missing_or_corrupt_shard_is_reported() {
  auto fixture = support::fixture(harnessfs::codec::MatrixId::rep3_v1, 20);
  fixture.candidates[0].reset();
  fixture.candidates[1]->payload[0] ^= 0x40U;
  scrub::FrozenCatalog catalog{1, {{fixture.expected, fixture.candidates}}};
  const auto before = catalog;
  auto engine = std::move(
      scrub::ScrubEngine::create({}, support::erasure_codec())).value();
  auto report = engine.run_operator(catalog);
  CHECK(report);
  CHECK(report.value().records_examined == 1);
  CHECK(report.value().shards_examined == 3);
  CHECK(report.value().clean_records == 0);
  CHECK(report.value().damage.size() == 2);
  CHECK(report.value().damage[0].shard_index == 0);
  CHECK(report.value().damage[0].kind == scrub::DamageKind::missing);
  CHECK(report.value().damage[1].shard_index == 1);
  CHECK(report.value().damage[1].kind ==
        scrub::DamageKind::corrupt_checksum);
  CHECK(report.value().repairs.size() == 2);
  for (const auto& repair : report.value().repairs) {
    CHECK(repair.repairable());
    CHECK(repair.sources.size() == 1);
    CHECK(repair.sources.front().shard_index == 2);
    CHECK(!repair.repaired_payload.empty());
  }
  CHECK(report.value().storage_mutations == 0);
  CHECK(catalog == before);
}

void unverified_sources_are_excluded_from_repair() {
  auto fixture = support::fixture(harnessfs::codec::MatrixId::rep3_v1, 21);
  fixture.candidates[0].reset();
  fixture.candidates[1]->receipt.storage_node_uuid = support::uuid(99);
  scrub::FrozenCatalog catalog{2, {{fixture.expected, fixture.candidates}}};
  auto engine = std::move(
      scrub::ScrubEngine::create({}, support::erasure_codec())).value();
  auto report = engine.run_operator(catalog);
  CHECK(report);
  CHECK(report.value().damage.size() == 2);
  CHECK(report.value().damage[1].kind ==
        scrub::DamageKind::unverified_source);
  CHECK(report.value().damage[1].verification_reason ==
        verify::CandidateRejectReason::target_mismatch);
  for (const auto& repair : report.value().repairs) {
    CHECK(repair.repairable());
    CHECK(repair.sources.size() == 1);
    CHECK(repair.sources[0].shard_index == 2);
  }
}

void every_frozen_layout_loss_is_identified_and_decided() {
  constexpr std::array layouts{
      harnessfs::codec::MatrixId::rep2_v1,
      harnessfs::codec::MatrixId::rep3_v1,
      harnessfs::codec::MatrixId::xor_2_1_v1,
      harnessfs::codec::MatrixId::xor_3_1_v1,
      harnessfs::codec::MatrixId::pq_2_2_v1,
  };
  std::uint64_t epoch = 30;
  std::uint8_t seed = 30;
  for (const auto matrix : layouts) {
    auto fixture = support::fixture(matrix, seed++);
    for (std::size_t lost = 0; lost != fixture.candidates.size(); ++lost) {
      auto one_loss = fixture;
      one_loss.candidates[lost].reset();
      scrub::FrozenCatalog catalog{
          epoch++, {{one_loss.expected, one_loss.candidates}}};
      auto engine = std::move(
      scrub::ScrubEngine::create({}, support::erasure_codec())).value();
      auto report = engine.run_operator(catalog);
      CHECK(report);
      CHECK(report.value().damage.size() == 1);
      CHECK(report.value().damage[0].shard_index == lost);
      CHECK(report.value().repairs.size() == 1);
      CHECK(report.value().repairs[0].repairable());
      CHECK(!report.value().repairs[0].sources.empty());
    }
  }
}

void beyond_tolerance_has_an_exact_non_repairable_reason() {
  auto fixture = support::fixture(harnessfs::codec::MatrixId::xor_2_1_v1, 50);
  fixture.candidates[0].reset();
  fixture.candidates[1]->payload[0] ^= 1U;
  scrub::FrozenCatalog catalog{50, {{fixture.expected, fixture.candidates}}};
  auto engine = std::move(
      scrub::ScrubEngine::create({}, support::erasure_codec())).value();
  auto report = engine.run_operator(catalog);
  CHECK(report);
  CHECK(report.value().damage.size() == 2);
  CHECK(report.value().repairs.size() == 2);
  for (const auto& repair : report.value().repairs) {
    CHECK(!repair.repairable());
    CHECK(repair.sources.empty());
    CHECK(repair.non_repairable ==
          scrub::NonRepairableReason::insufficient_verified_shards);
  }
}

void checksum_valid_but_root_invalid_is_non_repairable() {
  auto fixture = support::fixture(harnessfs::codec::MatrixId::rep2_v1, 60);
  auto wrong_payload = fixture.logical;
  wrong_payload[0] ^= 0x20U;
  support::replace_candidate_payload(fixture, 0, wrong_payload);
  support::replace_candidate_payload(fixture, 1, std::move(wrong_payload));
  scrub::FrozenCatalog catalog{60, {{fixture.expected, fixture.candidates}}};
  auto engine = std::move(
      scrub::ScrubEngine::create({}, support::erasure_codec())).value();
  auto report = engine.run_operator(catalog);
  CHECK(report);
  if (!report) return;
  CHECK(report.value().damage.size() == 1);
  CHECK(report.value().damage[0].shard_index == scrub::kRecordLevelDamage);
  CHECK(report.value().damage[0].kind ==
        scrub::DamageKind::content_root_mismatch);
  CHECK(report.value().repairs.size() == 1);
  CHECK(report.value().repairs[0].non_repairable ==
        scrub::NonRepairableReason::content_root_mismatch);
  CHECK(!report.value().repairs[0].repairable());
}

void epoch_and_resource_contracts_fail_closed() {
  CHECK(!scrub::ScrubEngine::create({0, 6, 10, 1, 0},
                                    support::erasure_codec()));
  CHECK(!scrub::ScrubEngine::create({1, 5, 10, 1, 0},
                                    support::erasure_codec()));
  CHECK(!scrub::ScrubEngine::create({1, 6, 10, 0, 0},
                                    support::erasure_codec()));
  auto engine = std::move(scrub::ScrubEngine::create(
      {1, 6, 1, 10, 0}, support::erasure_codec())).value();
  scrub::FrozenCatalog too_large{
      1, {frozen(harnessfs::codec::MatrixId::rep2_v1, 70),
          frozen(harnessfs::codec::MatrixId::rep2_v1, 71)}};
  CHECK(engine.run_operator(too_large).error().code ==
        scrub::ScrubErrc::invalid_snapshot);
  scrub::FrozenCatalog current{
      2, {frozen(harnessfs::codec::MatrixId::rep2_v1, 72)}};
  CHECK(engine.run_operator(current));
  current.catalog_epoch = 1;
  CHECK(engine.run_operator(current).error().code ==
        scrub::ScrubErrc::invalid_snapshot);

  auto overflow = std::move(scrub::ScrubEngine::create(
      {1, 6, 10, 2, 0}, support::erasure_codec())).value();
  current.catalog_epoch = 3;
  CHECK(overflow.run_scheduled(
            current, std::numeric_limits<std::uint64_t>::max())
            .error()
            .code == scrub::ScrubErrc::counter_exhausted);
}

void wal_scrub_cursor_and_epoch_survive_restarts() {
  const auto directory = std::filesystem::temp_directory_path() /
                         ("hfs-repair-scrub-wal-" +
                          std::to_string(static_cast<unsigned long>(::getpid())));
  std::error_code ignored;
  std::filesystem::remove_all(directory, ignored);

  scrub::FrozenCatalog catalog;
  catalog.catalog_epoch = 10;
  for (std::uint8_t seed = 80; seed != 85; ++seed) {
    catalog.records.push_back(
        frozen(harnessfs::codec::MatrixId::rep3_v1, seed));
  }
  const scrub::ScrubLimits limits{2, 6, 100, 50, 100};

  {
    auto store = scrub::WalScrubCursorStore::open(directory);
    CHECK(store);
    auto engine = scrub::ScrubEngine::create(
        limits, support::erasure_codec(), store.value().get());
    CHECK(engine);
    auto first = engine.value().run_scheduled(catalog, 100);
    CHECK(first);
    CHECK(first.value().start_cursor == 0);
    CHECK(first.value().next_cursor == 2);
    CHECK(first.value().next_scheduled_tick == 150);
  }

  {
    auto store = scrub::WalScrubCursorStore::open(directory);
    CHECK(store);
    auto engine = scrub::ScrubEngine::create(
        limits, support::erasure_codec(), store.value().get());
    CHECK(engine);
    CHECK(engine.value().cursor() == 2);
    CHECK(engine.value().catalog_epoch() == 10);
    CHECK(engine.value().next_scheduled_tick() == 150);

    auto not_due = engine.value().run_scheduled(catalog, 149);
    CHECK(!not_due && not_due.error().code == scrub::ScrubErrc::not_due);

    auto second = engine.value().run_operator(catalog);
    CHECK(second);
    CHECK(second.value().start_cursor == 2);
    CHECK(second.value().next_cursor == 4);
  }

  {
    auto store = scrub::WalScrubCursorStore::open(directory);
    CHECK(store);
    auto engine = scrub::ScrubEngine::create(
        limits, support::erasure_codec(), store.value().get());
    CHECK(engine);
    CHECK(engine.value().cursor() == 4);
    CHECK(engine.value().catalog_epoch() == 10);

    auto stale = catalog;
    stale.catalog_epoch = 9;
    auto stale_res = engine.value().run_operator(stale);
    CHECK(!stale_res &&
          stale_res.error().code == scrub::ScrubErrc::invalid_snapshot);

    auto newer = catalog;
    newer.catalog_epoch = 11;
    auto reset_res = engine.value().run_operator(newer);
    CHECK(reset_res);
    CHECK(reset_res.value().start_cursor == 0);
    CHECK(reset_res.value().next_cursor == 2);
    CHECK(engine.value().catalog_epoch() == 11);
  }
  std::filesystem::remove_all(directory, ignored);
}

void wal_scrub_cursor_store_recovers_from_mid_compaction_crash() {
  const auto directory =
      std::filesystem::temp_directory_path() /
      ("hfs-repair-scrub-crash-" +
       std::to_string(static_cast<unsigned long>(::getpid())));
  const auto pre_reset = directory / "scrub.wal.pre_reset";
  std::error_code ignored;
  std::filesystem::remove_all(directory, ignored);

  std::uint64_t compacted_seq = 0;
  {
    auto store = scrub::WalScrubCursorStore::open(directory);
    CHECK(store);
    if (!store) return;
    for (std::uint64_t seq = 1; seq != 1000; ++seq) {
      if (std::filesystem::exists(directory / "scrub.wal") &&
          std::filesystem::file_size(directory / "scrub.wal") > 60ULL * 1024ULL) {
        std::filesystem::copy_file(
            directory / "scrub.wal", pre_reset,
            std::filesystem::copy_options::overwrite_existing);
      }
      CHECK(store.value()->store({10, 5, seq % 5, 100 + seq, seq}));
      if (std::filesystem::exists(directory / "scrub.ckpt")) {
        compacted_seq = seq;
        break;
      }
    }
  }
  CHECK(compacted_seq > 0);
  CHECK(std::filesystem::exists(pre_reset));
  std::filesystem::copy_file(
      pre_reset, directory / "scrub.wal",
      std::filesystem::copy_options::overwrite_existing);
  std::filesystem::remove(pre_reset, ignored);

  {
    auto reopened = scrub::WalScrubCursorStore::open(directory);
    CHECK(reopened);
    if (reopened) {
      auto loaded = reopened.value()->load();
      CHECK(loaded && loaded.value());
      if (loaded && loaded.value()) {
        CHECK(*loaded.value() ==
              (scrub::ScrubCheckpoint{10, 5, compacted_seq % 5,
                                      100 + compacted_seq, compacted_seq}));
      }
      CHECK(reopened.value()->store(
          {10, 5, (compacted_seq + 1) % 5, 200 + compacted_seq,
           compacted_seq + 1}));
    }
  }
  std::filesystem::remove_all(directory, ignored);
}

void wal_scrub_cursor_store_rejects_invalid_and_stale_checkpoints() {
  const auto directory =
      std::filesystem::temp_directory_path() /
      ("hfs-repair-scrub-invalid-" +
       std::to_string(static_cast<unsigned long>(::getpid())));
  std::error_code ignored;
  std::filesystem::remove_all(directory, ignored);

  const scrub::ScrubCheckpoint valid{10, 5, 2, 100, 5};
  {
    auto store = scrub::WalScrubCursorStore::open(directory);
    CHECK(store);
    if (!store) return;
    CHECK(!store.value()->store({0, 5, 0, 100, 1}));
    CHECK(!store.value()->store({1, 5, 0, 100, 0}));
    CHECK(!store.value()->store({1, 0, 1, 100, 1}));
    CHECK(!store.value()->store({1, 5, 5, 100, 1}));

    CHECK(store.value()->store(valid));
    CHECK(!store.value()->store({9, 5, 1, 200, 6}));
    CHECK(!store.value()->store({10, 5, 3, 200, 5}));
    CHECK(!store.value()->store({11, 5, 0, 200, 4}));
    CHECK(!store.value()->store({10, 5, 5, 200, 6}));
  }
  {
    auto reopened = scrub::WalScrubCursorStore::open(directory);
    CHECK(reopened);
    if (reopened) {
      auto loaded = reopened.value()->load();
      CHECK(loaded && loaded.value());
      if (loaded && loaded.value()) CHECK(*loaded.value() == valid);
    }
  }
  std::filesystem::remove_all(directory, ignored);
}

void wal_scrub_cursor_store_persists_writes_after_short_or_missing_wal_reopen() {
  const auto directory =
      std::filesystem::temp_directory_path() /
      ("hfs-repair-scrub-lsn-inv-" +
       std::to_string(static_cast<unsigned long>(::getpid())));
  const auto pre_reset = directory / "scrub.wal.short";
  std::error_code ignored;
  std::filesystem::remove_all(directory, ignored);

  std::uint64_t compacted_seq = 0;
  {
    auto store = scrub::WalScrubCursorStore::open(directory);
    CHECK(store);
    if (!store) return;
    for (std::uint64_t seq = 1; seq != 1000; ++seq) {
      CHECK(store.value()->store({10, 5, seq % 5, 100 + seq, seq}));
      if (std::filesystem::exists(directory / "scrub.wal")) {
        const auto sz = std::filesystem::file_size(directory / "scrub.wal");
        if (sz > 40ULL * 1024ULL && sz < 50ULL * 1024ULL &&
            !std::filesystem::exists(pre_reset)) {
          std::filesystem::copy_file(
              directory / "scrub.wal", pre_reset,
              std::filesystem::copy_options::overwrite_existing);
        }
      }
      if (std::filesystem::exists(directory / "scrub.ckpt")) {
        compacted_seq = seq;
        break;
      }
    }
  }
  CHECK(compacted_seq > 0);
  CHECK(std::filesystem::exists(pre_reset));
  CHECK(std::filesystem::file_size(pre_reset) < 64ULL * 1024ULL);

  // (a) <64 KiB pre-reset WAL snapshot alongside compacted scrub.ckpt.
  std::filesystem::copy_file(
      pre_reset, directory / "scrub.wal",
      std::filesystem::copy_options::overwrite_existing);
  std::filesystem::remove(pre_reset, ignored);

  const scrub::ScrubCheckpoint post_short{11, 5, 1, 500, compacted_seq + 1};
  {
    auto reopened = scrub::WalScrubCursorStore::open(directory);
    CHECK(reopened);
    if (reopened) {
      auto loaded = reopened.value()->load();
      CHECK(loaded && loaded.value() && loaded.value()->sequence == compacted_seq);
      CHECK(reopened.value()->store(post_short));
    }
  }
  {
    auto reopened2 = scrub::WalScrubCursorStore::open(directory);
    CHECK(reopened2);
    if (reopened2) {
      auto loaded = reopened2.value()->load();
      CHECK(loaded && loaded.value());
      if (loaded && loaded.value()) CHECK(*loaded.value() == post_short);
    }
  }

  // (b) Missing/empty WAL (last_lsn == 0 < checkpoint_lsn) alongside scrub.ckpt.
  std::filesystem::remove(directory / "scrub.wal", ignored);
  const scrub::ScrubCheckpoint post_missing{12, 5, 2, 600, compacted_seq + 2};
  {
    auto reopened = scrub::WalScrubCursorStore::open(directory);
    CHECK(reopened);
    if (reopened) {
      auto loaded = reopened.value()->load();
      CHECK(loaded && loaded.value() && loaded.value()->sequence == compacted_seq);
      CHECK(reopened.value()->store(post_missing));
    }
  }
  {
    auto reopened2 = scrub::WalScrubCursorStore::open(directory);
    CHECK(reopened2);
    if (reopened2) {
      auto loaded = reopened2.value()->load();
      CHECK(loaded && loaded.value());
      if (loaded && loaded.value()) CHECK(*loaded.value() == post_missing);
    }
  }
  std::filesystem::remove_all(directory, ignored);
}

}  // namespace

int main() {
  scheduled_and_operator_runs_make_bounded_read_only_progress();
  every_declared_missing_or_corrupt_shard_is_reported();
  unverified_sources_are_excluded_from_repair();
  every_frozen_layout_loss_is_identified_and_decided();
  beyond_tolerance_has_an_exact_non_repairable_reason();
  checksum_valid_but_root_invalid_is_non_repairable();
  epoch_and_resource_contracts_fail_closed();
  wal_scrub_cursor_and_epoch_survive_restarts();
  wal_scrub_cursor_store_recovers_from_mid_compaction_crash();
  wal_scrub_cursor_store_rejects_invalid_and_stale_checkpoints();
  wal_scrub_cursor_store_persists_writes_after_short_or_missing_wal_reopen();
  return failures == 0 ? 0 : 1;
}
