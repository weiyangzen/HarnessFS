#include <harnessfs/repair/scrub/scrub.hpp>

#include "../verify/test_support.hpp"

#include <array>
#include <cstdint>
#include <iostream>
#include <limits>
#include <string_view>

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
      {2, 6, 100, 50, 100});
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
  auto engine = std::move(scrub::ScrubEngine::create()).value();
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
  auto engine = std::move(scrub::ScrubEngine::create()).value();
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
      auto engine = std::move(scrub::ScrubEngine::create()).value();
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
  auto engine = std::move(scrub::ScrubEngine::create()).value();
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
  auto engine = std::move(scrub::ScrubEngine::create()).value();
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
  CHECK(!scrub::ScrubEngine::create({0, 6, 10, 1, 0}));
  CHECK(!scrub::ScrubEngine::create({1, 5, 10, 1, 0}));
  CHECK(!scrub::ScrubEngine::create({1, 6, 10, 0, 0}));
  auto engine = std::move(scrub::ScrubEngine::create({1, 6, 1, 10, 0})).value();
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
      {1, 6, 10, 2, 0})).value();
  current.catalog_epoch = 3;
  CHECK(overflow.run_scheduled(
            current, std::numeric_limits<std::uint64_t>::max())
            .error()
            .code == scrub::ScrubErrc::counter_exhausted);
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
  return failures == 0 ? 0 : 1;
}
