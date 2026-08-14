#include <harnessfs/quota/reserve/reserve.hpp>

#include <iostream>
#include <string_view>
#include <vector>

namespace reserve = harnessfs::quota::reserve;

namespace {

int failures;

void check(bool condition, std::string_view expression, int line) {
  if (!condition) {
    std::cerr << "line " << line << ": check failed: " << expression << '\n';
    ++failures;
  }
}

#define CHECK(expression) \
  check(static_cast<bool>(expression), #expression, __LINE__)

reserve::DeviceCharge charge(std::string_view id, std::uint64_t bytes) {
  return {std::string(id), bytes};
}

void commit(reserve::Ledger& ledger, reserve::ChargeClass charge_class,
            std::string_view id, std::uint64_t bytes) {
  const std::vector charges{charge(id, bytes)};
  CHECK(ledger.hold(charge_class, charges));
  CHECK(ledger.commit_hold(charge_class, charges));
}

void every_watermark_fills_and_drains_at_the_exact_boundary() {
  auto opened = reserve::Ledger::open({{"d0", 1000, 699, 0}});
  CHECK(opened);
  if (!opened) return;
  auto& ledger = *opened.ledger;
  CHECK(ledger.snapshot()[0].watermark == reserve::Watermark::below_rebalance);

  commit(ledger, reserve::ChargeClass::foreground, "d0", 1);
  CHECK(ledger.snapshot()[0].watermark == reserve::Watermark::rebalance);
  CHECK(ledger.snapshot()[0].policy.rebalance_required);
  commit(ledger, reserve::ChargeClass::foreground, "d0", 100);
  CHECK(ledger.snapshot()[0].watermark == reserve::Watermark::soft_pressure);
  CHECK(ledger.snapshot()[0].policy.prefer_emptier_devices);
  commit(ledger, reserve::ChargeClass::foreground, "d0", 50);
  CHECK(ledger.snapshot()[0].watermark == reserve::Watermark::high);
  CHECK(ledger.snapshot()[0].policy.throttle_background);
  CHECK(!ledger.snapshot()[0].policy.allow_wide_allocation);
  commit(ledger, reserve::ChargeClass::foreground, "d0", 50);
  CHECK(ledger.snapshot()[0].watermark == reserve::Watermark::critical);
  CHECK(!ledger.snapshot()[0].policy.allow_ordinary_write);
  auto rejected = ledger.hold(reserve::ChargeClass::foreground,
                              {charge("d0", 1)});
  CHECK(!rejected);
  CHECK(rejected.error == reserve::Errc::critical_watermark);
  CHECK(rejected.available_bytes == 0);

  CHECK(ledger.reclaim_committed({charge("d0", 1)}));
  CHECK(ledger.snapshot()[0].watermark == reserve::Watermark::high);
  CHECK(ledger.reclaim_committed({charge("d0", 50)}));
  CHECK(ledger.snapshot()[0].watermark == reserve::Watermark::soft_pressure);
  CHECK(ledger.reclaim_committed({charge("d0", 50)}));
  CHECK(ledger.snapshot()[0].watermark == reserve::Watermark::rebalance);
  CHECK(ledger.reclaim_committed({charge("d0", 100)}));
  CHECK(ledger.snapshot()[0].watermark == reserve::Watermark::below_rebalance);
}

void frozen_repair_reserve_is_not_foreground_headroom() {
  auto opened = reserve::Ledger::open(
      {{"a", 1000, 700, 200}, {"b", 1000, 100, 200}});
  CHECK(opened);
  if (!opened) return;
  auto& ledger = *opened.ledger;
  CHECK(ledger.snapshot()[0].foreground_ceiling_bytes == 800);
  commit(ledger, reserve::ChargeClass::foreground, "a", 100);
  auto foreground = ledger.hold(reserve::ChargeClass::foreground,
                                {charge("a", 1)});
  CHECK(!foreground);
  CHECK(foreground.error == reserve::Errc::repair_reserve);
  CHECK(ledger.snapshot()[0].foreground_held_bytes == 0);

  commit(ledger, reserve::ChargeClass::urgent_repair, "a", 150);
  CHECK(ledger.snapshot()[0].occupied_bytes == 950);
  CHECK(!ledger.foreground_reserve_invariant());
  auto cluster_frozen = ledger.hold(reserve::ChargeClass::foreground,
                                    {charge("b", 1)});
  CHECK(!cluster_frozen);
  CHECK(cluster_frozen.error == reserve::Errc::cluster_reserve_frozen);

  CHECK(ledger.reclaim_committed({charge("a", 150)}));
  CHECK(ledger.foreground_reserve_invariant());
  CHECK(ledger.hold(reserve::ChargeClass::foreground, {charge("b", 1)}));
  CHECK(ledger.release_hold(reserve::ChargeClass::foreground,
                            {charge("b", 1)}));
}

void holds_are_exact_atomic_and_class_accounted() {
  auto opened = reserve::Ledger::open(
      {{"a", 100, 80, 5}, {"b", 100, 80, 5}});
  CHECK(opened);
  if (!opened) return;
  auto& ledger = *opened.ledger;
  const std::vector charges{charge("a", 10), charge("b", 11)};
  auto rejected = ledger.hold(reserve::ChargeClass::foreground, charges);
  CHECK(!rejected);
  CHECK(rejected.error == reserve::Errc::critical_watermark);
  CHECK(ledger.snapshot()[0].foreground_held_bytes == 0);
  CHECK(ledger.snapshot()[1].foreground_held_bytes == 0);

  const std::vector exact{charge("a", 10), charge("b", 10)};
  CHECK(ledger.hold(reserve::ChargeClass::foreground, exact));
  auto snapshot = ledger.snapshot();
  CHECK(snapshot[0].foreground_held_bytes == 10);
  CHECK(snapshot[1].foreground_held_bytes == 10);
  CHECK(ledger.commit_hold(reserve::ChargeClass::foreground, exact));
  snapshot = ledger.snapshot();
  CHECK(snapshot[0].config.committed_bytes == 90);
  CHECK(snapshot[1].config.committed_bytes == 90);

  auto repair_full = ledger.hold(reserve::ChargeClass::urgent_repair,
                                 {charge("a", 10)});
  CHECK(repair_full);
  CHECK(ledger.snapshot()[0].urgent_repair_held_bytes == 10);
  CHECK(ledger.snapshot()[0].watermark == reserve::Watermark::full);
  CHECK(ledger.release_hold(reserve::ChargeClass::urgent_repair,
                            {charge("a", 10)}));
  CHECK(ledger.snapshot()[0].urgent_repair_held_bytes == 0);
  CHECK(ledger.snapshot()[0].watermark == reserve::Watermark::critical);
}

void malformed_inputs_fail_closed() {
  CHECK(!reserve::Ledger::open({}));
  CHECK(!reserve::Ledger::open({{"", 10, 0, 0}}));
  CHECK(!reserve::Ledger::open({{"d", 10, 11, 0}}));
  CHECK(!reserve::Ledger::open({{"d", 10, 0, 11}}));
  CHECK(!reserve::Ledger::open({{"d", 10, 0, 0},
                                {"d", 20, 0, 0}}));
  auto ledger = reserve::Ledger::open({{"d", 10, 0, 0}}).ledger;
  CHECK(!ledger->hold(reserve::ChargeClass::foreground, {}));
  CHECK(!ledger->hold(reserve::ChargeClass::foreground,
                      {charge("missing", 1)}));
  CHECK(!ledger->hold(reserve::ChargeClass::foreground,
                      {charge("d", 1), charge("d", 1)}));
  CHECK(!ledger->reclaim_committed({charge("d", 1)}));
  CHECK(reserve::to_string(reserve::Watermark::soft_pressure) ==
        "soft-pressure");
}

}  // namespace

int main() {
  every_watermark_fills_and_drains_at_the_exact_boundary();
  frozen_repair_reserve_is_not_foreground_headroom();
  holds_are_exact_atomic_and_class_accounted();
  malformed_inputs_fail_closed();
  if (failures != 0) {
    std::cerr << failures << " reserve contract assertion(s) failed\n";
    return 1;
  }
  std::cout << "quota reserve and watermark contract passed\n";
  return 0;
}
