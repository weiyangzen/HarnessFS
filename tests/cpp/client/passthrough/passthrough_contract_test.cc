#include "HFS-C-0043.hpp"
#include "passthrough.hpp"

#include <cerrno>
#include <cstddef>
#include <iostream>
#include <string>
#include <string_view>
#include <utility>

namespace fast_path = harnessfs::client::fast_path;
namespace passthrough = harnessfs::client::passthrough;
namespace core = harnessfs::client::core;

namespace {

int failures = 0;

void expect(bool condition, std::string_view message) {
  if (!condition) {
    std::cerr << "FAIL: " << message << '\n';
    ++failures;
  }
}

core::Bytes bytes(std::string_view value) {
  const auto* begin = reinterpret_cast<const std::byte*>(value.data());
  return {begin, begin + value.size()};
}

std::string text(const core::Bytes& value) {
  return {reinterpret_cast<const char*>(value.data()), value.size()};
}

passthrough::GenerationKey key(std::uint64_t generation = 7,
                               std::uint64_t data_generation = 3) {
  return {42, generation, data_generation};
}

void eligible_generation_uses_fast_path_byte_for_byte() {
  int fallback_calls = 0;
  fast_path::FastPathDispatch dispatch(
      [&](fast_path::GenerationKey, std::uint64_t, std::size_t) {
        ++fallback_calls;
        return core::Result<core::Bytes>::success(bytes("fallback"));
      });
  expect(!dispatch.restore(11), "a live child process establishes the path");
  const auto original = bytes("immutable local nvme image");
  expect(!dispatch.publish(passthrough::make_generation(key(), original)),
         "complete immutable local generation is admitted");
  auto result = dispatch.read(key(), 0, original.size() + 10);
  expect(result && result.value().route == fast_path::Route::fast_path &&
             result.value().bytes == original,
         "eligible generation takes the fast path without changing bytes");
  expect(dispatch.write(key(), 0, original).number == EROFS,
         "immutable passthrough rejects writes");
  const auto stats = dispatch.stats();
  expect(stats.fast_reads == 1 && stats.fallback_reads == 0 && fallback_calls == 0,
         "fast-path accounting excludes the fallback");
}

void incomplete_or_nonlocal_generation_falls_back() {
  int fallback_calls = 0;
  fast_path::FastPathDispatch dispatch(
      [&](fast_path::GenerationKey requested, std::uint64_t offset,
          std::size_t size) {
        ++fallback_calls;
        expect(requested == key(8, 1), "fallback receives the requested identity");
        expect(offset == 1 && size == 3, "fallback receives the exact range");
        return core::Result<core::Bytes>::success(bytes("old"));
      });
  expect(!dispatch.restore(1), "fallback fixture process starts");
  auto incomplete = passthrough::make_generation(
      key(8, 1), bytes("partial"), false, true,
      passthrough::Materialization::local_nvme);
  expect(dispatch.publish(std::move(incomplete)).number == EINVAL,
         "partial generation is rejected before fast-path publication");
  auto result = dispatch.read(key(8, 1), 1, 3);
  expect(result && result.value().route == fast_path::Route::fallback &&
             text(result.value().bytes) == "old" && fallback_calls == 1,
         "ineligible local data uses the ordinary read path");
}

void recall_drains_before_stale_image_is_removed() {
  fast_path::FastPathDispatch dispatch;
  expect(!dispatch.restore(2), "recall fixture process starts");
  const auto original = bytes("recall me");
  const auto image = key();
  expect(!dispatch.publish(passthrough::make_generation(image, original)),
         "recall image is admitted");
  auto lease = dispatch.begin_read(image);
  expect(static_cast<bool>(lease), "an access can start before recall");
  expect(dispatch.recall(1, image).number == EBUSY,
         "recall blocks behind the in-flight access");
  expect(dispatch.begin_read(image).error().number == ESTALE,
         "recall closes the gate before draining the old access");
  if (lease) expect(!dispatch.finish_read(lease.value()), "old access drains");
  expect(!dispatch.recall(1, image) && dispatch.acknowledged_recall() == 1,
         "recall removes the image before acknowledging it");
  expect(dispatch.read(image, 0, original.size()).error().number == ESTALE,
         "stale image cannot be served after acknowledged recall");
}

void identity_change_and_process_failure_revoke_before_read() {
  fast_path::FastPathDispatch dispatch;
  expect(!dispatch.restore(3), "failure fixture process starts");
  const auto old_key = key(4, 2);
  expect(!dispatch.publish(passthrough::make_generation(old_key, bytes("old"))),
         "old identity is admitted");
  expect(!dispatch.generation_changed(42, key(5, 1)),
         "identity transition fences the old generation");
  expect(dispatch.read(old_key, 0, 3).error().number == ESTALE,
         "identity change rejects old bytes before serving");

  expect(!dispatch.publish(passthrough::make_generation(key(5, 1), bytes("new"))),
         "new immutable identity can be admitted");
  auto lease = dispatch.begin_read(key(5, 1));
  expect(static_cast<bool>(lease), "new identity has an active read");
  expect(!dispatch.process_failed(), "child failure revokes the fast path");
  if (lease) {
    expect(dispatch.read(lease.value(), 0, 3).error().number == ENOTCONN,
           "child failure rejects an in-flight stale read");
    expect(!dispatch.finish_read(lease.value()), "failed read can be retired");
  }
  expect(dispatch.read(key(5, 1), 0, 3).error().number == ENOTCONN,
         "child failure cannot fall back to stale local bytes");
  expect(dispatch.restore(3).number == ESTALE,
         "a failed child generation cannot be reused");
  expect(!dispatch.restore(4), "a new child process starts clean");
  expect(dispatch.size() == 0 && dispatch.healthy(),
         "restore has no inherited local authorization");
}

void store_rejects_mutation_and_stale_republication() {
  passthrough::GenerationStore store;
  const auto image = key(9, 1);
  expect(!store.publish(passthrough::make_generation(image, bytes("same"))),
         "store accepts one immutable image");
  expect(!store.publish(passthrough::make_generation(image, bytes("same"))),
         "identical replay is idempotent");
  expect(store.publish(passthrough::make_generation(image, bytes("changed"))).number == EEXIST,
         "same identity cannot be overwritten with different bytes");
  expect(!store.generation_changed(42, key(10, 1)),
         "store records the newer identity");
  expect(store.publish(passthrough::make_generation(image, bytes("old again"))).number == ESTALE,
         "an older identity cannot be republished after a transition");
}

}  // namespace

int main() {
  eligible_generation_uses_fast_path_byte_for_byte();
  incomplete_or_nonlocal_generation_falls_back();
  recall_drains_before_stale_image_is_removed();
  identity_change_and_process_failure_revoke_before_read();
  store_rejects_mutation_and_stale_republication();
  if (failures != 0) {
    std::cerr << failures << " passthrough contract assertion(s) failed\n";
    return 1;
  }
  std::cout << "immutable local-NVMe passthrough contract passed\n";
  return 0;
}
