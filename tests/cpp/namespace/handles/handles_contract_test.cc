#include <harnessfs/namespace/handles/handles.hpp>

#include <cerrno>
#include <cstddef>
#include <iostream>

namespace handles = harnessfs::namespace_handles;

namespace {

int failures;

void expect(bool condition, const char* message) {
  if (!condition) {
    std::cerr << "FAIL: " << message << '\n';
    ++failures;
  }
}

void wire_handles_are_fixed_width_and_generation_safe() {
  const handles::ClusterId cluster = handles::ClusterId::tagged(7);
  auto opened = handles::HandleTable::create(cluster);
  expect(static_cast<bool>(opened), "nonzero cluster identity opens a table");
  if (!opened) return;
  const auto table = opened.value();

  const auto first = table->publish(42, 9, handles::HandleKind::regular);
  expect(first && table->resolve(first.value()) && table->live_count() == 1,
         "published handle resolves to its sole live incarnation");
  if (!first) return;
  const handles::EncodedHandle encoded = handles::encode(first.value());
  const auto decoded = handles::decode(encoded);
  expect(decoded && decoded.value() == first.value(),
         "32-byte wire encoding preserves cluster, inode, and generation");

  const auto repeated = table->publish(42, 9, handles::HandleKind::regular);
  expect(repeated && repeated.value() == first.value() &&
             table->live_count() == 1,
         "publishing the same incarnation is idempotent");
  expect(!table->publish(42, 8, handles::HandleKind::regular) &&
             table->publish(42, 8, handles::HandleKind::regular).error() ==
                 ESTALE,
         "an older generation fails explicitly");

  const auto replacement =
      table->publish(42, 10, handles::HandleKind::directory);
  expect(replacement && !table->resolve(first.value()) &&
             table->resolve(first.value()).error() == ESTALE,
         "a new incarnation fences the old handle");
  expect(replacement && table->resolve(replacement.value()) &&
             table->resolve(replacement.value()).value().kind ==
                 handles::HandleKind::directory,
         "the replacement resolves with its authoritative kind");
}

void retirement_and_cluster_rotation_never_alias() {
  auto opened = handles::HandleTable::create(handles::ClusterId::tagged(1));
  if (!opened) return;
  const auto table = opened.value();
  const auto handle = table->publish(5, 3, handles::HandleKind::symlink);
  if (!handle) return;
  expect(table->retire(handle.value()) == 0 &&
             table->resolve(handle.value()).error() == ESTALE &&
             table->retire(handle.value()) == ESTALE,
         "retired and twice-retired handles report ESTALE");
  expect(!table->publish(5, 3, handles::HandleKind::symlink) &&
             table->publish(5, 3, handles::HandleKind::symlink).error() ==
                 ESTALE,
         "a retired generation cannot be resurrected");
  const auto later = table->publish(5, 4, handles::HandleKind::symlink);
  expect(static_cast<bool>(later), "a strictly newer incarnation may publish");
  expect(table->rotate_cluster(handles::ClusterId::tagged(2)) == 0 && later &&
             table->resolve(later.value()).error() == ESTALE &&
             table->live_count() == 0,
         "cluster rotation atomically stales every disaster-era handle");
}

void malformed_handles_fail_closed() {
  expect(!handles::HandleTable::create({}) &&
             handles::HandleTable::create({}).error() == EINVAL,
         "zero cluster identity is rejected");
  handles::EncodedHandle zero{};
  expect(!handles::decode(zero) && handles::decode(zero).error() == EINVAL,
         "zero wire identity is rejected");
}

}  // namespace

int main() {
  wire_handles_are_fixed_width_and_generation_safe();
  retirement_and_cluster_rotation_never_alias();
  malformed_handles_fail_closed();
  if (failures != 0) {
    std::cerr << failures << " handle contract assertion(s) failed\n";
    return 1;
  }
  std::cout << "namespace handle contract passed\n";
  return 0;
}
