#include <harnessfs/control/control.hpp>
#include <harnessfs/plan/operation_plan.hpp>

#include <array>
#include <charconv>
#include <chrono>
#include <cstdlib>
#include <filesystem>
#include <optional>
#include <ostream>
#include <string>
#include <string_view>

namespace harnessfs::control {
namespace {

using namespace std::string_view_literals;

struct Options {
  bool plan{};
  std::optional<std::string> apply;
  std::optional<std::uint64_t> issued_at;
  std::optional<std::uint64_t> expires_at;
};

int error(std::string_view code, std::string_view detail,
          std::ostream& output, int status = 2) {
  output << "hfs: " << code;
  if (!detail.empty()) output << ": " << detail;
  output << '\n';
  return status;
}

bool parse_u64(std::string_view text, std::uint64_t& value) {
  if (text.empty()) return false;
  const auto [end, error] =
      std::from_chars(text.data(), text.data() + text.size(), value);
  return error == std::errc{} && end == text.data() + text.size();
}

std::optional<Options> parse(Arguments arguments, std::ostream& errors) {
  Options options;
  for (std::size_t index = 0; index != arguments.size(); ++index) {
    const auto argument = arguments[index];
    if (argument == "--plan") {
      if (options.plan) {
        error("invalid_argument", "duplicate --plan", errors);
        return std::nullopt;
      }
      options.plan = true;
      continue;
    }
    const bool is_apply = argument == "--apply";
    const bool is_issued = argument == "--issued-at";
    const bool is_expires = argument == "--expires-at";
    if (!is_apply && !is_issued && !is_expires) {
      error("invalid_argument", "unknown option " + std::string(argument),
            errors);
      return std::nullopt;
    }
    if (index + 1 == arguments.size() ||
        arguments[index + 1].starts_with("--")) {
      error("invalid_argument", "missing value for " + std::string(argument),
            errors);
      return std::nullopt;
    }
    const auto value = arguments[++index];
    if (is_apply) {
      if (options.apply) {
        error("invalid_argument", "duplicate --apply", errors);
        return std::nullopt;
      }
      options.apply = std::string(value);
    } else {
      std::uint64_t parsed = 0;
      if (!parse_u64(value, parsed)) {
        error("invalid_argument", "invalid timestamp", errors);
        return std::nullopt;
      }
      auto& field = is_issued ? options.issued_at : options.expires_at;
      if (field) {
        error("invalid_argument", "duplicate timestamp option", errors);
        return std::nullopt;
      }
      field = parsed;
    }
  }
  if ((options.apply && options.plan) ||
      (options.apply && (!options.issued_at || !options.expires_at)) ||
      (!options.apply && options.issued_at.has_value() !=
                             options.expires_at.has_value())) {
    error("invalid_argument",
          "use --plan, or --apply ID --issued-at SEC --expires-at SEC",
          errors);
    return std::nullopt;
  }
  return options;
}

std::uint64_t unix_seconds() {
  return static_cast<std::uint64_t>(
      std::chrono::duration_cast<std::chrono::seconds>(
          std::chrono::system_clock::now().time_since_epoch())
          .count());
}

struct Prepared {
  plan::OperationPlan operation;
  Plan legacy;
};

std::optional<Prepared> prepare(ControlPlane& control, std::uint64_t issued_at,
                                std::uint64_t expires_at,
                                std::ostream& errors) {
  auto status = control.status();
  if (!status) {
    error(to_string(status.error().code), status.error().detail, errors);
    return std::nullopt;
  }
  auto legacy = control.plan_fsck_repair();
  if (!legacy) {
    error(to_string(legacy.error().code), legacy.error().detail, errors);
    return std::nullopt;
  }
  plan::PlanSpec specification;
  specification.operation = "fsck-repair";
  specification.cluster = {status.value().cluster_id,
                           status.value().topology_epoch};
  specification.devices = {
      {status.value().node_id, status.value().device.stable_id,
       status.value().device.capacity_bytes, status.value().topology_epoch}};
  specification.baseline = {status.value().topology_epoch,
                            legacy.value().hash};
  // Offline fsck repair moves no object unless the underlying verified repair
  // plan names it. The current Community control plan promises no movement,
  // so an empty manifest is the exact expected movement, not an omission.
  specification.expected_movement = {};
  specification.issued_at_unix_seconds = issued_at;
  specification.expires_at_unix_seconds = expires_at;
  auto operation = plan::OperationPlan::create(std::move(specification));
  if (!operation) {
    error(plan::to_string(operation.error.code), operation.error.detail,
          errors);
    return std::nullopt;
  }
  return Prepared{std::move(*operation.plan), std::move(legacy.value())};
}

std::filesystem::path replay_ledger_path() {
  const char* configured = std::getenv("HFS_STATE_DIRECTORY");
  const std::filesystem::path state =
      configured == nullptr ? std::filesystem::path("/var/lib/harnessfs")
                            : std::filesystem::path(configured);
  return state / "operation-plans" / "consumed.v1";
}

std::filesystem::path staged_catalog_path() {
  const char* configured = std::getenv("HFS_STATE_DIRECTORY");
  const std::filesystem::path state =
      configured == nullptr ? std::filesystem::path("/var/lib/harnessfs")
                            : std::filesystem::path(configured);
  return state / "operation-plans" / "staged.v1";
}

int planned_fsck(ControlPlane& control, Arguments arguments,
                 std::ostream& output, std::ostream& errors) {
  const auto options = parse(arguments, errors);
  if (!options) {
    errors << "usage: hfs plan-fsck [--plan] | --apply ID "
              "--issued-at SEC --expires-at SEC\n";
    return 2;
  }
  const auto now = unix_seconds();
  const std::uint64_t issued_at = options->issued_at.value_or(now);
  const std::uint64_t expires_at = options->expires_at.value_or(now + 300);
  auto prepared = prepare(control, issued_at, expires_at, errors);
  if (!prepared) return 2;
  if (!options->apply) {
    plan::DurablePlanCatalog durable_catalog(staged_catalog_path());
    const auto staged = durable_catalog.stage(prepared->operation);
    if (staged.code != plan::Errc::none) {
      return error(plan::to_string(staged.code), staged.detail, errors);
    }
    output << "OPERATION_PLAN id=" << prepared->operation.id()
           << " operation=" << prepared->operation.operation()
           << " issued_at=" << prepared->operation.issued_at_unix_seconds()
           << " expires_at=" << prepared->operation.expires_at_unix_seconds()
           << '\n'
           << prepared->operation.canonical_json() << '\n'
           << "NO_CHANGES_APPLIED\n";
    return 0;
  }

  plan::DurablePlanCatalog durable_catalog(staged_catalog_path());
  const auto planned = durable_catalog.check_staged(prepared->operation);
  if (planned.code != plan::Errc::none) {
    const int status = planned.code == plan::Errc::unplanned ? 3 : 2;
    return error(plan::to_string(planned.code), planned.detail, errors, status);
  }
  plan::PlanCatalog catalog;
  const auto staged = catalog.stage(prepared->operation);
  if (staged.code != plan::Errc::none) {
    return error(plan::to_string(staged.code), staged.detail, errors);
  }
  plan::FileReplayLedger ledger(replay_ledger_path());
  plan::ExecutionGate gate(catalog, ledger);
  auto confirmation = plan::confirmation_for(prepared->operation);
  confirmation.plan_id = *options->apply;
  const auto applied = gate.apply(
      confirmation, now, [&](const plan::OperationPlan&) {
        auto receipt = control.apply(prepared->legacy);
        if (!receipt) {
          return plan::MutationResult{
              false, std::string(to_string(receipt.error().code)) + ": " +
                         receipt.error().detail};
        }
        return plan::MutationResult{true, receipt.value().detail};
      });
  if (!applied) {
    const int status = applied.error.code == plan::Errc::stale ||
                               applied.error.code == plan::Errc::unplanned ||
                               applied.error.code == plan::Errc::replayed
                           ? 3
                           : 2;
    return error(plan::to_string(applied.error.code), applied.error.detail,
                 errors, status);
  }
  output << "APPLIED plan=" << applied.receipt->plan_id
         << " operation=" << applied.receipt->operation << '\n'
         << applied.receipt->detail << '\n';
  return 0;
}

void install_planned_fsck(CommandRegistry& registry, ControlPlane& control) {
  (void)registry.add(
      "plan-fsck", "content-addressed, single-use destructive repair",
      [&control](Arguments arguments, std::ostream& output,
                 std::ostream& errors) {
        return planned_fsck(control, arguments, output, errors);
      });
}

const ExtensionRegistration registration{"community.HFS-C-0028.plan-cli.v1",
                                         install_planned_fsck};

}  // namespace
}  // namespace harnessfs::control
