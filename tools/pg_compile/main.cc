#include <harnessfs/placement/planner.hpp>

#include <charconv>
#include <cstddef>
#include <cstdint>
#include <iostream>
#include <map>
#include <string>
#include <string_view>
#include <system_error>
#include <utility>
#include <vector>

namespace {

using harnessfs::placement::CompileRequest;
using harnessfs::placement::DeviceCapacity;
using harnessfs::placement::NodeCapacity;
using harnessfs::placement::PlanErrc;
using harnessfs::placement::Policy;

struct Options {
  Policy policy{Policy::raid6};
  bool policy_set{false};
  std::vector<std::string> devices;
  std::string node_capacities;
  std::size_t uniform_nodes{};
  std::uint64_t uniform_capacity{};
  bool nodes_set{false};
  bool uniform_capacity_set{false};
};

template <class Integer>
bool parse_integer(std::string_view text, Integer& value) {
  if (text.empty()) {
    return false;
  }
  const auto result =
      std::from_chars(text.data(), text.data() + text.size(), value);
  return result.ec == std::errc{} && result.ptr == text.data() + text.size();
}

bool take_value(const std::vector<std::string>& arguments, std::size_t& index,
                std::string& value) {
  if (index + 1 >= arguments.size()) {
    return false;
  }
  value = arguments[++index];
  return true;
}

bool parse_options(const std::vector<std::string>& arguments, Options& options,
                   std::string& error) {
  for (std::size_t index = 0; index != arguments.size(); ++index) {
    const auto& argument = arguments[index];
    std::string value;
    if (argument == "--policy") {
      if (!take_value(arguments, index, value)) {
        error = "missing_policy";
        return false;
      }
      if (value == "raid5") {
        options.policy = Policy::raid5;
      } else if (value == "raid6") {
        options.policy = Policy::raid6;
      } else {
        error = "invalid_policy";
        return false;
      }
      options.policy_set = true;
    } else if (argument == "--device") {
      if (!take_value(arguments, index, value)) {
        error = "missing_device";
        return false;
      }
      options.devices.push_back(std::move(value));
    } else if (argument == "--node-capacities") {
      if (!take_value(arguments, index, options.node_capacities)) {
        error = "missing_node_capacities";
        return false;
      }
    } else if (argument == "--nodes") {
      if (!take_value(arguments, index, value) ||
          !parse_integer(value, options.uniform_nodes) ||
          options.uniform_nodes == 0 || options.uniform_nodes > 1'000'000) {
        error = "invalid_nodes";
        return false;
      }
      options.nodes_set = true;
    } else if (argument == "--per-node-bytes") {
      if (!take_value(arguments, index, value) ||
          !parse_integer(value, options.uniform_capacity) ||
          options.uniform_capacity == 0) {
        error = "invalid_per_node_bytes";
        return false;
      }
      options.uniform_capacity_set = true;
    } else {
      error = "unknown_option";
      return false;
    }
  }
  if (!options.policy_set) {
    error = "missing_policy";
    return false;
  }
  const auto explicit_devices = !options.devices.empty();
  const auto capacities = !options.node_capacities.empty();
  const auto uniform = options.nodes_set || options.uniform_capacity_set;
  if (static_cast<unsigned>(explicit_devices) +
          static_cast<unsigned>(capacities) + static_cast<unsigned>(uniform) !=
      1U) {
    error = "one_topology_source_required";
    return false;
  }
  if (uniform && (!options.nodes_set || !options.uniform_capacity_set)) {
    error = "uniform_topology_incomplete";
    return false;
  }
  return true;
}

bool explicit_request(const Options& options, CompileRequest& request,
                      std::string& error) {
  std::map<std::string, std::vector<DeviceCapacity>> nodes;
  for (const auto& text : options.devices) {
    const auto first = text.find(':');
    const auto second = first == std::string::npos
                            ? std::string::npos
                            : text.find(':', first + 1);
    if (first == std::string::npos || second == std::string::npos ||
        text.find(':', second + 1) != std::string::npos || first == 0 ||
        second == first + 1 || second + 1 == text.size()) {
      error = "invalid_device_specification";
      return false;
    }
    std::uint64_t capacity = 0;
    if (!parse_integer(std::string_view(text).substr(second + 1), capacity) ||
        capacity == 0) {
      error = "invalid_device_capacity";
      return false;
    }
    nodes[text.substr(0, first)].push_back(
        {text.substr(first + 1, second - first - 1), capacity});
  }
  for (auto& [id, devices] : nodes) {
    request.nodes.push_back({id, std::move(devices)});
  }
  return true;
}

bool capacities_request(const Options& options, CompileRequest& request,
                        std::string& error) {
  std::size_t begin = 0;
  std::size_t index = 0;
  while (begin <= options.node_capacities.size()) {
    const auto comma = options.node_capacities.find(',', begin);
    const auto end = comma == std::string::npos
                         ? options.node_capacities.size()
                         : comma;
    std::uint64_t capacity = 0;
    if (!parse_integer(std::string_view(options.node_capacities)
                           .substr(begin, end - begin),
                       capacity) ||
        capacity == 0) {
      error = "invalid_node_capacities";
      return false;
    }
    const auto suffix = std::to_string(index++);
    request.nodes.push_back(
        {"node-" + suffix, {{"device-" + suffix, capacity}}});
    if (comma == std::string::npos) {
      break;
    }
    begin = comma + 1;
  }
  return true;
}

CompileRequest make_request(const Options& options, std::string& error) {
  CompileRequest request;
  request.policy = options.policy;
  if (!options.devices.empty()) {
    explicit_request(options, request, error);
  } else if (!options.node_capacities.empty()) {
    capacities_request(options, request, error);
  } else {
    request.nodes.reserve(options.uniform_nodes);
    for (std::size_t index = 0; index != options.uniform_nodes; ++index) {
      const auto suffix = std::to_string(index);
      request.nodes.push_back(
          {"node-" + suffix, {{"device-" + suffix, options.uniform_capacity}}});
    }
  }
  return request;
}

void rejected(std::string_view reason) {
  std::cout
      << "{\n  \"schema_version\": 1,\n  \"status\": \"rejected\",\n"
      << "  \"reason\": \"" << reason << "\",\n"
      << "  \"authority\": {\"calculation_only\": true, "
         "\"community_membership_registry\": false, "
         "\"community_runtime_certified\": false, "
         "\"community_release_certified\": false, "
         "\"service_certified\": false, \"ha_certified\": false, "
         "\"repair_certified\": false}\n}\n";
}

void usage() {
  std::cout
      << "Usage:\n"
      << "  hfs_pg_compile --policy raid5|raid6 --device NODE:DEVICE:BYTES "
         "[--device ...]\n"
      << "  hfs_pg_compile --policy raid5|raid6 --node-capacities "
         "BYTES,BYTES,...\n"
      << "  hfs_pg_compile --policy raid5|raid6 --nodes N "
         "--per-node-bytes BYTES\n";
}

}  // namespace

int main(int argc, char** argv) {
  const std::vector<std::string> arguments(argv + 1, argv + argc);
  if (arguments.size() == 1 && arguments.front() == "--help") {
    usage();
    return 0;
  }
  Options options;
  std::string error;
  if (!parse_options(arguments, options, error)) {
    rejected(error);
    return 2;
  }
  auto request = make_request(options, error);
  if (!error.empty()) {
    rejected(error);
    return 2;
  }
  const auto result = harnessfs::placement::compile(request);
  if (!result) {
    rejected(harnessfs::placement::to_string(result.error));
    return 2;
  }
  std::cout << harnessfs::placement::to_json(result.table);
  return 0;
}
