#include "internal.hpp"

#include <dlfcn.h>

#include <array>
#include <cstring>
#include <limits>
#include <vector>

namespace harnessfs::codec::detail {
namespace {

using InitTables = void (*)(int, int, unsigned char*, unsigned char*);
using EncodeData = void (*)(int, int, int, unsigned char*, unsigned char**,
                            unsigned char**);

template <class Function>
Function load_function(void* handle, const char* name) noexcept {
  void* symbol = dlsym(handle, name);
  Function function = nullptr;
  static_assert(sizeof(function) == sizeof(symbol));
  std::memcpy(&function, &symbol, sizeof(function));
  return function;
}

struct NativeApi {
  void* handle{};
  InitTables init_tables{};
  EncodeData encode_data{};

  NativeApi() noexcept {
    // Matrix IDs pin the ISA-L v2 EC ABI. Do not silently load a future ABI.
    handle = dlopen("libisal.so.2", RTLD_NOW | RTLD_LOCAL);
    if (handle == nullptr) {
      return;
    }
    init_tables = load_function<InitTables>(handle, "ec_init_tables");
    encode_data = load_function<EncodeData>(handle, "ec_encode_data");
    if (init_tables == nullptr || encode_data == nullptr) {
      init_tables = nullptr;
      encode_data = nullptr;
      dlclose(handle);
      handle = nullptr;
    }
  }

  NativeApi(const NativeApi&) = delete;
  NativeApi& operator=(const NativeApi&) = delete;
};

NativeApi& native_api() noexcept {
  // The library remains loaded for process lifetime so concurrent codec calls
  // never observe dangling function pointers.
  static NativeApi api;
  return api;
}

std::vector<Shard> apply_native(std::span<const Shard> inputs,
                                std::span<const Byte> coefficients,
                                std::size_t output_rows,
                                std::size_t shard_size) {
  auto& api = native_api();
  std::vector<Shard> outputs(output_rows, Shard(shard_size, 0));
  std::vector<unsigned char> native_coefficients(coefficients.begin(),
                                                  coefficients.end());
  std::vector<unsigned char> tables(inputs.size() * output_rows * 32U);
  std::vector<unsigned char*> input_pointers;
  std::vector<unsigned char*> output_pointers;
  input_pointers.reserve(inputs.size());
  output_pointers.reserve(outputs.size());
  for (const auto& input : inputs) {
    input_pointers.push_back(const_cast<unsigned char*>(input.data()));
  }
  for (auto& output : outputs) {
    output_pointers.push_back(output.data());
  }
  api.init_tables(static_cast<int>(inputs.size()),
                  static_cast<int>(output_rows), native_coefficients.data(),
                  tables.data());
  api.encode_data(static_cast<int>(shard_size),
                  static_cast<int>(inputs.size()),
                  static_cast<int>(output_rows), tables.data(),
                  input_pointers.data(), output_pointers.data());
  return outputs;
}

std::vector<Shard> apply_tables(std::span<const Shard> inputs,
                                std::span<const Byte> coefficients,
                                std::size_t output_rows,
                                std::size_t shard_size) {
  const std::size_t columns = inputs.size();
  std::vector<std::array<Byte, 32>> tables(output_rows * columns);
  for (std::size_t row = 0; row != output_rows; ++row) {
    for (std::size_t column = 0; column != columns; ++column) {
      const Byte coefficient = coefficients[row * columns + column];
      auto& table = tables[row * columns + column];
      for (unsigned nibble = 0; nibble != 16; ++nibble) {
        table[nibble] = gf_multiply(coefficient, static_cast<Byte>(nibble));
        table[16U + nibble] =
            gf_multiply(coefficient, static_cast<Byte>(nibble << 4U));
      }
    }
  }

  std::vector<Shard> outputs(output_rows, Shard(shard_size, 0));
  for (std::size_t row = 0; row != output_rows; ++row) {
    for (std::size_t column = 0; column != columns; ++column) {
      const auto& table = tables[row * columns + column];
      for (std::size_t offset = 0; offset != shard_size; ++offset) {
        const Byte value = inputs[column][offset];
        outputs[row][offset] ^=
            table[value & 0x0fU] ^ table[16U + (value >> 4U)];
      }
    }
  }
  return outputs;
}

}  // namespace

bool native_isa_l_available() noexcept {
  const auto& api = native_api();
  return api.init_tables != nullptr && api.encode_data != nullptr;
}

std::vector<Shard> apply_production(std::span<const Shard> inputs,
                                    std::span<const Byte> coefficients,
                                    std::size_t output_rows,
                                    std::size_t shard_size) {
  if (native_isa_l_available() &&
      shard_size <= static_cast<std::size_t>(std::numeric_limits<int>::max())) {
    return apply_native(inputs, coefficients, output_rows, shard_size);
  }
  return apply_tables(inputs, coefficients, output_rows, shard_size);
}

}  // namespace harnessfs::codec::detail

namespace harnessfs::codec {

ProductionEngine production_engine() noexcept {
  return detail::native_isa_l_available()
             ? ProductionEngine::native_isa_l
             : ProductionEngine::isa_l_compatible_tables;
}

}  // namespace harnessfs::codec
