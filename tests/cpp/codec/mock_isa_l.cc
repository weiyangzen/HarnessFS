#include <cstddef>

namespace {

unsigned char multiply(unsigned char left, unsigned char right) noexcept {
  unsigned char product = 0;
  while (right != 0) {
    if ((right & 1U) != 0) {
      product ^= left;
    }
    const bool carry = (left & 0x80U) != 0;
    left = static_cast<unsigned char>(left << 1U);
    if (carry) {
      left ^= 0x1dU;
    }
    right = static_cast<unsigned char>(right >> 1U);
  }
  return product;
}

}  // namespace

extern "C" void ec_init_tables(int data_shards, int output_rows,
                               unsigned char* coefficients,
                               unsigned char* tables) {
  const std::size_t count = static_cast<std::size_t>(data_shards) *
                            static_cast<std::size_t>(output_rows);
  for (std::size_t index = 0; index != count; ++index) {
    tables[index * 32U] = coefficients[index];
  }
}

extern "C" void ec_encode_data(int length, int data_shards, int output_rows,
                               unsigned char* tables, unsigned char** data,
                               unsigned char** coding) {
  for (int row = 0; row != output_rows; ++row) {
    for (int offset = 0; offset != length; ++offset) {
      unsigned char value = 0;
      for (int column = 0; column != data_shards; ++column) {
        const auto table_index =
            static_cast<std::size_t>(row * data_shards + column) * 32U;
        value ^= multiply(tables[table_index], data[column][offset]);
      }
      coding[row][offset] = value;
    }
  }
}
