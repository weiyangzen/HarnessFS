#include "normalizer.hpp"

#include <filesystem>
#include <fstream>
#include <iostream>
#include <iterator>
#include <stdexcept>
#include <string>
#include <vector>

namespace {

std::vector<std::uint8_t> read_file(const std::filesystem::path& path) {
  std::ifstream input(path, std::ios::binary);
  if (!input) {
    throw std::runtime_error("cannot open input: " + path.string());
  }
  return {std::istreambuf_iterator<char>(input), std::istreambuf_iterator<char>()};
}

void write_file(const std::filesystem::path& path,
                const std::vector<std::uint8_t>& bytes) {
  std::ofstream output(path, std::ios::binary | std::ios::trunc);
  if (!output || !output.write(reinterpret_cast<const char*>(bytes.data()),
                               static_cast<std::streamsize>(bytes.size()))) {
    throw std::runtime_error("cannot write normalized output: " + path.string());
  }
}

}  // namespace

int main(int argc, char** argv) {
  try {
    if (argc == 4 && std::string(argv[1]) == "normalize") {
      const auto image = harnessfs::release::normalize_image(read_file(argv[2]));
      write_file(argv[3], image.bytes);
      return 0;
    }
    if (argc == 4 && std::string(argv[1]) == "compare") {
      const auto left = harnessfs::release::normalize_image(read_file(argv[2]));
      const auto right = harnessfs::release::normalize_image(read_file(argv[3]));
      if (left.bytes != right.bytes) {
        std::cerr << "normalized images differ\n";
        return 1;
      }
      return 0;
    }
    std::cerr << "usage: hfs-normalize (normalize INPUT OUTPUT|compare LEFT RIGHT)\n";
    return 2;
  } catch (const std::exception& error) {
    std::cerr << "hfs-normalize: " << error.what() << '\n';
    return 2;
  }
}
