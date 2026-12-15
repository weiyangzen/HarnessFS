#include "harnessfs/platform/crypto/crypto.hpp"

#include <algorithm>
#include <array>
#include <chrono>
#include <cstdint>
#include <cstdlib>
#include <fstream>
#include <iomanip>
#include <iostream>
#include <sstream>
#include <string>
#include <string_view>
#include <vector>

namespace {

using namespace harnessfs::platform::crypto;

#define HFS_ASSERT(cond)                                                       \
  do {                                                                         \
    if (!(cond)) {                                                             \
      std::cerr << "FAIL at line " << __LINE__ << ": " << #cond << "\n";       \
      return false;                                                            \
    }                                                                          \
  } while (false)

std::string hex_encode(std::span<const Byte> data) {
  static constexpr char kHex[] = "0123456789abcdef";
  std::string out;
  out.reserve(data.size() * 2);
  for (Byte b : data) {
    out.push_back(kHex[(b >> 4U) & 0x0fU]);
    out.push_back(kHex[b & 0x0fU]);
  }
  return out;
}

bool hex_nibble(char c, Byte& out) {
  if (c >= '0' && c <= '9') {
    out = static_cast<Byte>(c - '0');
    return true;
  }
  if (c >= 'a' && c <= 'f') {
    out = static_cast<Byte>(c - 'a' + 10);
    return true;
  }
  if (c >= 'A' && c <= 'F') {
    out = static_cast<Byte>(c - 'A' + 10);
    return true;
  }
  return false;
}

std::vector<Byte> hex_decode(std::string_view hex) {
  if (hex == "-") {
    return {};
  }
  if (hex.size() % 2 != 0) {
    std::abort();
  }
  std::vector<Byte> out;
  out.reserve(hex.size() / 2);
  for (std::size_t i = 0; i < hex.size(); i += 2) {
    Byte hi = 0;
    Byte lo = 0;
    if (!hex_nibble(hex[i], hi) || !hex_nibble(hex[i + 1], lo)) {
      std::abort();
    }
    out.push_back(static_cast<Byte>((hi << 4U) | lo));
  }
  return out;
}

template <std::size_t N>
std::array<Byte, N> hex_array(std::string_view hex) {
  auto v = hex_decode(hex);
  if (v.size() != N) {
    std::abort();
  }
  std::array<Byte, N> arr{};
  std::copy(v.begin(), v.end(), arr.begin());
  return arr;
}

std::vector<Byte> make_pattern(std::size_t len) {
  std::vector<Byte> out(len);
  for (std::size_t i = 0; i < len; ++i) {
    out[i] = static_cast<Byte>(i % 251);
  }
  return out;
}

std::uint32_t reference_serial_crc32c(std::span<const Byte> data) {
  std::uint32_t crc = 0xffff'ffffU;
  for (Byte b : data) {
    crc ^= b;
    for (int k = 0; k < 8; ++k) {
      crc = (crc & 1U) ? ((crc >> 1U) ^ 0x82f6'3b78U) : (crc >> 1U);
    }
  }
  return ~crc;
}

bool test_crc32c() {
  HFS_ASSERT(crc32c(std::span<const Byte>{}) == 0x0000'0000U);
  const std::vector<Byte> zeros32(32, 0x00);
  HFS_ASSERT(crc32c(zeros32) == 0x8a91'36aaU);
  const std::vector<Byte> ones32(32, 0xff);
  HFS_ASSERT(crc32c(ones32) == 0x62a8'ab43U);

  std::vector<Byte> inc32(32);
  std::vector<Byte> dec32(32);
  for (std::size_t i = 0; i < 32; ++i) {
    inc32[i] = static_cast<Byte>(i);
    dec32[i] = static_cast<Byte>(31 - i);
  }
  HFS_ASSERT(crc32c(inc32) == 0x46dd'794eU);
  HFS_ASSERT(crc32c(dec32) == 0x113f'db5cU);
  HFS_ASSERT(crc32c(std::string_view("123456789")) == 0xe306'9283U);

  const auto pdu = hex_decode(
      "01c00000000000000000000000000000"
      "14000000000004000000001400000018"
      "28000000000000000200000000000000");
  HFS_ASSERT(crc32c(pdu) == 0xd996'3a56U);
  HFS_ASSERT(crc32c(make_pattern(4096)) == 0x7190'77fcU);

  const std::vector<Byte> zeros_4m(4U * 1024U * 1024U, 0x00);
  HFS_ASSERT(crc32c(zeros_4m) == 0xbc29'e3a2U);
  const auto pat_4m = make_pattern(4U * 1024U * 1024U);
  HFS_ASSERT(crc32c(pat_4m) == 0x9c13'636aU);

  for (std::size_t sz :
       {0U, 1U, 7U, 8U, 23U, 24U, 25U, 767U, 768U, 769U, 1023U, 1024U, 1025U,
        4096U, 65537U}) {
    const auto buf = make_pattern(sz);
    HFS_ASSERT(crc32c(buf) == reference_serial_crc32c(buf));
  }

  // Streaming & combine checks across byte-span & std::byte overloads
  const auto full = make_pattern(5000);
  const std::size_t split = 1777;
  const std::uint32_t c1 = crc32c(std::span<const Byte>(full).subspan(0, split));
  const std::uint32_t c2 = crc32c(std::span<const Byte>(full).subspan(split));
  HFS_ASSERT(crc32c_combine(c1, c2, full.size() - split) == crc32c(full));

  Crc32cHasher hasher;
  hasher.update(std::as_bytes(std::span<const Byte>(full).subspan(0, split)));
  hasher.update(std::span<const Byte>(full).subspan(split));
  HFS_ASSERT(hasher.finalize() == crc32c(full));
  hasher.reset();
  HFS_ASSERT(hasher.finalize() == 0U);
  HFS_ASSERT(crc32c_backend_name() != nullptr);
  return true;
}

bool test_blake3() {
  struct Vec {
    std::size_t len;
    std::string_view expected;
  };
  const Vec unkeyed[] = {
      {0, "af1349b9f5f9a1a6a0404dea36dcc9499bcb25c9adc112b7cc9a93cae41f3262"},
      {1, "2d3adedff11b61f14c886e35afa036736dcd87a74d27b5c1510225d0f592e213"},
      {3, "e1be4d7a8ab5560aa4199eea339849ba8e293d55ca0a81006726d184519e647f"},
      {63, "e9bc37a594daad83be9470df7f7b3798297c3d834ce80ba85d6e207627b7db7b"},
      {64, "4eed7141ea4a5cd4b788606bd23f46e212af9cacebacdc7d1f4c6dc7f2511b98"},
      {65, "de1e5fa0be70df6d2be8fffd0e99ceaa8eb6e8c93a63f2d8d1c30ecb6b263dee"},
      {1024, "42214739f095a406f3fc83deb889744ac00df831c10daa55189b5d121c855af7"},
      {1025, "d00278ae47eb27b34faecf67b4fe263f82d5412916c1ffd97c8cb7fb814b8444"},
      {2048, "e776b6028c7cd22a4d0ba182a8bf62205d2ef576467e838ed6f2529b85fba24a"},
      {2049, "5f4d72f40d7a5f82b15ca2b2e44b1de3c2ef86c426c95c1af0b6879522563030"},
      {65536, "68d647e619a930e7b1082f74f334b0c65a315725569bdc123f0ee11881717bfe"},
      {1048577, "2f053cd7472cf0cd2f9adaf45c1180255b91b9a865404a63671a0ee5f792ed33"},
  };
  for (const auto& v : unkeyed) {
    const auto data = make_pattern(v.len);
    const auto d = blake3_256(data);
    HFS_ASSERT(hex_encode(d) == v.expected);

    // Streaming split-boundary equivalence
    Blake3Hasher h;
    std::size_t off = 0;
    std::size_t step = 17;
    while (off < data.size()) {
      const std::size_t take = std::min(step, data.size() - off);
      h.update(std::span<const Byte>(data).subspan(off, take));
      off += take;
      step = (step * 3) % 1300 + 1;
    }
    HFS_ASSERT(hex_encode(h.finalize()) == v.expected);
  }
  HFS_ASSERT(hex_encode(blake3_256(std::string_view("abc"))) ==
             "6437b3ac38465133ffb63b75273a8db548c558465d79db03fd359c6cd5bd9d85");

  std::array<Byte, 32> key{};
  const std::string_view key_str = "whats the Elvish word for friend";
  std::copy(key_str.begin(), key_str.end(), key.begin());
  const Vec keyed[] = {
      {0, "92b2b75604ed3c761f9d6f62392c8a9227ad0ea3f09573e783f1498a4ed60d26"},
      {64, "ba8ced36f327700d213f120b1a207a3b8c04330528586f414d09f2f7d9ccb7e6"},
      {1025, "357dc55de0c7e382c900fd6e320acc04146be01db6a8ce7210b7189bd664ea69"},
      {2049, "9f29700902f7c86e514ddc4df1e3049f258b2472b6dd5267f61bf13983b78dd5"},
  };
  for (const auto& v : keyed) {
    HFS_ASSERT(hex_encode(blake3_keyed(key, make_pattern(v.len))) == v.expected);
  }

  const std::string_view ctx = "BLAKE3 2019-12-27 16:29:52 test vectors context";
  const Vec derived[] = {
      {0, "2cc39783c223154fea8dfb7c1b1660f2ac2dcbd1c1de8277b0b0dd39b7e50d7d"},
      {64, "a5c4a7053fa86b64746d4bb688d06ad1f02a18fce9afd3e818fefaa7126bf73e"},
      {1025, "effaa245f065fbf82ac186839a249707c3bddf6d3fdda22d1b95a3c970379bcb"},
      {2049, "2ea477c5515cc3dd606512ee72bb3e0e758cfae7232826f35fb98ca1bcbdf273"},
  };
  for (const auto& v : derived) {
    HFS_ASSERT(hex_encode(blake3_derive_key(ctx, make_pattern(v.len))) ==
               v.expected);
  }

  // update_le* & reset()
  Blake3Hasher h1;
  h1.update_le16(0x1234U);
  h1.update_le32(0xdeadbeefU);
  h1.update_le64(0x0102030405060708ULL);
  const auto d1 = h1.finalize();
  const Byte raw_le[] = {0x34, 0x12, 0xef, 0xbe, 0xad, 0xde, 0x08,
                         0x07, 0x06, 0x05, 0x04, 0x03, 0x02, 0x01};
  HFS_ASSERT(d1 == blake3_256(raw_le));
  h1.reset();
  HFS_ASSERT(h1.finalize() == blake3_256(std::span<const Byte>{}));
  HFS_ASSERT(blake3_backend_name() != nullptr);
  return true;
}

bool test_sha256_hmac_hkdf() {
  const auto s0 = sha256(std::span<const Byte>{});
  HFS_ASSERT(s0 && hex_encode(s0.value()) ==
                       "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855");
  const auto s1 = sha256(std::string_view("abc"));
  HFS_ASSERT(s1 && hex_encode(s1.value()) ==
                       "ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad");
  const auto s2 = sha256(std::string_view(
      "abcdbcdecdefdefgefghfghighijhijkijkljklmklmnlmnomnopnopq"));
  HFS_ASSERT(s2 && hex_encode(s2.value()) ==
                       "248d6a61d20638b8e5c026930c3e6039a33ce45964ff2167f6ecedd419db06c1");
  const auto s3 = sha256(std::string_view(
      "abcdefghbcdefghicdefghijdefghijkefghijklfghijklmghijklmnhijklmno"
      "ijklmnopjklmnopqklmnopqrlmnopqrsmnopqrstnopqrstu"));
  HFS_ASSERT(s3 && hex_encode(s3.value()) ==
                       "cf5b16a778af8380036ce59e7b0492370b249b11e8f07a51afac45037afee9d1");

  auto sh = Sha256Hasher::create();
  HFS_ASSERT(sh && sh.value().update(std::string_view("ab")) &&
             sh.value().update(std::string_view("c")));
  auto sh_d = sh.value().finalize();
  HFS_ASSERT(sh_d && sh_d.value() == s1.value());

  // RFC 4231 HMAC-SHA-256 Cases 1..4
  const std::vector<Byte> k1(20, 0x0b);
  HFS_ASSERT(hex_encode(hmac_sha256(k1, std::string_view("Hi There")).value()) ==
             "b0344c61d8db38535ca8afceaf0bf12b881dc200c9833da726e9376c2e32cff7");
  HFS_ASSERT(hex_encode(hmac_sha256(as_bytes("Jefe"),
                                    std::string_view("what do ya want for nothing?"))
                            .value()) ==
             "5bdcc146bf60754e6a042426089575c75a003f089d2739839dec58b964ec3843");
  const std::vector<Byte> k3(20, 0xaa);
  const std::vector<Byte> d3(50, 0xdd);
  HFS_ASSERT(hex_encode(hmac_sha256(k3, d3).value()) ==
             "773ea91e36800e46854db8ebd09181a72959098b3ef8c122d9635514ced565fe");
  const auto k4 = hex_decode("0102030405060708090a0b0c0d0e0f10111213141516171819");
  const std::vector<Byte> d4(50, 0xcd);
  HFS_ASSERT(hex_encode(hmac_sha256(k4, d4).value()) ==
             "82558a389a443c0ea4cc819899f2083a85f0faa3e578f8077a2e3ff46729665b");

  // RFC 5869 HKDF-SHA-256 Cases 1..3
  const std::vector<Byte> ikm1(22, 0x0b);
  const auto salt1 = hex_decode("000102030405060708090a0b0c");
  const auto info1 = hex_decode("f0f1f2f3f4f5f6f7f8f9");
  const auto prk1 = hkdf_sha256_extract(salt1, ikm1);
  HFS_ASSERT(prk1 && hex_encode(prk1.value()) ==
                         "077709362c2e32df0ddc3f0dc47bba6390b6c73bb50f9c3122ec844ad7c2b3e5");
  const auto okm1 = hkdf_sha256(salt1, ikm1, info1, 42);
  HFS_ASSERT(okm1 && hex_encode(okm1.value().view()) ==
                         "3cb25f25faacd57a90434f64d0362f2a2d2d0a90cf1a5a4c5db02d56ecc4c5bf34007208d5b887185865");

  const auto ikm2 = hex_decode(
      "000102030405060708090a0b0c0d0e0f101112131415161718191a1b1c1d1e1f"
      "202122232425262728292a2b2c2d2e2f303132333435363738393a3b3c3d3e3f"
      "404142434445464748494a4b4c4d4e4f");
  const auto salt2 = hex_decode(
      "606162636465666768696a6b6c6d6e6f707172737475767778797a7b7c7d7e7f"
      "808182838485868788898a8b8c8d8e8f909192939495969798999a9b9c9d9e9f"
      "a0a1a2a3a4a5a6a7a8a9aaabacadaeaf");
  const auto info2 = hex_decode(
      "b0b1b2b3b4b5b6b7b8b9babbbcbdbebfc0c1c2c3c4c5c6c7c8c9cacbcccdcecf"
      "d0d1d2d3d4d5d6d7d8d9dadbdcdddedfe0e1e2e3e4e5e6e7e8e9eaebecedeeef"
      "f0f1f2f3f4f5f6f7f8f9fafbfcfdfeff");
  const auto prk2 = hkdf_sha256_extract(salt2, ikm2);
  HFS_ASSERT(prk2 && hex_encode(prk2.value()) ==
                         "06a6b88c5853361a06104c9ceb35b45cef760014904671014a193f40c15fc244");
  const auto okm2 = hkdf_sha256(salt2, ikm2, info2, 82);
  HFS_ASSERT(okm2 && hex_encode(okm2.value().view()) ==
                         "b11e398dc80327a1c8e7f78c596a49344f012eda2d4efad8a050cc4c19afa97c"
                         "59045a99cac7827271cb41c65e590e09da3275600c2f09b8367793a9aca3db71"
                         "cc30c58179ec3e87c14c01d5c1f3434f1d87");

  const auto prk3 = hkdf_sha256_extract({}, ikm1);
  HFS_ASSERT(prk3 && hex_encode(prk3.value()) ==
                         "19ef24a32c717b167f33a91d6f648bdf96596776afdb6377ac434c1c293ccb04");
  const auto okm3 = hkdf_sha256({}, ikm1, std::span<const Byte>{}, 42);
  HFS_ASSERT(okm3 && hex_encode(okm3.value().view()) ==
                         "8da4e775a563c18f715f802a063c5a31b8a11f5c5ee1879ec3454e5f3c738d2d9d201395faa4b61a96c8");

  // PLT-006 domain-separation & extract/expand parity
  const auto master = make_pattern(32);
  const auto epoch_salt = make_pattern(16);
  const auto fh = hkdf_sha256(epoch_salt, master, "HFS-FH-v2", 32);
  const auto dc = hkdf_sha256(epoch_salt, master, "HFS-DC-v2", 32);
  const auto dr = hkdf_sha256(epoch_salt, master, "HFS-DR-v2", 32);
  const auto fh22 = hkdf_sha256(epoch_salt, master, "HFS-FH-v2.2", 32);
  HFS_ASSERT(fh && dc && dr && fh22);
  HFS_ASSERT(!constant_time_equal(fh.value().view(), dc.value().view()));
  HFS_ASSERT(!constant_time_equal(fh.value().view(), dr.value().view()));
  HFS_ASSERT(!constant_time_equal(fh.value().view(), fh22.value().view()));
  const auto prk_m = hkdf_sha256_extract(epoch_salt, master);
  const auto fh_split = hkdf_sha256_expand(prk_m.value(), "HFS-FH-v2", 32);
  HFS_ASSERT(fh_split &&
             constant_time_equal(fh.value().view(), fh_split.value().view()));
  HFS_ASSERT(!hkdf_sha256(epoch_salt, master, "x", 255U * 32U + 1U));
  return true;
}

bool test_ed25519_random_and_secret() {
  struct EdVec {
    std::string_view sk;
    std::string_view pk;
    std::string_view msg;
    std::string_view sig;
  };
  const EdVec vecs[] = {
      {"9d61b19deffd5a60ba844af492ec2cc44449c5697b326919703bac031cae7f60",
       "d75a980182b10ab7d54bfed3c964073a0ee172f3daa62325af021a68f707511a",
       "",
       "e5564300c360ac729086e2cc806e828a84877f1eb8e5d974d873e06522490155"
       "5fb8821590a33bacc61e39701cf9b46bd25bf5f0595bbe24655141438e7a100b"},
      {"4ccd089b28ff96da9db6c346ec114e0f5b8a319f35aba624da8cf6ed4fb8a6fb",
       "3d4017c3e843895a92b70aa74d1b7ebc9c982ccf2ec4968cc0cd55f12af4660c",
       "72",
       "92a009a9f0d4cab8720e820b5f642540a2b27b5416503f8fb3762223ebdb69da"
       "085ac1e43e15996e458f3613d0f11d8c387b2eaeb4302aeeb00d291612bb0c00"},
      {"c5aa8df43f9f837bedb7442f31dcb7b166d38535076f094b85ce3a2e0b4458f7",
       "fc51cd8e6218a1a38da47ed00230f0580816ed13ba3303ac5deb911548908025",
       "af82",
       "6291d657deec24024827e69c3abe01a30ce548a284743a445e3680d7db5ac3ac"
       "18ff9b538d16f290ae67f760984dc6594a7c15e9716ed28dc027beceea1ec40a"},
  };
  for (const auto& v : vecs) {
    const auto sk = hex_array<32>(v.sk);
    const auto pk = hex_array<32>(v.pk);
    const auto msg = hex_decode(v.msg);
    const auto sig = hex_array<64>(v.sig);

    const auto kp = ed25519_from_seed(sk);
    HFS_ASSERT(kp && kp.value().public_key == pk);
    const auto got_sig = ed25519_sign(sk, msg);
    HFS_ASSERT(got_sig && got_sig.value() == sig);
    HFS_ASSERT(ed25519_verify(pk, msg, sig));

    auto tampered = sig;
    tampered[0] ^= 0x01U;
    HFS_ASSERT(!ed25519_verify(pk, msg, tampered));
  }

  const auto gen = ed25519_generate();
  HFS_ASSERT(gen);
  const auto sig = ed25519_sign(gen.value().seed, std::string_view("harnessfs"));
  HFS_ASSERT(sig && ed25519_verify(gen.value().public_key,
                                   std::string_view("harnessfs"), sig.value()));
  HFS_ASSERT(!ed25519_verify(gen.value().public_key,
                             std::string_view("HarnessFS"), sig.value()));

  const auto r1 = random_u64();
  const auto r2 = random_u64();
  const auto r_arr = random_array<32>();
  const auto r_sec = random_secret(64);
  HFS_ASSERT(r1 && r2 && r_arr && r_sec);
  HFS_ASSERT(r1.value() != r2.value());
  HFS_ASSERT(r_sec.value().size() == 64);

  std::array<Byte, 32> raw_secret{};
  std::fill(raw_secret.begin(), raw_secret.end(), 0xa5);
  auto fs1 = FixedSecret<32>::from_array(raw_secret);
  auto fs2 = std::move(fs1);
  for (Byte b : fs1.view()) {
    HFS_ASSERT(b == 0);
  }
  fs2.reset();
  for (Byte b : fs2.view()) {
    HFS_ASSERT(b == 0);
  }
  HFS_ASSERT(constant_time_equal(raw_secret, raw_secret));
  auto raw_other = raw_secret;
  raw_other[31] ^= 1U;
  HFS_ASSERT(!constant_time_equal(raw_secret, raw_other));

  auto sb = SecretBuffer::copy_from(std::string_view("secret-material"));
  HFS_ASSERT(sb && !sb.value().empty());
  HFS_ASSERT(sb.value().resize(4).ok());
  HFS_ASSERT(sb.value().size() == 4);
  sb.value().clear();
  HFS_ASSERT(sb.value().empty());
  return true;
}

int run_bench() {
  constexpr std::size_t kBufSize = 4U * 1024U * 1024U;
  const auto buf = make_pattern(kBufSize);

  constexpr int kCrcIters = 128;
  volatile std::uint32_t sink_crc = 0;
  (void)crc32c(buf);
  const auto t0 = std::chrono::steady_clock::now();
  for (int i = 0; i < kCrcIters; ++i) {
    sink_crc = crc32c(buf);
  }
  const auto t1 = std::chrono::steady_clock::now();
  const double crc_sec = std::chrono::duration<double>(t1 - t0).count();
  const double crc_gbps =
      (static_cast<double>(kBufSize) * kCrcIters) / crc_sec / 1e9;
  (void)sink_crc;

  constexpr int kBlakeIters = 16;
  volatile Byte sink_b3 = 0;
  (void)blake3_256(buf);
  const auto b0 = std::chrono::steady_clock::now();
  for (int i = 0; i < kBlakeIters; ++i) {
    const auto d = blake3_256(buf);
    sink_b3 = d[0];
  }
  const auto b1 = std::chrono::steady_clock::now();
  const double b3_sec = std::chrono::duration<double>(b1 - b0).count();
  const double b3_gbps =
      (static_cast<double>(kBufSize) * kBlakeIters) / b3_sec / 1e9;
  (void)sink_b3;

  std::cout << std::fixed << std::setprecision(3)
            << "crc32c_backend=" << crc32c_backend_name()
            << " crc32c_gbps=" << crc_gbps
            << " blake3_backend=" << blake3_backend_name()
            << " blake3_gbps=" << b3_gbps << "\n";

  if (crc_gbps < 10.0) {
    std::cerr << "FAIL: CRC32C throughput " << crc_gbps
              << " GB/s < 10.0 GB/s\n";
    return 1;
  }
  if (std::string_view(blake3_backend_name()) == "libblake3" && b3_gbps < 3.0) {
    std::cerr << "FAIL: libblake3 throughput " << b3_gbps
              << " GB/s < 3.0 GB/s\n";
    return 1;
  }
  if (b3_gbps <= 0.05) {
    std::cerr << "FAIL: BLAKE3 throughput unreasonably low: " << b3_gbps
              << "\n";
    return 1;
  }
  return 0;
}

int run_parity_stdin() {
  std::string line;
  while (std::getline(std::cin, line)) {
    std::istringstream iss(line);
    std::string cmd;
    if (!(iss >> cmd)) {
      continue;
    }
    if (cmd == "HASH") {
      std::string dhex;
      iss >> dhex;
      const auto data = hex_decode(dhex);
      const std::uint32_t c = crc32c(data);
      const auto b = blake3_256(data);
      const auto s = sha256(data);
      if (!s) {
        return 1;
      }
      std::cout << "crc32c=" << std::hex << std::setw(8) << std::setfill('0')
                << c << std::dec << " blake3=" << hex_encode(b)
                << " sha256=" << hex_encode(s.value()) << "\n";
    } else if (cmd == "BLAKE3_KEYED") {
      std::string khex, dhex;
      iss >> khex >> dhex;
      const auto k = hex_array<32>(khex);
      const auto d = hex_decode(dhex);
      std::cout << hex_encode(blake3_keyed(k, d)) << "\n";
    } else if (cmd == "BLAKE3_DERIVE") {
      std::string chex, mhex;
      iss >> chex >> mhex;
      const auto cb = hex_decode(chex);
      const std::string ctx(reinterpret_cast<const char*>(cb.data()), cb.size());
      const auto mat = hex_decode(mhex);
      std::cout << hex_encode(blake3_derive_key(ctx, mat)) << "\n";
    } else if (cmd == "HMAC") {
      std::string khex, dhex;
      iss >> khex >> dhex;
      const auto k = hex_decode(khex);
      const auto d = hex_decode(dhex);
      const auto res = hmac_sha256(k, d);
      if (!res) {
        return 1;
      }
      std::cout << hex_encode(res.value()) << "\n";
    } else if (cmd == "HKDF") {
      std::string shex, ihex, infohex;
      std::size_t len = 0;
      iss >> shex >> ihex >> infohex >> len;
      const auto salt = hex_decode(shex);
      const auto ikm = hex_decode(ihex);
      const auto info = hex_decode(infohex);
      const auto res = hkdf_sha256(salt, ikm, info, len);
      if (!res) {
        return 1;
      }
      std::cout << hex_encode(res.value().view()) << "\n";
    } else {
      return 2;
    }
  }
  return 0;
}

int run_raw_file(const char* path) {
  std::ifstream ifs(path, std::ios::binary);
  if (!ifs) {
    return 1;
  }
  std::vector<Byte> data((std::istreambuf_iterator<char>(ifs)),
                         std::istreambuf_iterator<char>());
  const std::uint32_t c = crc32c(data);
  const auto b = blake3_256(data);
  const auto s = sha256(data);
  if (!s) {
    return 1;
  }
  std::cout << "crc32c=" << std::hex << std::setw(8) << std::setfill('0') << c
            << std::dec << " blake3=" << hex_encode(b)
            << " sha256=" << hex_encode(s.value()) << "\n";
  return 0;
}

}  // namespace

int main(int argc, char** argv) {
  if (argc == 2 && std::string_view(argv[1]) == "--bench") {
    return run_bench();
  }
  if (argc == 2 && std::string_view(argv[1]) == "--parity-stdin") {
    return run_parity_stdin();
  }
  if (argc == 3 && std::string_view(argv[1]) == "--raw-file") {
    return run_raw_file(argv[2]);
  }
  if (!test_crc32c() || !test_blake3() || !test_sha256_hmac_hkdf() ||
      !test_ed25519_random_and_secret()) {
    return 1;
  }
  std::cout << "hfs_crypto_vectors_test: ALL PASSED (crc32c="
            << crc32c_backend_name() << ", blake3=" << blake3_backend_name()
            << ")\n";
  return 0;
}
