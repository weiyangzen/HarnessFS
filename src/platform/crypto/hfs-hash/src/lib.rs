#![forbid(unsafe_code)]

use std::fmt;

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum HashError {
    InvalidHexLength,
    InvalidHexChar(usize),
    InvalidHkdfLength,
}

impl fmt::Display for HashError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            HashError::InvalidHexLength => write!(f, "hex string must have even length"),
            HashError::InvalidHexChar(pos) => write!(f, "invalid hex character at byte {}", pos),
            HashError::InvalidHkdfLength => write!(f, "HKDF output length exceeds 255 * 32 bytes"),
        }
    }
}

impl std::error::Error for HashError {}

pub fn constant_time_eq(a: &[u8], b: &[u8]) -> bool {
    if a.len() != b.len() {
        return false;
    }
    let mut diff = 0u8;
    for (&x, &y) in a.iter().zip(b.iter()) {
        diff |= x ^ y;
    }
    diff == 0
}

pub fn hex_encode(bytes: &[u8]) -> String {
    const HEX: &[u8; 16] = b"0123456789abcdef";
    let mut out = String::with_capacity(bytes.len() * 2);
    for &b in bytes {
        out.push(HEX[(b >> 4) as usize] as char);
        out.push(HEX[(b & 0x0f) as usize] as char);
    }
    out
}

pub fn hex_decode(s: &str) -> Result<Vec<u8>, HashError> {
    let bytes = s.as_bytes();
    if bytes.len() % 2 != 0 {
        return Err(HashError::InvalidHexLength);
    }
    let mut out = Vec::with_capacity(bytes.len() / 2);
    for i in (0..bytes.len()).step_by(2) {
        let hi = match bytes[i] {
            b'0'..=b'9' => bytes[i] - b'0',
            b'a'..=b'f' => bytes[i] - b'a' + 10,
            b'A'..=b'F' => bytes[i] - b'A' + 10,
            _ => return Err(HashError::InvalidHexChar(i)),
        };
        let lo = match bytes[i + 1] {
            b'0'..=b'9' => bytes[i + 1] - b'0',
            b'a'..=b'f' => bytes[i + 1] - b'a' + 10,
            b'A'..=b'F' => bytes[i + 1] - b'A' + 10,
            _ => return Err(HashError::InvalidHexChar(i + 1)),
        };
        out.push((hi << 4) | lo);
    }
    Ok(out)
}

const CRC32C_POLY: u32 = 0x82F6_3B78;

const fn build_crc32c_tables() -> [[u32; 256]; 8] {
    let mut tables = [[0u32; 256]; 8];
    let mut i = 0usize;
    while i < 256 {
        let mut c = i as u32;
        let mut k = 0;
        while k < 8 {
            c = if (c & 1) != 0 { (c >> 1) ^ CRC32C_POLY } else { c >> 1 };
            k += 1;
        }
        tables[0][i] = c;
        i += 1;
    }
    let mut s = 1usize;
    while s < 8 {
        let mut j = 0usize;
        while j < 256 {
            let prev = tables[s - 1][j];
            tables[s][j] = (prev >> 8) ^ tables[0][(prev & 0xff) as usize];
            j += 1;
        }
        s += 1;
    }
    tables
}

static CRC32C_TABLES: [[u32; 256]; 8] = build_crc32c_tables();

pub fn crc32c_extend(initial_crc: u32, data: &[u8]) -> u32 {
    let mut crc = !initial_crc;
    let mut chunks = data.chunks_exact(8);
    for chunk in &mut chunks {
        crc ^= u32::from_le_bytes([chunk[0], chunk[1], chunk[2], chunk[3]]);
        let hi = u32::from_le_bytes([chunk[4], chunk[5], chunk[6], chunk[7]]);
        crc = CRC32C_TABLES[7][(crc & 0xff) as usize]
            ^ CRC32C_TABLES[6][((crc >> 8) & 0xff) as usize]
            ^ CRC32C_TABLES[5][((crc >> 16) & 0xff) as usize]
            ^ CRC32C_TABLES[4][((crc >> 24) & 0xff) as usize]
            ^ CRC32C_TABLES[3][(hi & 0xff) as usize]
            ^ CRC32C_TABLES[2][((hi >> 8) & 0xff) as usize]
            ^ CRC32C_TABLES[1][((hi >> 16) & 0xff) as usize]
            ^ CRC32C_TABLES[0][((hi >> 24) & 0xff) as usize];
    }
    for &b in chunks.remainder() {
        crc = (crc >> 8) ^ CRC32C_TABLES[0][((crc ^ (b as u32)) & 0xff) as usize];
    }
    !crc
}

pub fn crc32c(data: &[u8]) -> u32 { crc32c_extend(0, data) }

#[derive(Debug, Clone, Default)]
pub struct Crc32c { crc: u32 }

impl Crc32c {
    pub fn new() -> Self { Self { crc: 0 } }
    pub fn with_seed(seed: u32) -> Self { Self { crc: seed } }
    pub fn update(&mut self, data: &[u8]) { self.crc = crc32c_extend(self.crc, data); }
    pub fn finalize(&self) -> u32 { self.crc }
    pub fn reset(&mut self, seed: u32) { self.crc = seed; }
}

const BLAKE3_IV: [u32; 8] = [
    0x6A09_E667, 0xBB67_AE85, 0x3C6E_F372, 0xA54F_F53A,
    0x510E_527F, 0x9B05_688C, 0x1F83_D9AB, 0x5BE0_CD19,
];
const CHUNK_START: u32 = 1 << 0;
const CHUNK_END: u32 = 1 << 1;
const PARENT: u32 = 1 << 2;
const ROOT: u32 = 1 << 3;
const KEYED_HASH: u32 = 1 << 4;
const DERIVE_KEY_CONTEXT: u32 = 1 << 5;
const DERIVE_KEY_MATERIAL: u32 = 1 << 6;
const BLOCK_LEN: usize = 64;
const CHUNK_LEN: usize = 1024;
const MSG_PERM: [usize; 16] = [2, 6, 3, 10, 7, 0, 4, 13, 1, 11, 12, 5, 9, 14, 15, 8];

#[inline]
fn g(s: &mut [u32; 16], a: usize, b: usize, c: usize, d: usize, mx: u32, my: u32) {
    s[a] = s[a].wrapping_add(s[b]).wrapping_add(mx);
    s[d] = (s[d] ^ s[a]).rotate_right(16);
    s[c] = s[c].wrapping_add(s[d]);
    s[b] = (s[b] ^ s[c]).rotate_right(12);
    s[a] = s[a].wrapping_add(s[b]).wrapping_add(my);
    s[d] = (s[d] ^ s[a]).rotate_right(8);
    s[c] = s[c].wrapping_add(s[d]);
    s[b] = (s[b] ^ s[c]).rotate_right(7);
}

fn compress(cv: &[u32; 8], bw: &[u32; 16], counter: u64, block_len: u32, flags: u32) -> [u32; 16] {
    let mut s = [
        cv[0], cv[1], cv[2], cv[3], cv[4], cv[5], cv[6], cv[7],
        BLAKE3_IV[0], BLAKE3_IV[1], BLAKE3_IV[2], BLAKE3_IV[3],
        counter as u32, (counter >> 32) as u32, block_len, flags,
    ];
    let mut m = *bw;
    for r in 0..7 {
        g(&mut s, 0, 4, 8, 12, m[0], m[1]);
        g(&mut s, 1, 5, 9, 13, m[2], m[3]);
        g(&mut s, 2, 6, 10, 14, m[4], m[5]);
        g(&mut s, 3, 7, 11, 15, m[6], m[7]);
        g(&mut s, 0, 5, 10, 15, m[8], m[9]);
        g(&mut s, 1, 6, 11, 12, m[10], m[11]);
        g(&mut s, 2, 7, 8, 13, m[12], m[13]);
        g(&mut s, 3, 4, 9, 14, m[14], m[15]);
        if r < 6 {
            let mut next = [0u32; 16];
            for i in 0..16 { next[i] = m[MSG_PERM[i]]; }
            m = next;
        }
    }
    for i in 0..8 {
        s[i] ^= s[i + 8];
        s[i + 8] ^= cv[i];
    }
    s
}

fn words16(block: &[u8; 64]) -> [u32; 16] {
    let mut out = [0u32; 16];
    for i in 0..16 {
        let b = i * 4;
        out[i] = u32::from_le_bytes([block[b], block[b + 1], block[b + 2], block[b + 3]]);
    }
    out
}

fn words8(bytes: &[u8; 32]) -> [u32; 8] {
    let mut out = [0u32; 8];
    for i in 0..8 {
        let b = i * 4;
        out[i] = u32::from_le_bytes([bytes[b], bytes[b + 1], bytes[b + 2], bytes[b + 3]]);
    }
    out
}

fn first8(out: [u32; 16]) -> [u32; 8] {
    [out[0], out[1], out[2], out[3], out[4], out[5], out[6], out[7]]
}

#[derive(Clone)]
struct Output {
    input_cv: [u32; 8],
    block_words: [u32; 16],
    counter: u64,
    block_len: u32,
    flags: u32,
}

impl Output {
    fn chaining_value(&self) -> [u32; 8] {
        first8(compress(&self.input_cv, &self.block_words, self.counter, self.block_len, self.flags))
    }
    fn root_hash(&self) -> [u8; 32] {
        let out = compress(&self.input_cv, &self.block_words, self.counter, self.block_len, self.flags | ROOT);
        let mut bytes = [0u8; 32];
        for i in 0..8 { bytes[i * 4..i * 4 + 4].copy_from_slice(&out[i].to_le_bytes()); }
        bytes
    }
}

#[derive(Clone)]
struct ChunkState {
    cv: [u32; 8],
    chunk_counter: u64,
    block: [u8; BLOCK_LEN],
    block_len: u8,
    blocks_compressed: u8,
    flags: u32,
}

impl ChunkState {
    fn new(key: [u32; 8], chunk_counter: u64, flags: u32) -> Self {
        Self { cv: key, chunk_counter, block: [0u8; BLOCK_LEN], block_len: 0, blocks_compressed: 0, flags }
    }
    fn len(&self) -> usize { BLOCK_LEN * (self.blocks_compressed as usize) + (self.block_len as usize) }
    fn start_flag(&self) -> u32 { if self.blocks_compressed == 0 { CHUNK_START } else { 0 } }
    fn update(&mut self, mut input: &[u8]) {
        while !input.is_empty() {
            if self.block_len as usize == BLOCK_LEN {
                let w = words16(&self.block);
                self.cv = first8(compress(&self.cv, &w, self.chunk_counter, BLOCK_LEN as u32, self.flags | self.start_flag()));
                self.blocks_compressed += 1;
                self.block = [0u8; BLOCK_LEN];
                self.block_len = 0;
            }
            let take = (BLOCK_LEN - self.block_len as usize).min(input.len());
            self.block[self.block_len as usize..self.block_len as usize + take].copy_from_slice(&input[..take]);
            self.block_len += take as u8;
            input = &input[take..];
        }
    }
    fn output(&self) -> Output {
        Output {
            input_cv: self.cv,
            block_words: words16(&self.block),
            counter: self.chunk_counter,
            block_len: self.block_len as u32,
            flags: self.flags | self.start_flag() | CHUNK_END,
        }
    }
}

fn parent_output(left: [u32; 8], right: [u32; 8], key: [u32; 8], flags: u32) -> Output {
    let mut bw = [0u32; 16];
    bw[..8].copy_from_slice(&left);
    bw[8..].copy_from_slice(&right);
    Output { input_cv: key, block_words: bw, counter: 0, block_len: BLOCK_LEN as u32, flags: PARENT | flags }
}

#[derive(Clone)]
pub struct Blake3Hasher {
    chunk_state: ChunkState,
    key: [u32; 8],
    cv_stack: [[u32; 8]; 54],
    cv_stack_len: u8,
    flags: u32,
}

impl Default for Blake3Hasher { fn default() -> Self { Self::new() } }

impl Blake3Hasher {
    fn new_internal(key: [u32; 8], flags: u32) -> Self {
        Self { chunk_state: ChunkState::new(key, 0, flags), key, cv_stack: [[0u32; 8]; 54], cv_stack_len: 0, flags }
    }
    pub fn new() -> Self { Self::new_internal(BLAKE3_IV, 0) }
    pub fn new_keyed(key: &[u8; 32]) -> Self { Self::new_internal(words8(key), KEYED_HASH) }
    pub fn new_derive_key(context: &str) -> Self {
        let mut h = Self::new_internal(BLAKE3_IV, DERIVE_KEY_CONTEXT);
        h.update(context.as_bytes());
        Self::new_internal(words8(&h.finalize()), DERIVE_KEY_MATERIAL)
    }
    fn add_chunk_cv(&mut self, mut new_cv: [u32; 8], mut total_chunks: u64) {
        while total_chunks & 1 == 0 {
            self.cv_stack_len -= 1;
            let left = self.cv_stack[self.cv_stack_len as usize];
            new_cv = parent_output(left, new_cv, self.key, self.flags).chaining_value();
            total_chunks >>= 1;
        }
        self.cv_stack[self.cv_stack_len as usize] = new_cv;
        self.cv_stack_len += 1;
    }
    pub fn update(&mut self, mut input: &[u8]) {
        while !input.is_empty() {
            if self.chunk_state.len() == CHUNK_LEN {
                let cv = self.chunk_state.output().chaining_value();
                let total = self.chunk_state.chunk_counter + 1;
                self.add_chunk_cv(cv, total);
                self.chunk_state = ChunkState::new(self.key, total, self.flags);
            }
            let take = (CHUNK_LEN - self.chunk_state.len()).min(input.len());
            self.chunk_state.update(&input[..take]);
            input = &input[take..];
        }
    }
    pub fn finalize(&self) -> [u8; 32] {
        let mut out = self.chunk_state.output();
        let mut rem = self.cv_stack_len as usize;
        while rem > 0 {
            rem -= 1;
            out = parent_output(self.cv_stack[rem], out.chaining_value(), self.key, self.flags);
        }
        out.root_hash()
    }
    pub fn reset(&mut self) {
        self.chunk_state = ChunkState::new(self.key, 0, self.flags);
        self.cv_stack_len = 0;
    }
}

pub fn blake3_256(data: &[u8]) -> [u8; 32] { let mut h = Blake3Hasher::new(); h.update(data); h.finalize() }
pub fn blake3_keyed(key: &[u8; 32], data: &[u8]) -> [u8; 32] { let mut h = Blake3Hasher::new_keyed(key); h.update(data); h.finalize() }
pub fn blake3_derive_key(ctx: &str, mat: &[u8]) -> [u8; 32] { let mut h = Blake3Hasher::new_derive_key(ctx); h.update(mat); h.finalize() }

const SHA256_IV: [u32; 8] = [
    0x6a09_e667, 0xbb67_ae85, 0x3c6e_f372, 0xa54f_f53a,
    0x510e_527f, 0x9b05_688c, 0x1f83_d9ab, 0x5be0_cd19,
];
const SHA256_K: [u32; 64] = [
    0x428a_2f98, 0x7137_4491, 0xb5c0_fbcf, 0xe9b5_dba5, 0x3956_c25b, 0x59f1_11f1, 0x923f_82a4, 0xab1c_5ed5,
    0xd807_aa98, 0x1283_5b01, 0x2431_85be, 0x550c_7dc3, 0x72be_5d74, 0x80de_b1fe, 0x9bdc_06a7, 0xc19b_f174,
    0xe49b_69c1, 0xefbe_4786, 0x0fc1_9dc6, 0x240c_a1cc, 0x2de9_2c6f, 0x4a74_84aa, 0x5cb0_a9dc, 0x76f9_88da,
    0x983e_5152, 0xa831_c66d, 0xb003_27c8, 0xbf59_7fc7, 0xc6e0_0bf3, 0xd5a7_9147, 0x06ca_6351, 0x1429_2967,
    0x27b7_0a85, 0x2e1b_2138, 0x4d2c_6dfc, 0x5338_0d13, 0x650a_7354, 0x766a_0abb, 0x81c2_c92e, 0x9272_2c85,
    0xa2bf_e8a1, 0xa81a_664b, 0xc24b_8b70, 0xc76c_51a3, 0xd192_e819, 0xd699_0624, 0xf40e_3585, 0x106a_a070,
    0x19a4_c116, 0x1e37_6c08, 0x2748_774c, 0x34b0_bcb5, 0x391c_0cb3, 0x4ed8_aa4a, 0x5b9c_ca4f, 0x682e_6ff3,
    0x748f_82ee, 0x78a5_636f, 0x84c8_7814, 0x8cc7_0208, 0x90be_fffa, 0xa450_6ceb, 0xbef9_a3f7, 0xc671_78f2,
];

#[derive(Clone)]
pub struct Sha256Hasher { state: [u32; 8], bit_len: u64, buf: [u8; 64], buf_len: usize }

impl Default for Sha256Hasher { fn default() -> Self { Self::new() } }

impl Sha256Hasher {
    pub fn new() -> Self { Self { state: SHA256_IV, bit_len: 0, buf: [0u8; 64], buf_len: 0 } }
    pub fn reset(&mut self) { self.state = SHA256_IV; self.bit_len = 0; self.buf = [0u8; 64]; self.buf_len = 0; }
    fn compress_block(state: &mut [u32; 8], block: &[u8; 64]) {
        let mut w = [0u32; 64];
        for i in 0..16 { w[i] = u32::from_be_bytes([block[i*4], block[i*4+1], block[i*4+2], block[i*4+3]]); }
        for i in 16..64 {
            let s0 = w[i-15].rotate_right(7) ^ w[i-15].rotate_right(18) ^ (w[i-15] >> 3);
            let s1 = w[i-2].rotate_right(17) ^ w[i-2].rotate_right(19) ^ (w[i-2] >> 10);
            w[i] = w[i-16].wrapping_add(s0).wrapping_add(w[i-7]).wrapping_add(s1);
        }
        let [mut a, mut b, mut c, mut d, mut e, mut f, mut g_v, mut h] = *state;
        for i in 0..64 {
            let s1 = e.rotate_right(6) ^ e.rotate_right(11) ^ e.rotate_right(25);
            let t1 = h.wrapping_add(s1).wrapping_add((e & f) ^ ((!e) & g_v)).wrapping_add(SHA256_K[i]).wrapping_add(w[i]);
            let s0 = a.rotate_right(2) ^ a.rotate_right(13) ^ a.rotate_right(22);
            let t2 = s0.wrapping_add((a & b) ^ (a & c) ^ (b & c));
            h = g_v; g_v = f; f = e; e = d.wrapping_add(t1); d = c; c = b; b = a; a = t1.wrapping_add(t2);
        }
        for (dst, v) in state.iter_mut().zip([a, b, c, d, e, f, g_v, h]) { *dst = dst.wrapping_add(v); }
    }
    pub fn update(&mut self, mut data: &[u8]) {
        self.bit_len = self.bit_len.wrapping_add((data.len() as u64).wrapping_mul(8));
        if self.buf_len > 0 {
            let take = (64 - self.buf_len).min(data.len());
            self.buf[self.buf_len..self.buf_len + take].copy_from_slice(&data[..take]);
            self.buf_len += take;
            data = &data[take..];
            if self.buf_len == 64 { let blk = self.buf; Self::compress_block(&mut self.state, &blk); self.buf_len = 0; }
        }
        while data.len() >= 64 {
            let mut blk = [0u8; 64]; blk.copy_from_slice(&data[..64]);
            Self::compress_block(&mut self.state, &blk);
            data = &data[64..];
        }
        if !data.is_empty() { self.buf[..data.len()].copy_from_slice(data); self.buf_len = data.len(); }
    }
    pub fn finalize(&self) -> [u8; 32] {
        let mut c = self.clone();
        c.buf[c.buf_len] = 0x80; c.buf_len += 1;
        if c.buf_len > 56 {
            for x in &mut c.buf[c.buf_len..64] { *x = 0; }
            let blk = c.buf; Self::compress_block(&mut c.state, &blk); c.buf_len = 0;
        }
        for x in &mut c.buf[c.buf_len..56] { *x = 0; }
        c.buf[56..64].copy_from_slice(&c.bit_len.to_be_bytes());
        let blk = c.buf; Self::compress_block(&mut c.state, &blk);
        let mut out = [0u8; 32];
        for i in 0..8 { out[i*4..i*4+4].copy_from_slice(&c.state[i].to_be_bytes()); }
        out
    }
}

pub fn sha256(data: &[u8]) -> [u8; 32] { let mut h = Sha256Hasher::new(); h.update(data); h.finalize() }

pub fn hmac_sha256(key: &[u8], data: &[u8]) -> [u8; 32] {
    let mut kb = [0u8; 64];
    if key.len() > 64 { kb[..32].copy_from_slice(&sha256(key)); } else { kb[..key.len()].copy_from_slice(key); }
    let mut ipad = [0x36u8; 64];
    let mut opad = [0x5cu8; 64];
    for i in 0..64 { ipad[i] ^= kb[i]; opad[i] ^= kb[i]; }
    let mut inner = Sha256Hasher::new(); inner.update(&ipad); inner.update(data);
    let mut outer = Sha256Hasher::new(); outer.update(&opad); outer.update(&inner.finalize());
    outer.finalize()
}

pub fn hkdf_sha256_extract(salt: &[u8], ikm: &[u8]) -> [u8; 32] {
    let zeros = [0u8; 32];
    hmac_sha256(if salt.is_empty() { &zeros[..] } else { salt }, ikm)
}

pub fn hkdf_sha256_expand(prk: &[u8], info: &[u8], out_len: usize) -> Result<Vec<u8>, HashError> {
    if out_len > 255 * 32 { return Err(HashError::InvalidHkdfLength); }
    let mut okm = Vec::with_capacity(out_len);
    let mut t = Vec::new();
    let mut counter = 1u8;
    while okm.len() < out_len {
        let mut msg = Vec::with_capacity(t.len() + info.len() + 1);
        msg.extend_from_slice(&t); msg.extend_from_slice(info); msg.push(counter);
        let next = hmac_sha256(prk, &msg);
        t.clear(); t.extend_from_slice(&next);
        okm.extend_from_slice(&next[..(out_len - okm.len()).min(32)]);
        counter = counter.wrapping_add(1);
    }
    Ok(okm)
}

pub fn hkdf_sha256(salt: &[u8], ikm: &[u8], info: &[u8], out_len: usize) -> Result<Vec<u8>, HashError> {
    hkdf_sha256_expand(&hkdf_sha256_extract(salt, ikm), info, out_len)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn pattern(len: usize) -> Vec<u8> { (0..len).map(|i| (i % 251) as u8).collect() }

    #[test]
    fn crc32c_rfc3720_vectors() {
        assert_eq!(crc32c(b""), 0x0000_0000);
        assert_eq!(crc32c(&[0u8; 32]), 0x8a91_36aa);
        assert_eq!(crc32c(&[0xffu8; 32]), 0x62a8_ab43);
        assert_eq!(crc32c(&(0u8..32).collect::<Vec<_>>()), 0x46dd_794e);
        assert_eq!(crc32c(&(0u8..32).rev().collect::<Vec<_>>()), 0x113f_db5c);
        assert_eq!(crc32c(b"123456789"), 0xe306_9283);
        let mut h = Crc32c::new(); h.update(b"1234"); h.update(b"56789");
        assert_eq!(h.finalize(), 0xe306_9283);
    }

    #[test]
    fn blake3_official_vectors() {
        assert_eq!(hex_encode(&blake3_256(b"")), "af1349b9f5f9a1a6a0404dea36dcc9499bcb25c9adc112b7cc9a93cae41f3262");
        assert_eq!(hex_encode(&blake3_256(b"abc")), "6437b3ac38465133ffb63b75273a8db548c558465d79db03fd359c6cd5bd9d85");
        assert_eq!(hex_encode(&blake3_256(&pattern(1024))), "42214739f095a406f3fc83deb889744ac00df831c10daa55189b5d121c855af7");
        assert_eq!(hex_encode(&blake3_256(&pattern(1025))), "d00278ae47eb27b34faecf67b4fe263f82d5412916c1ffd97c8cb7fb814b8444");
        assert_eq!(hex_encode(&blake3_256(&pattern(2049))), "5f4d72f40d7a5f82b15ca2b2e44b1de3c2ef86c426c95c1af0b6879522563030");
        assert_eq!(hex_encode(&blake3_256(&pattern(1_048_577))), "2f053cd7472cf0cd2f9adaf45c1180255b91b9a865404a63671a0ee5f792ed33");
        let key: [u8; 32] = *b"whats the Elvish word for friend";
        assert_eq!(hex_encode(&blake3_keyed(&key, &pattern(1025))), "357dc55de0c7e382c900fd6e320acc04146be01db6a8ce7210b7189bd664ea69");
        assert_eq!(hex_encode(&blake3_derive_key("BLAKE3 2019-12-27 16:29:52 test vectors context", &pattern(2049))),
                   "2ea477c5515cc3dd606512ee72bb3e0e758cfae7232826f35fb98ca1bcbdf273");
        let mut h = Blake3Hasher::new();
        for c in pattern(2049).chunks(137) { h.update(c); }
        assert_eq!(h.finalize(), blake3_256(&pattern(2049)));
    }

    #[test]
    fn sha256_hmac_hkdf_vectors() {
        assert_eq!(hex_encode(&sha256(b"abc")), "ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad");
        assert_eq!(hex_encode(&hmac_sha256(b"Jefe", b"what do ya want for nothing?")), "5bdcc146bf60754e6a042426089575c75a003f089d2739839dec58b964ec3843");
        let okm = hkdf_sha256(&(0u8..=0x0c).collect::<Vec<_>>(), &[0x0bu8; 22], &(0xf0u8..=0xf9).collect::<Vec<_>>(), 42).unwrap();
        assert_eq!(hex_encode(&okm), "3cb25f25faacd57a90434f64d0362f2a2d2d0a90cf1a5a4c5db02d56ecc4c5bf34007208d5b887185865");
        assert!(constant_time_eq(&okm, &okm) && !constant_time_eq(b"abc", b"abd"));
        assert!(hex_decode("0").is_err() && hex_decode("zz").is_err());
    }
}
