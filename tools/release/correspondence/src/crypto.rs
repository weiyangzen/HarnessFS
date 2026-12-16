use std::os::raw::{c_char, c_int, c_long, c_uint, c_ulong, c_void};
use std::ptr;

#[repr(C)] struct EvpMd([u8; 0]);
#[repr(C)] struct EvpMdCtx([u8; 0]);
#[repr(C)] struct EvpPkey([u8; 0]);
#[repr(C)] struct EvpPkeyCtx([u8; 0]);
#[repr(C)] struct Bio([u8; 0]);
#[repr(C)] struct BioMethod([u8; 0]);

#[repr(C)]
struct ZStream {
    next_in: *const u8, avail_in: c_uint, total_in: c_ulong,
    next_out: *mut u8, avail_out: c_uint, total_out: c_ulong,
    msg: *const c_char, state: *mut c_void, zalloc: *const c_void, zfree: *const c_void,
    opaque: *mut c_void, data_type: c_int, adler: c_ulong, reserved: c_ulong,
}

const EVP_PKEY_RSA: c_int = 6;
const EVP_PKEY_ED25519: c_int = 1087;
const BIO_CTRL_INFO: c_int = 3;
const Z_OK: c_int = 0;
const Z_STREAM_END: c_int = 1;
const Z_FINISH: c_int = 4;
const Z_NO_FLUSH: c_int = 0;
const Z_DEFLATED: c_int = 8;
const Z_DEFAULT_STRATEGY: c_int = 0;

extern "C" {
    fn EVP_MD_CTX_new() -> *mut EvpMdCtx;
    fn EVP_MD_CTX_free(ctx: *mut EvpMdCtx);
    fn EVP_DigestInit_ex(ctx: *mut EvpMdCtx, md_type: *const EvpMd, engine: *mut c_void) -> c_int;
    fn EVP_DigestUpdate(ctx: *mut EvpMdCtx, d: *const c_void, cnt: usize) -> c_int;
    fn EVP_DigestFinal_ex(ctx: *mut EvpMdCtx, md: *mut u8, s: *mut c_uint) -> c_int;
    fn EVP_sha256() -> *const EvpMd;
    fn EVP_md5() -> *const EvpMd;
    fn EVP_DigestSignInit(ctx: *mut EvpMdCtx, pctx: *mut *mut EvpPkeyCtx, md: *const EvpMd, e: *mut c_void, pkey: *mut EvpPkey) -> c_int;
    fn EVP_DigestSign(ctx: *mut EvpMdCtx, sigret: *mut u8, siglen: *mut usize, tbs: *const u8, tbslen: usize) -> c_int;
    fn EVP_DigestVerifyInit(ctx: *mut EvpMdCtx, pctx: *mut *mut EvpPkeyCtx, md: *const EvpMd, e: *mut c_void, pkey: *mut EvpPkey) -> c_int;
    fn EVP_DigestVerify(ctx: *mut EvpMdCtx, sigret: *const u8, siglen: usize, tbs: *const u8, tbslen: usize) -> c_int;
    fn EVP_PKEY_free(pkey: *mut EvpPkey);
    fn EVP_PKEY_get_base_id(pkey: *const EvpPkey) -> c_int;
    fn EVP_PKEY_CTX_new_id(id: c_int, engine: *mut c_void) -> *mut EvpPkeyCtx;
    fn EVP_PKEY_CTX_free(ctx: *mut EvpPkeyCtx);
    fn EVP_PKEY_keygen_init(ctx: *mut EvpPkeyCtx) -> c_int;
    fn EVP_PKEY_CTX_set_rsa_keygen_bits(ctx: *mut EvpPkeyCtx, bits: c_int) -> c_int;
    fn EVP_PKEY_keygen(ctx: *mut EvpPkeyCtx, ppkey: *mut *mut EvpPkey) -> c_int;
    fn BIO_new(method: *const BioMethod) -> *mut Bio;
    fn BIO_free(bio: *mut Bio) -> c_int;
    fn BIO_s_mem() -> *const BioMethod;
    fn BIO_new_mem_buf(buf: *const c_void, len: c_int) -> *mut Bio;
    fn BIO_ctrl(bio: *mut Bio, cmd: c_int, larg: c_long, parg: *mut c_void) -> c_long;
    fn PEM_read_bio_PrivateKey(bio: *mut Bio, x: *mut *mut EvpPkey, cb: *const c_void, u: *mut c_void) -> *mut EvpPkey;
    fn PEM_read_bio_PUBKEY(bio: *mut Bio, x: *mut *mut EvpPkey, cb: *const c_void, u: *mut c_void) -> *mut EvpPkey;
    fn PEM_write_bio_PUBKEY(bio: *mut Bio, x: *const EvpPkey) -> c_int;
    fn PEM_write_bio_PrivateKey(bio: *mut Bio, x: *const EvpPkey, enc: *const c_void, kstr: *const u8, klen: c_int, cb: *const c_void, u: *mut c_void) -> c_int;
    fn RAND_bytes(buf: *mut u8, num: c_int) -> c_int;
    fn zlibVersion() -> *const c_char;
    fn inflateInit2_(strm: *mut ZStream, window_bits: c_int, version: *const c_char, stream_size: c_int) -> c_int;
    fn inflate(strm: *mut ZStream, flush: c_int) -> c_int;
    fn inflateEnd(strm: *mut ZStream) -> c_int;
    fn deflateInit2_(strm: *mut ZStream, level: c_int, method: c_int, window_bits: c_int, mem_level: c_int, strategy: c_int, version: *const c_char, stream_size: c_int) -> c_int;
    fn deflate(strm: *mut ZStream, flush: c_int) -> c_int;
    fn deflateEnd(strm: *mut ZStream) -> c_int;
}

pub struct EvpSha256 { ctx: *mut EvpMdCtx }

impl EvpSha256 {
    pub fn new() -> Self {
        unsafe {
            let ctx = EVP_MD_CTX_new();
            assert!(!ctx.is_null() && EVP_DigestInit_ex(ctx, EVP_sha256(), ptr::null_mut()) == 1);
            Self { ctx }
        }
    }
    pub fn update(&mut self, data: &[u8]) {
        if !data.is_empty() {
            assert_eq!(unsafe { EVP_DigestUpdate(self.ctx, data.as_ptr().cast(), data.len()) }, 1);
        }
    }
    pub fn finish(self) -> [u8; 32] {
        let (mut out, mut out_len) = ([0u8; 32], 0 as c_uint);
        assert!(unsafe { EVP_DigestFinal_ex(self.ctx, out.as_mut_ptr(), &mut out_len) } == 1 && out_len == 32);
        out
    }
}

impl Default for EvpSha256 { fn default() -> Self { Self::new() } }
impl Drop for EvpSha256 { fn drop(&mut self) { if !self.ctx.is_null() { unsafe { EVP_MD_CTX_free(self.ctx) }; } } }

pub fn md5_bytes(data: &[u8]) -> Result<[u8; 16], String> {
    unsafe {
        let ctx = EVP_MD_CTX_new();
        if ctx.is_null() { return Err("EVP_MD_CTX_new failed".into()); }
        let (mut out, mut out_len) = ([0u8; 16], 0 as c_uint);
        let ok = EVP_DigestInit_ex(ctx, EVP_md5(), ptr::null_mut()) == 1
            && (data.is_empty() || EVP_DigestUpdate(ctx, data.as_ptr().cast(), data.len()) == 1)
            && EVP_DigestFinal_ex(ctx, out.as_mut_ptr(), &mut out_len) == 1 && out_len == 16;
        EVP_MD_CTX_free(ctx);
        if ok { Ok(out) } else { Err("OpenSSL EVP_md5 digest failed".into()) }
    }
}

pub fn csprng_bytes(output: &mut [u8]) -> Result<(), String> {
    if output.is_empty() { return Ok(()); }
    let len = c_int::try_from(output.len()).map_err(|_| "CSPRNG length overflow".to_string())?;
    if unsafe { RAND_bytes(output.as_mut_ptr(), len) } == 1 { Ok(()) } else { Err("OpenSSL RAND_bytes CSPRNG failed".into()) }
}

unsafe fn bio_to_vec(bio: *mut Bio) -> Result<Vec<u8>, String> {
    let mut ptr_out: *const u8 = ptr::null();
    let len = BIO_ctrl(bio, BIO_CTRL_INFO, 0, (&mut ptr_out as *mut *const u8).cast());
    if len <= 0 || ptr_out.is_null() { Err("OpenSSL BIO buffer empty".into()) }
    else { Ok(std::slice::from_raw_parts(ptr_out, len as usize).to_vec()) }
}

unsafe fn load_pem_key(pem: &[u8], private: bool) -> Result<*mut EvpPkey, String> {
    let len = c_int::try_from(pem.len()).map_err(|_| "PEM key too large".to_string())?;
    let bio = BIO_new_mem_buf(pem.as_ptr().cast(), len);
    if bio.is_null() { return Err("BIO_new_mem_buf failed".into()); }
    let pkey = if private { PEM_read_bio_PrivateKey(bio, ptr::null_mut(), ptr::null(), ptr::null_mut()) }
        else { PEM_read_bio_PUBKEY(bio, ptr::null_mut(), ptr::null(), ptr::null_mut()) };
    BIO_free(bio);
    if pkey.is_null() { Err("OpenSSL EVP failed to parse PEM key".into()) } else { Ok(pkey) }
}

pub fn derive_public_key_pem(private_key_pem: &[u8]) -> Result<Vec<u8>, String> {
    unsafe {
        let pkey = load_pem_key(private_key_pem, true)?;
        let bio = BIO_new(BIO_s_mem());
        if bio.is_null() { EVP_PKEY_free(pkey); return Err("BIO_new failed".into()); }
        let res = if PEM_write_bio_PUBKEY(bio, pkey) == 1 { bio_to_vec(bio) } else { Err("PEM_write_bio_PUBKEY failed".into()) };
        BIO_free(bio);
        EVP_PKEY_free(pkey);
        res
    }
}

pub fn sign_detached(private_key_pem: &[u8], message: &[u8]) -> Result<Vec<u8>, String> {
    unsafe {
        let pkey = load_pem_key(private_key_pem, true)?;
        let ctx = EVP_MD_CTX_new();
        if ctx.is_null() { EVP_PKEY_free(pkey); return Err("EVP_MD_CTX_new failed".into()); }
        let md = if EVP_PKEY_get_base_id(pkey) == EVP_PKEY_ED25519 { ptr::null() } else { EVP_sha256() };
        let mut sig_len: usize = 0;
        let res = if EVP_DigestSignInit(ctx, ptr::null_mut(), md, ptr::null_mut(), pkey) == 1
            && EVP_DigestSign(ctx, ptr::null_mut(), &mut sig_len, message.as_ptr(), message.len()) == 1 && sig_len > 0
        {
            let mut sig = vec![0u8; sig_len];
            if EVP_DigestSign(ctx, sig.as_mut_ptr(), &mut sig_len, message.as_ptr(), message.len()) == 1 {
                sig.truncate(sig_len); Ok(sig)
            } else { Err("EVP_DigestSign failed".into()) }
        } else { Err("EVP_DigestSignInit failed".into()) };
        EVP_MD_CTX_free(ctx);
        EVP_PKEY_free(pkey);
        res
    }
}

pub fn verify_detached(public_key_pem: &[u8], message: &[u8], signature: &[u8]) -> Result<(), String> {
    if signature.is_empty() { return Err("empty signature rejected".into()); }
    unsafe {
        let pkey = load_pem_key(public_key_pem, false)?;
        let ctx = EVP_MD_CTX_new();
        if ctx.is_null() { EVP_PKEY_free(pkey); return Err("EVP_MD_CTX_new failed".into()); }
        let md = if EVP_PKEY_get_base_id(pkey) == EVP_PKEY_ED25519 { ptr::null() } else { EVP_sha256() };
        let ok = EVP_DigestVerifyInit(ctx, ptr::null_mut(), md, ptr::null_mut(), pkey) == 1
            && EVP_DigestVerify(ctx, signature.as_ptr(), signature.len(), message.as_ptr(), message.len()) == 1;
        EVP_MD_CTX_free(ctx);
        EVP_PKEY_free(pkey);
        if ok { Ok(()) } else { Err("OpenSSL EVP signature verification failed".into()) }
    }
}

pub fn generate_rsa2048_private_key_pem() -> Result<Vec<u8>, String> { generate_private_key_pem(EVP_PKEY_RSA, 2048) }
pub fn generate_ed25519_private_key_pem() -> Result<Vec<u8>, String> { generate_private_key_pem(EVP_PKEY_ED25519, 0) }

fn generate_private_key_pem(key_id: c_int, rsa_bits: c_int) -> Result<Vec<u8>, String> {
    unsafe {
        let pctx = EVP_PKEY_CTX_new_id(key_id, ptr::null_mut());
        if pctx.is_null() { return Err("EVP_PKEY_CTX_new_id failed".into()); }
        let mut pkey: *mut EvpPkey = ptr::null_mut();
        let ok = EVP_PKEY_keygen_init(pctx) == 1
            && (rsa_bits == 0 || EVP_PKEY_CTX_set_rsa_keygen_bits(pctx, rsa_bits) > 0)
            && EVP_PKEY_keygen(pctx, &mut pkey) == 1 && !pkey.is_null();
        EVP_PKEY_CTX_free(pctx);
        if !ok { return Err("OpenSSL EVP_PKEY_keygen failed".into()); }
        let bio = BIO_new(BIO_s_mem());
        if bio.is_null() { EVP_PKEY_free(pkey); return Err("BIO_new failed".into()); }
        let res = if PEM_write_bio_PrivateKey(bio, pkey, ptr::null(), ptr::null(), 0, ptr::null(), ptr::null_mut()) == 1 {
            bio_to_vec(bio)
        } else { Err("PEM_write_bio_PrivateKey failed".into()) };
        BIO_free(bio);
        EVP_PKEY_free(pkey);
        res
    }
}

pub fn gunzip_bounded(input: &[u8], max_output_bytes: usize) -> Result<Vec<u8>, String> {
    if input.is_empty() { return Err("empty gzip stream".into()); }
    unsafe {
        let mut stream: ZStream = std::mem::zeroed();
        stream.next_in = input.as_ptr();
        stream.avail_in = c_uint::try_from(input.len()).map_err(|_| "gzip input too large".to_string())?;
        if inflateInit2_(&mut stream, 31, zlibVersion(), std::mem::size_of::<ZStream>() as c_int) != Z_OK {
            return Err("zlib inflateInit2 failed".into());
        }
        let (mut output, mut chunk) = (Vec::new(), [0u8; 32 * 1024]);
        loop {
            stream.next_out = chunk.as_mut_ptr();
            stream.avail_out = chunk.len() as c_uint;
            let status = inflate(&mut stream, Z_NO_FLUSH);
            let produced = chunk.len() - (stream.avail_out as usize);
            if output.len() + produced > max_output_bytes {
                inflateEnd(&mut stream);
                return Err("decompressed DEB tar exceeds maximum allowed size".into());
            }
            output.extend_from_slice(&chunk[..produced]);
            if status == Z_STREAM_END {
                let trailing = stream.avail_in;
                inflateEnd(&mut stream);
                return if trailing != 0 { Err("trailing bytes after gzip stream in DEB member".into()) } else { Ok(output) };
            }
            if status != Z_OK || (produced == 0 && stream.avail_in == 0) {
                inflateEnd(&mut stream);
                return Err(format!("malformed or truncated gzip stream in DEB member ({status})"));
            }
        }
    }
}

pub fn gzip_deterministic(input: &[u8]) -> Result<Vec<u8>, String> {
    unsafe {
        let mut stream: ZStream = std::mem::zeroed();
        stream.next_in = input.as_ptr();
        stream.avail_in = c_uint::try_from(input.len()).map_err(|_| "gzip input too large".to_string())?;
        if deflateInit2_(&mut stream, 6, Z_DEFLATED, 31, 8, Z_DEFAULT_STRATEGY, zlibVersion(), std::mem::size_of::<ZStream>() as c_int) != Z_OK {
            return Err("zlib deflateInit2 failed".into());
        }
        let (mut output, mut chunk) = (Vec::new(), [0u8; 32 * 1024]);
        loop {
            stream.next_out = chunk.as_mut_ptr();
            stream.avail_out = chunk.len() as c_uint;
            let status = deflate(&mut stream, Z_FINISH);
            output.extend_from_slice(&chunk[..chunk.len() - (stream.avail_out as usize)]);
            if status == Z_STREAM_END {
                deflateEnd(&mut stream);
                if output.len() >= 10 { output[4..8].fill(0); output[9] = 3; }
                return Ok(output);
            }
            if status != Z_OK {
                deflateEnd(&mut stream);
                return Err(format!("zlib deflate failed ({status})"));
            }
        }
    }
}
