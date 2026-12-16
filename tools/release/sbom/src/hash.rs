use std::fmt::Write;
use std::os::raw::{c_int, c_long, c_uint, c_void};
use std::ptr;

#[repr(C)] struct EvpMd([u8; 0]);
#[repr(C)] struct EvpMdCtx([u8; 0]);
#[repr(C)] struct EvpPkey([u8; 0]);
#[repr(C)] struct EvpPkeyCtx([u8; 0]);
#[repr(C)] struct Bio([u8; 0]);
#[repr(C)] struct BioMethod([u8; 0]);

#[cfg(test)] const EVP_PKEY_RSA: c_int = 6;
const EVP_PKEY_ED25519: c_int = 1087;
const BIO_CTRL_INFO: c_int = 3;

extern "C" {
    fn EVP_MD_CTX_new() -> *mut EvpMdCtx;
    fn EVP_MD_CTX_free(ctx: *mut EvpMdCtx);
    fn EVP_DigestInit_ex(ctx: *mut EvpMdCtx, md_type: *const EvpMd, engine: *mut c_void) -> c_int;
    fn EVP_DigestUpdate(ctx: *mut EvpMdCtx, d: *const c_void, cnt: usize) -> c_int;
    fn EVP_DigestFinal_ex(ctx: *mut EvpMdCtx, md: *mut u8, s: *mut c_uint) -> c_int;
    fn EVP_sha256() -> *const EvpMd;
    fn EVP_sha1() -> *const EvpMd;
    fn EVP_DigestSignInit(ctx: *mut EvpMdCtx, pctx: *mut *mut EvpPkeyCtx, md: *const EvpMd, e: *mut c_void, pkey: *mut EvpPkey) -> c_int;
    fn EVP_DigestSign(ctx: *mut EvpMdCtx, sigret: *mut u8, siglen: *mut usize, tbs: *const u8, tbslen: usize) -> c_int;
    fn EVP_DigestVerifyInit(ctx: *mut EvpMdCtx, pctx: *mut *mut EvpPkeyCtx, md: *const EvpMd, e: *mut c_void, pkey: *mut EvpPkey) -> c_int;
    fn EVP_DigestVerify(ctx: *mut EvpMdCtx, sigret: *const u8, siglen: usize, tbs: *const u8, tbslen: usize) -> c_int;
    fn EVP_PKEY_free(pkey: *mut EvpPkey);
    fn EVP_PKEY_get_base_id(pkey: *const EvpPkey) -> c_int;
    #[cfg(test)] fn EVP_PKEY_CTX_new_id(id: c_int, engine: *mut c_void) -> *mut EvpPkeyCtx;
    #[cfg(test)] fn EVP_PKEY_CTX_free(ctx: *mut EvpPkeyCtx);
    #[cfg(test)] fn EVP_PKEY_keygen_init(ctx: *mut EvpPkeyCtx) -> c_int;
    #[cfg(test)] fn EVP_PKEY_CTX_set_rsa_keygen_bits(ctx: *mut EvpPkeyCtx, bits: c_int) -> c_int;
    #[cfg(test)] fn EVP_PKEY_keygen(ctx: *mut EvpPkeyCtx, ppkey: *mut *mut EvpPkey) -> c_int;
    fn BIO_new(method: *const BioMethod) -> *mut Bio;
    fn BIO_free(bio: *mut Bio) -> c_int;
    fn BIO_s_mem() -> *const BioMethod;
    fn BIO_new_mem_buf(buf: *const c_void, len: c_int) -> *mut Bio;
    fn BIO_ctrl(bio: *mut Bio, cmd: c_int, larg: c_long, parg: *mut c_void) -> c_long;
    fn PEM_read_bio_PrivateKey(bio: *mut Bio, x: *mut *mut EvpPkey, cb: *const c_void, u: *mut c_void) -> *mut EvpPkey;
    fn PEM_read_bio_PUBKEY(bio: *mut Bio, x: *mut *mut EvpPkey, cb: *const c_void, u: *mut c_void) -> *mut EvpPkey;
    fn PEM_write_bio_PUBKEY(bio: *mut Bio, x: *const EvpPkey) -> c_int;
    #[cfg(test)] fn PEM_write_bio_PrivateKey(bio: *mut Bio, x: *const EvpPkey, enc: *const c_void, kstr: *const u8, klen: c_int, cb: *const c_void, u: *mut c_void) -> c_int;
}

pub fn hex(bytes: &[u8]) -> String {
    let mut output = String::with_capacity(bytes.len() * 2);
    for byte in bytes { write!(&mut output, "{byte:02x}").expect("writing to String cannot fail"); }
    output
}

pub fn sha256(data: &[u8]) -> [u8; 32] { let mut out = [0u8; 32]; evp_digest(unsafe { EVP_sha256() }, data, &mut out); out }
pub fn sha1(data: &[u8]) -> [u8; 20] { let mut out = [0u8; 20]; evp_digest(unsafe { EVP_sha1() }, data, &mut out); out }

fn evp_digest(md: *const EvpMd, data: &[u8], out: &mut [u8]) {
    unsafe {
        let ctx = EVP_MD_CTX_new();
        assert!(!ctx.is_null(), "EVP_MD_CTX_new failed");
        let mut out_len: c_uint = 0;
        let ok = EVP_DigestInit_ex(ctx, md, ptr::null_mut()) == 1
            && (data.is_empty() || EVP_DigestUpdate(ctx, data.as_ptr().cast(), data.len()) == 1)
            && EVP_DigestFinal_ex(ctx, out.as_mut_ptr(), &mut out_len) == 1 && out_len as usize == out.len();
        EVP_MD_CTX_free(ctx);
        assert!(ok, "OpenSSL EVP digest computation failed");
    }
}

unsafe fn bio_to_vec(bio: *mut Bio) -> Result<Vec<u8>, String> {
    let mut ptr_out: *const u8 = ptr::null();
    let len = BIO_ctrl(bio, BIO_CTRL_INFO, 0, (&mut ptr_out as *mut *const u8).cast());
    if len <= 0 || ptr_out.is_null() { Err("OpenSSL BIO buffer empty".into()) }
    else { Ok(std::slice::from_raw_parts(ptr_out, len as usize).to_vec()) }
}

unsafe fn load_pem_key(pem: &[u8], private: bool, err_msg: &str) -> Result<*mut EvpPkey, String> {
    let len = c_int::try_from(pem.len()).map_err(|_| "PEM key too large".to_string())?;
    let bio = BIO_new_mem_buf(pem.as_ptr().cast(), len);
    if bio.is_null() { return Err("BIO_new_mem_buf failed".into()); }
    let pkey = if private { PEM_read_bio_PrivateKey(bio, ptr::null_mut(), ptr::null(), ptr::null_mut()) }
        else { PEM_read_bio_PUBKEY(bio, ptr::null_mut(), ptr::null(), ptr::null_mut()) };
    BIO_free(bio);
    if pkey.is_null() { Err(err_msg.into()) } else { Ok(pkey) }
}

pub fn derive_public_key_pem(private_key_pem: &[u8]) -> Result<Vec<u8>, String> {
    unsafe {
        let pkey = load_pem_key(private_key_pem, true, "OpenSSL EVP public-key derivation failed: invalid private key")?;
        let bio_out = BIO_new(BIO_s_mem());
        if bio_out.is_null() { EVP_PKEY_free(pkey); return Err("BIO_new failed".into()); }
        let res = if PEM_write_bio_PUBKEY(bio_out, pkey) == 1 { bio_to_vec(bio_out) } else { Err("OpenSSL EVP PEM_write_bio_PUBKEY failed".into()) };
        BIO_free(bio_out);
        EVP_PKEY_free(pkey);
        res
    }
}

pub fn sign_detached(private_key_pem: &[u8], message: &[u8]) -> Result<Vec<u8>, String> {
    unsafe {
        let pkey = load_pem_key(private_key_pem, true, "OpenSSL EVP signing failed: invalid private key")?;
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
            } else { Err("OpenSSL EVP_DigestSign failed".into()) }
        } else { Err("OpenSSL EVP_DigestSignInit failed".into()) };
        EVP_MD_CTX_free(ctx);
        EVP_PKEY_free(pkey);
        res
    }
}

pub fn verify_detached(public_key_pem: &[u8], message: &[u8], signature: &[u8]) -> Result<(), String> {
    if signature.is_empty() { return Err("provenance signature rejected: empty signature".into()); }
    unsafe {
        let pkey = load_pem_key(public_key_pem, false, "provenance signature rejected: invalid PEM public key")?;
        let ctx = EVP_MD_CTX_new();
        if ctx.is_null() { EVP_PKEY_free(pkey); return Err("EVP_MD_CTX_new failed".into()); }
        let md = if EVP_PKEY_get_base_id(pkey) == EVP_PKEY_ED25519 { ptr::null() } else { EVP_sha256() };
        let ok = EVP_DigestVerifyInit(ctx, ptr::null_mut(), md, ptr::null_mut(), pkey) == 1
            && EVP_DigestVerify(ctx, signature.as_ptr(), signature.len(), message.as_ptr(), message.len()) == 1;
        EVP_MD_CTX_free(ctx);
        EVP_PKEY_free(pkey);
        if ok { Ok(()) } else { Err("provenance signature rejected by OpenSSL EVP_DigestVerify".into()) }
    }
}

#[cfg(test)]
pub fn generate_rsa2048_private_key_pem() -> Result<Vec<u8>, String> {
    unsafe {
        let pctx = EVP_PKEY_CTX_new_id(EVP_PKEY_RSA, ptr::null_mut());
        if pctx.is_null() { return Err("EVP_PKEY_CTX_new_id failed".into()); }
        let mut pkey: *mut EvpPkey = ptr::null_mut();
        let ok = EVP_PKEY_keygen_init(pctx) == 1 && EVP_PKEY_CTX_set_rsa_keygen_bits(pctx, 2048) > 0
            && EVP_PKEY_keygen(pctx, &mut pkey) == 1 && !pkey.is_null();
        EVP_PKEY_CTX_free(pctx);
        if !ok { return Err("EVP_PKEY_keygen failed".into()); }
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

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn standard_vectors() {
        assert_eq!(hex(&sha1(b"abc")), "a9993e364706816aba3e25717850c26c9cd0d89d");
        assert_eq!(hex(&sha256(b"abc")), "ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad");
    }
}
