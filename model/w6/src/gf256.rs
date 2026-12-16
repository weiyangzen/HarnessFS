//! Exact GF(2^8) (poly 0x11D, generator alpha=0x02) product-code mathematics,
//! 6D commutative parity-of-parity verification, exhaustive 196,860-mask
//! stopping-set peeling + residual GF(2^8) rank solver, and 6-condition
//! compact-stride APPEND_Q / DROP_Q eligibility checker.

pub const GF256_POLY: u16 = 0x11D;
pub const GF256_ALPHA: u8 = 0x02;

#[inline]
pub const fn gf_mul(mut a: u8, mut b: u8) -> u8 {
    let (mut acc, mut i) = (0u8, 0);
    while i < 8 {
        if (b & 1) != 0 { acc ^= a; }
        let hi = a & 0x80;
        a <<= 1;
        if hi != 0 { a ^= 0x1D; }
        b >>= 1;
        i += 1;
    }
    acc
}

pub fn gf_pow_alpha(exp: usize) -> u8 {
    let mut v = 1u8;
    for _ in 0..(exp % 255) { v = gf_mul(v, GF256_ALPHA); }
    v
}

pub fn gf_inv(a: u8) -> u8 {
    assert!(a != 0, "cannot invert 0 in GF(2^8)");
    let (mut res, mut base, mut exp) = (1u8, a, 254u8);
    while exp > 0 {
        if (exp & 1) != 0 { res = gf_mul(res, base); }
        base = gf_mul(base, base);
        exp >>= 1;
    }
    res
}

pub fn verify_gf256_primitive_and_mds() -> Result<(usize, usize), String> {
    let (mut seen, mut cur, mut cycle) = ([false; 256], 1u8, 0usize);
    for _ in 0..255 {
        if cur == 0 || seen[cur as usize] { return Err("GF(2^8) 255-element cycle failed".into()); }
        seen[cur as usize] = true;
        cur = gf_mul(cur, GF256_ALPHA);
        cycle += 1;
    }
    if cur != 1 { return Err(format!("expected alpha^255 == 1, got 0x{cur:02x}")); }
    let mut pows = [0u8; 254];
    for (i, slot) in pows.iter_mut().enumerate() { *slot = gf_pow_alpha(i); }
    let mut mds_pairs = 0usize;
    for a in 0..254 {
        for b in (a + 1)..254 {
            if (pows[a] ^ pows[b]) == 0 { return Err(format!("MDS failure at ({a},{b})")); }
            mds_pairs += 1;
        }
    }
    Ok((cycle, mds_pairs))
}

pub fn encode_product_tensor(
    s: &[usize], p: &[usize], data: &[u8], order: &[usize], inject_non_commutative: bool,
) -> Vec<u8> {
    let d = s.len();
    let k: Vec<usize> = s.iter().zip(p.iter()).map(|(&si, &pi)| si - pi).collect();
    let mut phys = vec![0u8; s.iter().product()];
    let mut strides = vec![1usize; d];
    for i in 1..d { strides[i] = strides[i - 1] * s[i - 1]; }
    for (didx, &byte) in data.iter().enumerate() {
        let (mut tmp, mut fidx) = (didx, 0usize);
        for i in 0..d { fidx += (tmp % k[i]) * strides[i]; tmp /= k[i]; }
        phys[fidx] = byte;
    }
    let mut encoded = vec![false; d];
    for (step, &axis) in order.iter().enumerate() {
        let limits: Vec<usize> = (0..d)
            .map(|j| if j == axis { 1 } else if encoded[j] { s[j] } else { k[j] })
            .collect();
        let (sa, ka, pa) = (strides[axis], k[axis], p[axis]);
        for fiber in 0..limits.iter().product::<usize>() {
            let (mut tmp, mut base) = (fiber, 0usize);
            for j in 0..d { base += (tmp % limits[j]) * strides[j]; tmp /= limits[j]; }
            let (mut pv, mut qv) = (0u8, 0u8);
            for x in 0..ka {
                let v = phys[base + x * sa];
                pv ^= v;
                if pa == 2 {
                    let c = if inject_non_commutative && step > 0 { gf_pow_alpha(x + step) } else { gf_pow_alpha(x) };
                    qv ^= gf_mul(c, v);
                }
            }
            phys[base + ka * sa] = pv;
            if pa == 2 { phys[base + (ka + 1) * sa] = qv; }
        }
        encoded[axis] = true;
    }
    phys
}

pub fn generate_permutations(n: usize) -> Vec<Vec<usize>> {
    let (mut cur, mut out) = ((0..n).collect::<Vec<_>>(), Vec::new());
    fn heap(k: usize, a: &mut [usize], out: &mut Vec<Vec<usize>>) {
        if k == 1 { out.push(a.to_vec()); return; }
        heap(k - 1, a, out);
        for i in 0..(k - 1) {
            if k % 2 == 0 { a.swap(i, k - 1); } else { a.swap(0, k - 1); }
            heap(k - 1, a, out);
        }
    }
    heap(n, &mut cur, &mut out);
    out
}

#[inline]
pub fn peel_4x4(mut erased: u16, p0: u32, p1: u32) -> u16 {
    const ROWS: [u16; 4] = [0x000F, 0x00F0, 0x0F00, 0xF000];
    const COLS: [u16; 4] = [0x1111, 0x2222, 0x4444, 0x8888];
    loop {
        let mut prog = false;
        for &r in &ROWS {
            let m = erased & r;
            if (1..=p0).contains(&m.count_ones()) { erased &= !m; prog = true; }
        }
        for &c in &COLS {
            let m = erased & c;
            if (1..=p1).contains(&m.count_ones()) { erased &= !m; prog = true; }
        }
        if !prog || erased == 0 { return erased; }
    }
}

#[inline]
pub fn peel_2x2x2(mut erased: u8) -> u8 {
    const LINES: [u8; 12] = [
        0x03, 0x0C, 0x30, 0xC0, 0x05, 0x0A, 0x50, 0xA0, 0x11, 0x22, 0x44, 0x88,
    ];
    loop {
        let mut prog = false;
        for &line in &LINES {
            let m = erased & line;
            if m.count_ones() == 1 { erased &= !m; prog = true; }
        }
        if !prog || erased == 0 { return erased; }
    }
}

pub fn gen_row_4x4_66(y0: usize, y1: usize) -> [u8; 4] {
    let ax = |y: usize| -> [u8; 2] { match y { 0 => [1, 0], 1 => [0, 1], 2 => [1, 1], _ => [1, GF256_ALPHA] } };
    let (g0, g1) = (ax(y0), ax(y1));
    [gf_mul(g1[0], g0[0]), gf_mul(g1[0], g0[1]), gf_mul(g1[1], g0[0]), gf_mul(g1[1], g0[1])]
}

pub fn gf256_rank_and_det_4x4(mut mat: [[u8; 4]; 4]) -> (usize, u8) {
    let (mut rank, mut det) = (0usize, 1u8);
    for col in 0..4 {
        let Some(p_row) = (rank..4).find(|&r| mat[r][col] != 0) else { det = 0; continue; };
        if p_row != rank { mat.swap(p_row, rank); }
        let pv = mat[rank][col];
        det = gf_mul(det, pv);
        let inv_pv = gf_inv(pv);
        for c in col..4 { mat[rank][c] = gf_mul(mat[rank][c], inv_pv); }
        for r in (rank + 1)..4 {
            let f = mat[r][col];
            if f != 0 { for c in col..4 { mat[r][c] ^= gf_mul(f, mat[rank][c]); } }
        }
        rank += 1;
    }
    if rank < 4 { det = 0; }
    (rank, det)
}

#[derive(Clone, Debug, Eq, PartialEq)]
pub struct StoppingSetReport {
    pub total_masks_checked: u64,
    pub min_stopping_4x4_55: u32,
    pub min_stopping_4x4_56: u32,
    pub min_stopping_4x4_66: u32,
    pub min_stopping_2x2x2: u32,
    pub witness_recoverable_det: u8,
    pub witness_recoverable_rank: usize,
    pub witness_diagonal_det: u8,
    pub witness_diagonal_rank: usize,
}

pub fn verify_exhaustive_stopping_sets() -> Result<StoppingSetReport, String> {
    let check_4x4 = |p0: u32, p1: u32, exp: u32| -> Result<(u32, u64), String> {
        let (mut min_f, mut cnt) = (u32::MAX, 0u64);
        for mask in 1u16..=u16::MAX {
            cnt += 1;
            if peel_4x4(mask, p0, p1) != 0 {
                let w = mask.count_ones();
                min_f = min_f.min(w);
                if w < exp { return Err(format!("4x4({p0}/{p1}) failed at w={w} < {exp}")); }
            }
        }
        if min_f != exp { return Err(format!("4x4({p0}/{p1}) min stopping {min_f} != {exp}")); }
        Ok((min_f, cnt))
    };
    let ((m55, c55), (m56, c56), (m66, c66)) = (check_4x4(1, 1, 4)?, check_4x4(1, 2, 6)?, check_4x4(2, 2, 9)?);
    let (mut min_cube, mut c_cube) = (u32::MAX, 0u64);
    for mask in 1u8..=u8::MAX {
        c_cube += 1;
        if peel_2x2x2(mask) != 0 { min_cube = min_cube.min(mask.count_ones()); }
    }
    if min_cube != 8 { return Err(format!("2x2x2 min stopping {min_cube} != 8")); }

    let (rec_rank, rec_det) = gf256_rank_and_det_4x4([
        gen_row_4x4_66(0, 0), gen_row_4x4_66(1, 1), gen_row_4x4_66(2, 3), gen_row_4x4_66(3, 2),
    ]);
    if rec_rank != 4 || rec_det != 0x05 { return Err(format!("recoverable witness rank={rec_rank} det=0x{rec_det:02x}")); }
    let (diag_rank, diag_det) = gf256_rank_and_det_4x4([
        gen_row_4x4_66(0, 0), gen_row_4x4_66(1, 1), gen_row_4x4_66(2, 2), gen_row_4x4_66(3, 3),
    ]);
    if diag_rank >= 4 || diag_det != 0x00 { return Err(format!("diagonal witness rank={diag_rank} det=0x{diag_det:02x}")); }

    Ok(StoppingSetReport {
        total_masks_checked: c55 + c56 + c66 + c_cube,
        min_stopping_4x4_55: m55, min_stopping_4x4_56: m56, min_stopping_4x4_66: m66, min_stopping_2x2x2: min_cube,
        witness_recoverable_det: rec_det, witness_recoverable_rank: rec_rank,
        witness_diagonal_det: diag_det, witness_diagonal_rank: diag_rank,
    })
}

#[derive(Clone, Copy, Debug, Eq, Hash, PartialEq)]
pub struct AppendQRequest {
    pub is_drop_q: bool, pub target_axis: u8, pub src_p: [u8; 2], pub live_logical_shards: u8,
    pub merkle_verified: bool, pub available_budget_shards: u8, pub domain_valid: bool, pub fresh_receipts_and_gen: bool,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum AppendQVerdict { Admitted { relocated_shards: u8, new_shards: u8 }, Rejected(&'static str) }

pub fn is_compact_stride_equivalent_4x4(src_p: [u8; 2], tgt_p: [u8; 2], live: u8) -> bool {
    let (ks, kt) = ([4 - src_p[0], 4 - src_p[1]], [4 - tgt_p[0], 4 - tgt_p[1]]);
    (0..live).all(|i| {
        let (sx0, sx1) = (i % ks[0], i / ks[0]);
        sx0 < kt[0] && sx1 < kt[1] && (sx0, sx1) == (i % kt[0], i / kt[0])
    })
}

pub fn evaluate_append_q_guard(req: AppendQRequest, allow_interior_bug: bool) -> AppendQVerdict {
    if req.target_axis > 1 { return AppendQVerdict::Rejected("E_APPEND_Q_INELIGIBLE"); }
    let ax = req.target_axis as usize;
    let mut tgt_p = req.src_p;
    if req.is_drop_q {
        if req.src_p[ax] != 2 { return AppendQVerdict::Rejected("E_APPEND_Q_INELIGIBLE"); }
        tgt_p[ax] = 1;
    } else {
        if req.src_p[ax] != 1 { return AppendQVerdict::Rejected("E_APPEND_Q_INELIGIBLE"); }
        tgt_p[ax] = 2;
    }
    let (ks, kt) = ([4 - req.src_p[0], 4 - req.src_p[1]], [4 - tgt_p[0], 4 - tgt_p[1]]);
    if req.live_logical_shards == 0 || req.live_logical_shards > ks[0] * ks[1] {
        return AppendQVerdict::Rejected("E_APPEND_Q_INELIGIBLE");
    }
    if !allow_interior_bug {
        if !is_compact_stride_equivalent_4x4(req.src_p, tgt_p, req.live_logical_shards) {
            return AppendQVerdict::Rejected("E_APPEND_Q_INELIGIBLE");
        }
    } else if req.live_logical_shards > kt[0] * kt[1] {
        return AppendQVerdict::Rejected("E_APPEND_Q_INELIGIBLE");
    }
    if !req.merkle_verified || !req.fresh_receipts_and_gen { return AppendQVerdict::Rejected("E_APPEND_Q_INELIGIBLE"); }
    if req.available_budget_shards < 8 { return AppendQVerdict::Rejected("E_MIGRATION_ENOSPC"); }
    if !req.domain_valid { return AppendQVerdict::Rejected("E_DOMAIN_OVERLOAD"); }
    AppendQVerdict::Admitted { relocated_shards: 4, new_shards: 4 }
}
