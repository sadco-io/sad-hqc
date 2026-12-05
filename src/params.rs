//! HQC-5 parameters, HQC v5.1 (2026-11-09): Tables 2, 4, 6, 7, 8 and 9 and section 3.1.

/// n: length of the vectors (the smallest primitive prime above n1 n2').
pub const N: usize = 57_637;
/// n1: length of the shortened Reed-Solomon code, in bytes (symbols).
pub const N1: usize = 90;
/// k1: dimension of the shortened Reed-Solomon code, in bytes: the message.
pub const K1: usize = 32;
/// n1 - k1: parity symbols of the Reed-Solomon code (2 t1).
pub const RS_PARITY: usize = N1 - K1;
/// t1: error-correcting capacity of the Reed-Solomon code, in symbols.
pub const T1: usize = 29;
/// n2: length of the duplicated Reed-Muller code, in bytes (640 bits).
pub const N2_BYTES: usize = 80;
/// rm_multiplicity: copies of each RM(1,7) codeword.
pub const RM_MULTIPLICITY: usize = 5;
/// omega: weight of x and y.
pub const OMEGA: usize = 132;
/// omega_r: weight of r1 and r2.
pub const OMEGA_R: usize = 150;
/// omega_e: weight of e.
pub const OMEGA_E: usize = 150;
/// rejection_threshold_n of SampleSupport1 (Table 4): 291 n, the largest multiple of n
/// below 2^24.
pub const REJECTION_THRESHOLD: u32 = 16_772_367;

/// |seed|.
pub const SEED_BYTES: usize = 32;
/// |salt|.
pub const SALT_BYTES: usize = 16;
/// |K|.
pub const SS_BYTES: usize = 32;
/// k / 8: bytes of the message m.
pub const MSG_BYTES: usize = 32;

/// ceil(n / 8): bytes of a vector of R.
pub const VEC_BYTES: usize = N.div_ceil(8);
/// ceil(n / 64): 64-bit words of a vector of R.
pub const VEC_WORDS: usize = N.div_ceil(64);
/// n1 n2 / 8: bytes of v (the truncated vector).
pub const N1N2_BYTES: usize = N1 * N2_BYTES;
/// n1 n2 / 64: words of v (an exact number of words).
pub const N1N2_WORDS: usize = N1N2_BYTES / 8;
/// Coefficients held by the last word of a vector.
pub const LAST_WORD_BITS: usize = N - 64 * (VEC_WORDS - 1);
/// The coefficients of the last word that belong to the vector.
pub const LAST_WORD_MASK: u64 = (1u64 << LAST_WORD_BITS) - 1;
/// mask_n (Table 4): the bits of the last byte that belong to the vector.
pub const LAST_BYTE_MASK: u8 = (1u8 << (N % 8)) - 1;

/// |ek_KEM| = |seed| + ceil(n/8) (Table 9).
pub const EK_BYTES: usize = SEED_BYTES + VEC_BYTES;
/// |dk_KEM| = |seed| (Table 9).
pub const DK_BYTES: usize = SEED_BYTES;
/// |c_KEM| = ceil(n/8) + ceil(n1 n2'/8) + |salt| (Table 9).
pub const CT_BYTES: usize = VEC_BYTES + N1N2_BYTES + SALT_BYTES;

/// Domain separators of section 3.1 (Table 2).
pub const G_DOMAIN: u8 = 0x00;
pub const H_DOMAIN: u8 = 0x01;
pub const I_DOMAIN: u8 = 0x02;
pub const J_DOMAIN: u8 = 0x03;

const _: () = {
    assert!(VEC_BYTES == 7_205);
    assert!(VEC_WORDS == 901);
    assert!(N1N2_BYTES == 7_200 && N1N2_BYTES.is_multiple_of(8));
    assert!(EK_BYTES == 7_237);
    assert!(CT_BYTES == 14_421);
    assert!(LAST_WORD_BITS == 37);
    assert!(LAST_BYTE_MASK == 0x1F);
    assert!(REJECTION_THRESHOLD as usize == 291 * N);
    assert!(REJECTION_THRESHOLD as usize + N > 1 << 24);
    assert!(RS_PARITY == 2 * T1);
    assert!(N2_BYTES == 16 * RM_MULTIPLICITY);
};
