//! NIST's known-answer generator randomness (the `rng.c` of the NIST submission kit:
//! AES-256 CTR_DRBG without derivation function, as SP 800-90A describes it), on an AES-256
//! written here from FIPS 197 for the tests only (not constant-time; never used by the
//! library). The S-box is computed from its definition (inverse in GF(2^8) modulo
//! X^8 + X^4 + X^3 + X + 1, then the affine map), which is the field this crate's `gf`
//! module also implements.

use crate::gf;

fn sbox() -> [u8; 256] {
    let mut s = [0u8; 256];
    for (x, o) in s.iter_mut().enumerate() {
        let b = gf::inv(x as u8);
        *o = b ^ b.rotate_left(1) ^ b.rotate_left(2) ^ b.rotate_left(3) ^ b.rotate_left(4) ^ 0x63;
    }
    s
}

pub struct Aes256 {
    rk: [[u8; 16]; 15],
    sbox: [u8; 256],
}

impl Aes256 {
    pub fn new(key: &[u8; 32]) -> Self {
        let sbox = sbox();
        let mut w = [[0u8; 4]; 60];
        for i in 0..8 {
            w[i].copy_from_slice(&key[4 * i..4 * i + 4]);
        }
        let mut rcon = 1u8;
        for i in 8..60 {
            let mut t = w[i - 1];
            if i % 8 == 0 {
                t = [
                    sbox[t[1] as usize] ^ rcon,
                    sbox[t[2] as usize],
                    sbox[t[3] as usize],
                    sbox[t[0] as usize],
                ];
                rcon = gf::mul(rcon, 2);
            } else if i % 8 == 4 {
                t = [
                    sbox[t[0] as usize],
                    sbox[t[1] as usize],
                    sbox[t[2] as usize],
                    sbox[t[3] as usize],
                ];
            }
            for k in 0..4 {
                w[i][k] = w[i - 8][k] ^ t[k];
            }
        }
        let mut rk = [[0u8; 16]; 15];
        for r in 0..15 {
            for c in 0..4 {
                rk[r][4 * c..4 * c + 4].copy_from_slice(&w[4 * r + c]);
            }
        }
        Aes256 { rk, sbox }
    }

    pub fn encrypt(&self, block: &[u8; 16]) -> [u8; 16] {
        let mut s = *block;
        for (x, k) in s.iter_mut().zip(self.rk[0].iter()) {
            *x ^= k;
        }
        for round in 1..15 {
            for x in s.iter_mut() {
                *x = self.sbox[*x as usize];
            }
            let mut t = [0u8; 16];
            for c in 0..4 {
                for r in 0..4 {
                    t[r + 4 * c] = s[r + 4 * ((c + r) % 4)];
                }
            }
            s = t;
            if round != 14 {
                for c in 0..4 {
                    let a = [s[4 * c], s[4 * c + 1], s[4 * c + 2], s[4 * c + 3]];
                    let m2 = |x: u8| gf::mul(x, 2);
                    let m3 = |x: u8| gf::mul(x, 3);
                    s[4 * c] = m2(a[0]) ^ m3(a[1]) ^ a[2] ^ a[3];
                    s[4 * c + 1] = a[0] ^ m2(a[1]) ^ m3(a[2]) ^ a[3];
                    s[4 * c + 2] = a[0] ^ a[1] ^ m2(a[2]) ^ m3(a[3]);
                    s[4 * c + 3] = m3(a[0]) ^ a[1] ^ a[2] ^ m2(a[3]);
                }
            }
            for (x, k) in s.iter_mut().zip(self.rk[round].iter()) {
                *x ^= k;
            }
        }
        s
    }
}

pub struct Drbg {
    key: [u8; 32],
    v: [u8; 16],
}

fn increment(v: &mut [u8; 16]) {
    for b in v.iter_mut().rev() {
        if *b == 0xFF {
            *b = 0;
        } else {
            *b += 1;
            break;
        }
    }
}

impl Drbg {
    /// randombytes_init(entropy_input, NULL, 256).
    pub fn new(entropy: &[u8; 48]) -> Self {
        let mut d = Drbg {
            key: [0; 32],
            v: [0; 16],
        };
        d.update(Some(entropy));
        d
    }

    fn update(&mut self, provided: Option<&[u8; 48]>) {
        let aes = Aes256::new(&self.key);
        let mut temp = [0u8; 48];
        for i in 0..3 {
            increment(&mut self.v);
            temp[16 * i..16 * i + 16].copy_from_slice(&aes.encrypt(&self.v));
        }
        if let Some(p) = provided {
            for (t, x) in temp.iter_mut().zip(p.iter()) {
                *t ^= x;
            }
        }
        self.key.copy_from_slice(&temp[..32]);
        self.v.copy_from_slice(&temp[32..]);
    }

    /// randombytes(x, xlen).
    pub fn fill(&mut self, out: &mut [u8]) {
        let aes = Aes256::new(&self.key);
        for chunk in out.chunks_mut(16) {
            increment(&mut self.v);
            let b = aes.encrypt(&self.v);
            chunk.copy_from_slice(&b[..chunk.len()]);
        }
        self.update(None);
    }
}

pub fn hex(s: &str) -> Vec<u8> {
    (0..s.len() / 2)
        .map(|i| u8::from_str_radix(&s[2 * i..2 * i + 2], 16).unwrap())
        .collect()
}

#[test]
fn aes256_fips197_appendix_c3() {
    let key: [u8; 32] = core::array::from_fn(|i| i as u8);
    let pt: [u8; 16] = hex("00112233445566778899aabbccddeeff").try_into().unwrap();
    let want = hex("8ea2b7ca516745bfeafc49904b496089");
    assert_eq!(Aes256::new(&key).encrypt(&pt).to_vec(), want);
}
