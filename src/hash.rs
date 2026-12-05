//! XOF and hash functions of section 3.1: XOF = SHAKE256, G and I = SHA3-512, H and J =
//! SHA3-256, each hash with its one-byte domain separator appended to its input.
//!
//! Built on the `sha3` crate's core types rather than its buffered wrappers, so that every
//! buffer that holds input or output bytes is one this module wipes: the wrappers' block
//! buffers (`block-buffer` 0.10) are not wiped when dropped. The Keccak states wipe
//! themselves (`sha3`'s `zeroize` feature).

use sha3::digest::core_api::{
    Buffer, ExtendableOutputCore, FixedOutputCore, UpdateCore, XofReaderCore,
};
use sha3::digest::Output;
use sha3::{Sha3_256Core, Sha3_512Core, Shake256Core, Shake256ReaderCore};
use zeroize::Zeroize;

use crate::params::{G_DOMAIN, H_DOMAIN, I_DOMAIN, J_DOMAIN};

/// SHAKE256's rate in bytes.
const SHAKE256_RATE: usize = 136;

/// A SHAKE256 output stream (XOF.Init, Absorb, then successive GetBytes).
pub struct Xof {
    core: Shake256ReaderCore,
    block: [u8; SHAKE256_RATE],
    used: usize,
}

impl Xof {
    /// XOF.Init, then XOF.Absorb of the concatenation of `parts`.
    pub fn new(parts: &[&[u8]]) -> Self {
        let mut core = Shake256Core::default();
        let mut buffer = Buffer::<Shake256Core>::default();
        for part in parts {
            buffer.digest_blocks(part, |blocks| core.update_blocks(blocks));
        }
        let reader = core.finalize_xof_core(&mut buffer);
        // The last partial input block is still in the buffer: zero it (its position is 0
        // after finalisation, so this clears the whole block), then wipe it again with
        // volatile writes.
        buffer.pad_with_zeros().as_mut_slice().zeroize();
        Xof {
            core: reader,
            block: [0; SHAKE256_RATE],
            used: SHAKE256_RATE,
        }
    }

    /// XOF.GetBytes: the next `out.len()` bytes of the stream.
    pub fn read(&mut self, out: &mut [u8]) {
        let mut out = out;
        while !out.is_empty() {
            if self.used >= SHAKE256_RATE {
                let mut b = self.core.read_block();
                self.block.copy_from_slice(&b);
                b.as_mut_slice().zeroize();
                self.used = 0;
            }
            let avail = self.block.get(self.used..).unwrap_or(&[]);
            let take = avail.len().min(out.len());
            let (head, tail) = out.split_at_mut(take);
            head.copy_from_slice(avail.get(..take).unwrap_or(&[]));
            self.used += take;
            out = tail;
        }
    }
}

impl Drop for Xof {
    fn drop(&mut self) {
        self.block.zeroize();
    }
}

/// SHA3 of the concatenation of `parts` and the separator, through the core type `$core`.
macro_rules! sha3_fixed {
    ($name:ident, $core:ty, $len:expr) => {
        fn $name(parts: &[&[u8]], sep: u8, out: &mut [u8; $len]) {
            let mut core = <$core>::default();
            let mut buffer = Buffer::<$core>::default();
            for part in parts {
                buffer.digest_blocks(part, |blocks| core.update_blocks(blocks));
            }
            buffer.digest_blocks(&[sep], |blocks| core.update_blocks(blocks));
            let mut digest = Output::<$core>::default();
            core.finalize_fixed_core(&mut buffer, &mut digest);
            buffer.pad_with_zeros().as_mut_slice().zeroize();
            for (o, d) in out.iter_mut().zip(digest.iter()) {
                *o = *d;
            }
            digest.as_mut_slice().zeroize();
        }
    };
}

sha3_fixed!(sha3_512, Sha3_512Core, 64);
sha3_fixed!(sha3_256, Sha3_256Core, 32);

/// G(str) = SHA3-512(str || 0x00), str the concatenation of `parts`.
pub fn g(parts: &[&[u8]], out: &mut [u8; 64]) {
    sha3_512(parts, G_DOMAIN, out);
}

/// I(str) = SHA3-512(str || 0x02).
pub fn i(parts: &[&[u8]], out: &mut [u8; 64]) {
    sha3_512(parts, I_DOMAIN, out);
}

/// H(str) = SHA3-256(str || 0x01).
pub fn h(parts: &[&[u8]], out: &mut [u8; 32]) {
    sha3_256(parts, H_DOMAIN, out);
}

/// J(str) = SHA3-256(str || 0x03).
pub fn j(parts: &[&[u8]], out: &mut [u8; 32]) {
    sha3_256(parts, J_DOMAIN, out);
}

#[cfg(test)]
// The literal versions transcribe the specification's indexed loops on purpose.
#[allow(clippy::needless_range_loop)]
mod tests {
    use super::*;
    use sha3::digest::{Digest, ExtendableOutput, Update, XofReader};

    #[test]
    fn same_as_the_buffered_sha3_types() {
        let data: Vec<u8> = (0..1000u32).map(|i| (i * 7 + 3) as u8).collect();
        for &len in &[
            0usize, 1, 31, 32, 33, 71, 72, 135, 136, 137, 271, 272, 500, 1000,
        ] {
            let d = &data[..len];
            let mut a = [0u8; 64];
            g(&[d], &mut a);
            let mut want = sha3::Sha3_512::new();
            Digest::update(&mut want, d);
            Digest::update(&mut want, [0u8]);
            assert_eq!(a.as_slice(), want.finalize().as_slice());
            // Split input gives the same.
            let (p, q) = d.split_at(len / 3);
            let mut b = [0u8; 32];
            j(&[p, q], &mut b);
            let mut want = sha3::Sha3_256::new();
            Digest::update(&mut want, d);
            Digest::update(&mut want, [3u8]);
            assert_eq!(b.as_slice(), want.finalize().as_slice());

            let mut x = Xof::new(&[p, q]);
            let mut out = vec![0u8; 700];
            let mut pos = 0;
            for step in [1usize, 2, 3, 135, 136, 137, 1, 285] {
                x.read(&mut out[pos..pos + step]);
                pos += step;
            }
            let mut want = sha3::Shake256::default();
            want.update(d);
            let mut r = want.finalize_xof();
            let mut w = vec![0u8; 700];
            r.read(&mut w);
            assert_eq!(out[..pos], w[..pos]);
        }
    }
}
