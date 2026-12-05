# Constant time

These are the rules the code follows. The evidence for them is in [ASSEMBLY.md](ASSEMBLY.md)
(the compiled code), [TIMING.md](TIMING.md) and [DIT.md](DIT.md) (measurements).

- **Every comparison on secret data goes through one barrier.** Each one is a method of
  `ct::Barrier` (`is_zero`, `nonzero`, `lt`, `gt`, `bit`, `min`, `max`); no raw comparison
  is exported.
- **How the barrier works.** All masks are made in one place, `Barrier::sign_u32` /
  `sign_u64`:
  1. The value whose sign is wanted is hidden from the optimiser (`core::hint::black_box`).
  2. Its sign is spread by an arithmetic shift.
  3. The result is hidden again.

  So the compiler cannot see that a mask is 0 or all ones, and cannot turn "AND with the
  mask" into a select or a branch.
- **Callers compute only arithmetic before the barrier** (`x | -x`, `a - b`, `x << k`),
  never a 0/1 comparison result. A comparison computed before the barrier is what let a
  compiler make a branch of it once ("[Project history](HISTORY.md)", X-3).
- **`black_box` writes its argument to memory and reads it back.** On Apple cores without
  DIT, that round trip is itself a timing channel when the value repeats. So the barrier
  stores `mask ^ pad` and removes the pad after the load. The pad is a public xorshift
  sequence that changes at every use. For the one mask used once per call (the final choice
  between K' and K̄), the pad starts from the ciphertext's salt, which is public.
- **No multiply instruction touches secret data, except the carry-less product's**
  ("[Multiplications on secret data](#multiplications-on-secret-data)").
- **The working memory is allocated zeroed on the heap**, never built on the stack
  ("[Wiping](WIPING.md)").

Each secret-dependent step, how it is done, and its cost (medians on an Apple M5,
"[Measurements](PERFORMANCE.md)"):

| Step | How | Cost |
|---|---|---|
| Product in R (h·y, h·r2, s·r2, u·y) | Dense by dense: sparsity is never used. Karatsuba on 901 words, down to single words (the lengths are public). Each 64 x 64 carry-less product takes 25 integer multiplications of operands split into every-fifth-bit parts: at most 13 terms meet at a position, below 2^5, so no carry reaches the next position that counts. Reduction mod X^n - 1 by constant shifts. No PMULL/PCLMUL | 55,379 word products, 0.38 ms per product; 82% of decapsulation |
| SampleSupport1 (x, y) | 330 candidates are read at once. Each candidate is: checked as valid (below the threshold, through the barrier); reduced mod n by nine masked subtractions of n 2^k (no multiply, no division; exact for all 2^24 values, tested exhaustively); compared with every slot of both vectors (an OR of equality bits, one barrier); and appended by shifting all slots of the vector being filled down one place under the "take" mask. Slots start as u32::MAX, which no position equals. The stream is consumed exactly as the specification consumes it | 27 µs for both |
| The one exception | If 330 candidates are not enough, further rounds of 32 follow; the loop's test is on count_x. A candidate fails (rejected, or a duplicate among at most 131 slots) with probability at most 4,849/2^24 + 131/57,637 = 0.0025619, whatever came before. The loop runs only if at least 67 of 330 fail: P[Bin(330, p) >= 67] = **2^-341.71** (exact sum) | — |
| SampleSupport2 (r1, r2, e) | A fixed 600-byte read. i + floor(r (n - i) / 2^32) by shifts and additions over the bits of the public n - i, with no multiply instruction (n is hidden from constant folding). The duplicate rule as an OR over every later entry, with one barrier mask per entry | 3 µs each |
| ComputeVectorFromSupport | Word indices in 16-bit lanes, four positions per 64-bit word, compared with the word number in all four lanes at once (a zero-lane test). Lane masks widened by shifts. The bit within the word by six masked constant shifts. No single comparison exists for the compiler to branch on | 41 µs per vector of weight 150 |
| RS.Encode (the message) | The LFSR, eight cells per word: shift by a byte, add the gate times the generator lane by lane | not timed separately |
| dRM.Encode | Each generator row added under a mask from one bit of the symbol | not timed separately |
| dRM.Decode | Bit sums by constant shifts. Hadamard transform at public positions. FindPeaks over all 128 coefficients with a strictly-greater update whose mask goes through the barrier, carrying the peak's value so the sign test reads no secret position | 71 µs for 90 blocks |
| RS.Decode | Multiply-free lane arithmetic throughout (`gf::mul8`). Syndromes against the public columns, eight per word. Berlekamp: all 58 steps, with sigma, sigma_rho and the window of syndromes in eight words, every update by barrier masks, and the shift of sigma_rho by the secret mu - rho done by a six-stage shifter whose stages always run. Error positions and corrections at all 32 message positions | 11 µs |
| F_256 | `gf::mul8`: eight products at once; inversion as a^254 (13 products). No table | — |
| Comparison of c' with c, and the choice of K' or K̄ | OR of XORs over all 14,405 bytes of u ‖ v, with no early exit; one barrier mask; the 32 bytes chosen by it | not timed separately |


## Multiplications on secret data

| Use | Now |
|---|---|
| Carry-less product: 25 integer multiplications per 64 x 64 product (100 `mul` + 100 `umulh` in Karatsuba's leaves on AArch64, 100 `mul` on x86-64) | **kept** (code K) |
| Reduction mod n in SampleSupport1 | nine masked subtractions, no multiply |
| Lemire's product in SampleSupport2 | shifts and additions over the public factor |
| (e·i) mod 255 in the RS decoder | tables computed at compile time |
| F_256 products | none. The compiler had turned `(h << 8) - h` and `h ^ h<<1 ^ h<<3 ^ h<<4` into multiplications by 255 and 27, and ORed shifted copies into multiplications by 0x0101..01. These are now written as borrow-free subtractions, masks, sign extension, and shifts by an amount hidden from constant folding |

**Why the carry-less product keeps its multiplications.** Two multiply-free versions were
built and measured in place: the product of two 901-word vectors, then
`step-mul-zero-vs-random`, 10^4 measurements, DIT clear.

| Carry-less product | time per vector product | zero against random operand, DIT clear |
|---|---|---|
| "holes" (25 integer multiplications), kept | 0.38 ms | max \|t\| 1.8; DIT set 1.2 |
| 4-bit windows: a table of the secret word's 16 multiples, read at the public word's digits | 0.45 ms | **88.7 and 52.4, +5 to +7 µs** |
| bit by bit, masks from the public word's bits, all in registers | 0.86 ms | **20.0 and 21.8, +10 to +12 µs** |

The multiply-free versions are slower, and they depend more on the data, not less. On these
cores without DIT, the data dependence comes from secret values in memory (the table, and
Karatsuba's intermediate words, many of them zero for a sparse y or r2). It does not come
from the multiplier: 64 x 64 products in registers, zero against random, give |t| 2.4 at
10^5. The multiplications are constant-time on the documented cores only with DIT (Apple) or
DOITM (Intel), like the rest of the code.
