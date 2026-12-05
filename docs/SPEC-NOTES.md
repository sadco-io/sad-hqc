# Reading the v5.1 text: what needed a decision, and what confirms it

| Point | Resolution | Confirmed by the official vectors? |
|---|---|---|
| "seedKEM ‖ k/8" (Keygen step 4, Decaps step 3) | one byte of value 32 (k = 256), absorbed after the seed | yes: seed_PKE and σ of the worked example, and every record |
| σ (Decaps step 6) | the next 32 bytes of the same XOF stream, after seed_PKE | yes: σ and K̄ of the worked example |
| (seed_PKE.dk, seed_PKE.ek) = I(seed_PKE); (K, θ) = G(...) | first 32 bytes, then the last 32, in the order written | yes |
| Byte strings read as integers (3-byte candidates of SampleSupport1, 4-byte `rnd_bytes` of SampleSupport2) | little-endian, as section 2.1 says of all byte arrays | yes: x, y, r1, r2, e |
| Bit order of vectors | position p is bit p mod 8 of byte p / 8 (here: bit p mod 64 of 64-bit little-endian word p / 64) | yes |
| XOF reads | exactly the bytes asked for, one stream per seed: y then x from XOF(seed_dk); r2, e, r1 from XOF(θ) in that order (section 3.3, "Sampling order") | yes |
| Truncate(v, ℓ) | the first (n - ℓ)/8 = 7,200 bytes | yes |
| FindPeaks sign rule | the algorithm as written: bit 7 set when the coefficient at the peak is > 0 (zero is not positive); the prose agrees | yes in general: every record decodes 90 noisy blocks, and the other sign would fail them |
| FindPeaks ties | the first (smallest) position: strict "greater than", as written, and as the prose of sections 3.5.3 and 6.1.5 says | no. 3 of the 9,000 blocks of the 100 official decryptions are two-way ties (record 6 block 78, record 26 block 13, record 27 block 43), but the Reed-Solomon code corrects them under either rule. The rule rests on the text; it is checked against a literal transcription on 50,000 blocks, and was checked against the independent implementation on 480,698 tied blocks |
| Berlekamp's algorithm: d = min(t1, max(d, μ - ρ + deg σ_ρ)), the bound i ≤ min(deg σ_ρ, t1 - (μ - ρ)), the discrepancy over i ≤ d | as written | partly: the official decryptions reach the RS decoder with 0 wrong symbols (95) or 1 (5), so the vectors exercise single errors only. Within the capacity (≤ 29 symbol errors) every correct decoder returns the transmitted codeword, which the tests check for 0 to 29 errors. Beyond it, the output is compared with a literal transcription on 5,000 arbitrary and 1,820 corrupted words, and was compared bit for bit with the independent implementation on 100,000 words with 0 to 90 wrong symbols |
| ComputeErrorPositions' point (α^pos)^-1 | α^(255 - pos) | (as above) |
| The bits of s beyond coefficient n - 1 in a received ek | not specified; refused by `check` | not covered by vectors |
| The bits of u beyond coefficient n - 1 in a ciphertext | not specified; ignored by decryption, so the comparison with the canonical re-encryption fails and the ciphertext is rejected implicitly (K̄ is computed over the bytes as received) | not covered by vectors |
| Known-answer generator draws | seed_KEM (32 bytes, one call), then m (32) and salt (16) in two calls, from NIST's AES-256 CTR_DRBG seeded with the record's seed (not in the specification) | yes: all 100 records, and the 100 request seeds come out of NIST's generator seeded with bytes 0..47 |
| Toom-Cook 3 with 5-way Karatsuba (section 3.4, Table 5) | implementation guidance, not part of the definition: any exact product in R is the same. Here: Karatsuba down to single words | yes |
