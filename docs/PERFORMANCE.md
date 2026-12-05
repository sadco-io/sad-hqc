# Performance: measurements

These are timings on an Apple M5 Max (6 + 12 cores), macOS 27.3, rustc 1.100.0, release
profile, one core:

- `examples/bench.rs` reports medians of 31 runs, after a half-second warm-up.
- The machine was in use during the runs, so treat the figures as indicative.
- No x86-64 table of medians is given here. On the AMD EPYC 9R45 of [TIMING.md](TIMING.md),
  in the timing runs at this version's code: key generation 1.33 ms, encapsulation 2.44 ms,
  decapsulation 4.97 ms from the seed and 3.63 ms with an expanded key; one product in R
  1.03 ms, dRM.Decode 140 µs, ComputeVectorFromSupport 103 µs.

| Operation | Median |
|---|---|
| Key generation | 0.51 ms |
| Encapsulation (with the key check) | 0.91 ms |
| Decapsulation from the 32-byte key | 1.89 ms |
| Decapsulation with an expanded key | 1.39 ms |
| Key expansion | 0.51 ms |
| one product in R | 0.38 ms |
| SampleSupport1, x and y | 27 µs |
| SampleSupport2, one vector | 3.5 µs |
| ComputeVectorFromSupport, weight 150 | 42 µs |
| dRM.Decode | 71 µs |
| RS.Decode | 11 µs |
| heap peak per operation | 119 KB (keygen) to 169 KB (decaps) |
| stack per operation | 2.6 to 3.3 KB, then 8 KB overwritten at the end ("[Wiping](WIPING.md)") |

**The products in R dominate.** Decapsulation from the seed does four of them: key
generation's h·y, then u·y, then h·r2 and s·r2 in the re-encryption. They take 1.52 of 1.85
ms. With an expanded key it does three (1.14 of 1.35 ms).
