# Tests

`cargo test --release`: 34 unit tests, one doc-test, the stack probe
(`tests/stack_residue.rs`: two tests, one more with `--features unstable-internals`), the
public types (`tests/api.rs`, four) and the opt-level guard's reading of rustc flags
(`tests/opt_level_guard.rs`, two), in about two seconds. A build with debug assertions (the
debug profile of "[Warnings](../README.md#warnings-what-the-caller-must-do)") runs fewer of
the random cases.

- **Official vectors:**
  - `kat_all_100_records`: 600 checks;
  - `kat_full_file_when_present`: every byte, and decapsulation of the official ct with the
    official sk;
  - `kat_reed_solomon_coverage`: how many symbol errors each official decryption corrects (0
    in 95 records, 1 in 5);
  - `kat_request_seeds_are_nists_generator`: the test DRBG against the 100 request seeds;
  - `worked_example_every_value`: all 71 values, from key generation through decapsulation;
  - `aes256_fips197_appendix_c3`.
- **The scheme:**
  - `round_trip_both_key_forms`;
  - `byte_forms_round_trip`;
  - `rng_forms_draw_as_the_specification`;
  - `altered_ciphertexts_are_rejected_implicitly`: single bits, the three bits beyond n, and
    whole parts replaced, for both key forms, against K̄ computed with `sha3`'s own types;
  - `key_check_refuses_bits_beyond_n`;
  - `arbitrary_inputs_do_not_panic`;
  - `decryption_at_and_beyond_the_correction_capacity`: exactly 29 wrong symbols decode, 30
    or more in the message part do not;
  - `key_generation_weights`.
- **Parts against literal transcriptions of the specification's algorithms**, branches and
  all:
  - SampleSupport1 (300 seeds, and fed many rejections and duplicates);
  - SampleSupport2 and ComputeVectorFromSupport (900 vectors and edge positions);
  - dRM.Decode (50,000 blocks with 0 to 640 errors);
  - RS.Decode (0 to 90 errors, and 5,000 arbitrary words);
  - the product in R against the definition;
  - Karatsuba for every length 1 to 40;
  - the carry-less product on 20,000 pairs;
  - F_256 exhaustively;
  - the generator polynomial;
  - RM.Encode for all 256 symbols;
  - the reduction mod n for all 2^24 inputs;
  - the hash module against `sha3`'s buffered types;
  - the barrier's masks.
- **The stack:** `what_the_operations_leave_below_their_caller`,
  `a_panicking_generator_leaves_no_randomness` and
  `what_reed_solomon_decoding_leaves_below_its_caller` ("[Wiping](WIPING.md)"). They read
  below the stack pointer with `unsafe`, which only a test may do; they are not run under
  Miri.
- **The interface:** `tests/api.rs`: which traits the public types implement (the secret
  types are not `Clone`, `Copy`, `PartialEq` or `Default`), that each is one pointer wide,
  that `Debug` prints no byte, and that swapping and replacing keys keeps them correct.
- **The opt-level guard:** `tests/opt_level_guard.rs` includes `build.rs` and checks every
  spelling of an opt-level flag that rustc accepts, and that the last one counts.
- **Also run:**
  - Miri passes 11 tests that touch every module's memory handling. These are
    `ct::tests::masks`, the hash module against `sha3`, the byte forms, the carry-less
    product, Karatsuba, the RS generator and syndromes, `onehot`, the DRBG's AES and the key
    check. The whole suite is too slow under Miri.
  - `cargo build --no-default-features` for `thumbv7em-none-eabihf` and
    `aarch64-unknown-none` (the library; no link test).
  - `cargo doc` with no warnings.
  - MSRV 1.88.
  - The assembly check ("[Assembly check](ASSEMBLY.md)"): `python3 -I tools/asm-check.py
    --self-test` (the canonical form, the reason rules and both reviews' cases), and the
    full check of all three builds at six levels, from the workspace and from an unpacked
    package.


## Verifying the known answers

The crate ships the official vectors reduced to digests (`vectors/*.digests`), not the 4.4
MB file itself. The tests check every record against the digests. To check the digests
against the team's own files, and to run the byte-for-byte test on the full file:

```sh
# 1. The team's files at tag v5.1.0 (commit 06567ccbad10580d78dd7863b15d23f41076d57f).
#    Any copy will do: a clone of the tag, the tag's archive or the raw files.
mkdir hqc-kats && cd hqc-kats
curl -fLO https://gitlab.com/pqc-hqc/hqc/-/raw/v5.1.0/kats/ref/hqc-5/PQCkemKAT_32.rsp
curl -fLO https://gitlab.com/pqc-hqc/hqc/-/raw/v5.1.0/kats/ref/hqc-5/intermediates_values
sha256sum PQCkemKAT_32.rsp intermediates_values
# e5066df4ec3dbe012d60a4a66ce5e0c2f1996d11af8a8eb66333f15b51095edb  PQCkemKAT_32.rsp
# 9b1f4baae29a7f6661481e694d805789e40066ddf9b0cb186cc26d4491bb2dd8  intermediates_values

# 2. The digests made from them must equal the shipped ones.
mkdir out
python3 -I /path/to/sad-hqc/tools/extract-digests.py PQCkemKAT_32.rsp intermediates_values out
cmp out/PQCkemKAT_32.rsp.digests     /path/to/sad-hqc/vectors/PQCkemKAT_32.rsp.digests
cmp out/intermediates_values.digests /path/to/sad-hqc/vectors/intermediates_values.digests

# 3. Every byte of every record, against the full file (in the crate's directory).
SAD_HQC_KAT_FILE=$PWD/PQCkemKAT_32.rsp SAD_HQC_REQUIRE_FULL_KAT=1 \
    cargo test --release kat_
```

- `extract-digests.py` uses only the Python standard library, and reads only the two files
  it is given.
- Without `SAD_HQC_KAT_FILE`, `kat_full_file_when_present` is skipped (it says so).
- `SAD_HQC_REQUIRE_FULL_KAT=1` makes a missing file a failure rather than a skip.
- Each digest file's second line names its source file and that file's SHA-256, and the
  tests check that line exactly. That shows the header was not edited. It is step 2 above,
  rerunning `extract-digests.py` on the team's files, that binds the digests to them; the
  digests in this package were checked against the copies in the repository this crate was
  developed in, whose hashes are the ones above.
- **What the official records exercise.** In the 100 records, decryption meets 0 wrong
  Reed-Solomon symbols 95 times and 1 five times (`kat_reed_solomon_coverage`). Correction
  of up to 29 wrong symbols is shown by this crate's own tests ("Tests"), not by the known
  answers.

Each known-answer record yields one line: the seed, SHA3-256 of pk, sk in full, SHA3-256 of
ct, and ss in full. The worked example yields every value in file order. Values longer than
64 bytes are given as SHA3-256 plus their length.
