# The assembly check

`tools/asm-check.py` does the following:

1. It builds `examples/asm_probe` (`--features unstable-internals`, `--offline`), which puts
   every operation and the main internal steps behind a known symbol (`probe_*`).
2. It disassembles the build and, from the probe functions, follows every call, every tail
   call and every conditional branch into another function (a conditional tail call: AArch64
   `b.cond`, `cbz`/`cbnz`, `tbz`/`tbnz`; x86 `jcc`, also to a PLT entry) into every function
   they reach, whatever its name:
   - this crate's functions and the generic code instantiated for it;
   - the code of other crates that the operations run: Keccak's permutation
     (`keccak::p1600`), `sha3`'s block update, `zeroize`'s wipes, the standard library's
     vector allocation and growth, slice, zip and array iterators, and drop glue;
   - bodies that the compiler outlined (`_OUTLINED_FUNCTION_n`, AArch64 `oz`), which are put
     back into each function that calls them, so that they are listed, and given reasons, as
     that function's code.

   Calls and jumps through the GOT, and through a register loaded from it, are resolved from
   the relocations (`x86_64`, `x86_64-linux`).
3. In every function reached it lists each flagged instruction: every conditional branch and
   indirect jump, conditional select (AArch64 `csel` and its forms `cset`, `csetm`, `cinc`,
   `cinv`, `cneg`, and `fcsel`; x86 `cmovcc` and `setcc`), register-indexed load or store,
   shift by a register (and division), and multiply.
4. It compares that list with `tools/asm-allow.txt`.

## What it does not enter

These are listed by name only, each as a `stop` entry (code X),
so that a new one fails the check. Nothing they do is checked:

- the allocator's entry points (`__rust_alloc`, `__rust_alloc_zeroed`, `__rust_dealloc`,
  `__rust_realloc`): they see sizes and pointers;
- the C library's `memcpy`, `memset` and `bzero`;
- the panic and abort functions (`core::panicking::*`, `unwrap_failed`, `slice_index_fail`,
  `handle_alloc_error`, `raw_vec::handle_error`), reached only from bounds, overflow and
  allocation checks;
- `_Unwind_Resume`.

Each category has one text, and a person chooses it: `--update` leaves a new stop `TODO`. A
C library comparison (`bcmp`, `memcmp`), whose time depends on the bytes it compares, and a
call the listing does not name have no acceptable text, so the check fails while the code
calls one. None is called today. No call is left unresolved in any of the three builds. Code
that no probe reaches is not checked.

## An entry's identity

An entry's identity is its function, its kind, the flagged instruction with the two
before it in canonical form, and a hash of its data slice: the canonical text of every
instruction of the function that the tested flags, the index, the shift amount or the
multiplied registers are computed from, followed back through stack slots and loads, with
called functions named. So an entry whose tested value is computed differently in that
function is a new entry, and its old reason is not kept.

What depends only on where the linker put static data is masked, so that the same code gives
the same entry in any build tree (review 2, J-3). On AArch64 that is an `adrp` page, an
`adr` or literal-load target, and the low 12 bits added to a page that an `adrp` made, in a
memory operand with or without an offset (`[x9,#0x870]` and `[x9]` both become `[x9,#lo12]`)
or in an `add`. The page register is found by the function's reaching definitions. Every
other immediate (a stride, a structure offset, a constant) is kept. The earlier masking
missed `[x9]` (offset 0), so the build from an unpacked package, where a table sat at the
start of its page, gave two `dev` entries other keys than the workspace build did. The keys
were regenerated mechanically (every flagged instruction dumped by the old and the new tool,
matched by location): 8 entries changed key, every reason was carried over unchanged. The
unpacked package now passes from two directories of different path lengths, for all three
builds, and from a directory whose path holds spaces (the cross build's flags are passed as
`CARGO_ENCODED_RUSTFLAGS`; before, such a path broke the `x86_64` build).

## When the check fails

The check fails on any of these:

- an instruction not in the list;
- a changed count;
- a listed item that has gone;
- an entry whose reason is `TODO`;
- a reason that the check does not accept (below).

## What the identity does not catch

A change in what memory holds when the instruction
that loads it is unchanged (a loaded value is represented by its load); a change in a called
function's body (the callee is represented by its name, and checked as a function of its
own); and a change in what a caller passes in (an argument register is a marker). So a
branch that nobody gave a reason fails the check, and so does a changed computation of a
tested value inside its function; a value that changes only through memory or arguments does
not.

`--update` rewrites the list from the current code. It keeps the reasons of unchanged
entries, and marks everything new or changed `TODO`, except multiplications in the
carry-less product (K) and selects, indexed accesses, shifts and multiplies in the listed
functions that see no secret data (P). It never writes a branch reason or a stop reason.

## The builds

| Label | Host | Build |
|---|---|---|
| `aarch64` | macOS on Apple silicon (native) | no `--target` |
| `x86_64` | macOS (cross) | `x86_64-unknown-freebsd`, `rust-lld`, empty stub libraries made with `llvm-ar`, `--entry=main`, `relocation-model=static`, `--emit-relocs`: static, so no linker or C library is needed |
| `x86_64-linux` | x86-64 Linux or a `linux/amd64` container (native) | no `--target`, the host's linker, PIE; GNU `objdump` |

Each build is made at six levels:

- `o3` (release), `o2`, `o1`, `os`, `oz`;
- `dev`: the dev profile with exactly three lines, `sad-hqc`, `sha3` and `keccak` at
  opt-level 3 (`[profile.dev.package.<name>] opt-level = 3`); every other crate (`zeroize`,
  `digest`, `block-buffer`, `generic-array`) at the dev profile's 0; debug assertions and
  overflow checks on. The tool passes exactly these three as `--config` (`DEV_CONFIG`,
  checked by `--self-test`), so a workspace, a published crate and an unpacked package build
  the same. A `dev` profile with fewer of the three lines is not what was checked.

Each level is built as its profile builds by default, whatever the caller's environment
says: the tool removes `RUSTFLAGS`, `CARGO_ENCODED_RUSTFLAGS`, `CARGO_BUILD_RUSTFLAGS`,
`CARGO_INCREMENTAL`, `CARGO_BUILD_INCREMENTAL` and every `CARGO_PROFILE_*` variable, then
sets `CARGO_INCREMENTAL=1` for `dev` (cargo's default for the dev profile) and `0` for the
release levels (checked by `--self-test`). Incremental compilation splits the crate into
codegen units differently and so changes what is inlined where: the `dev` build with it off
is a different build (here 113 entries not in the list on `aarch64` and 84 on `x86_64`, and
others gone), and **is not covered by the list**. Neither is a profile changed in any other
way (codegen units, LTO, `target-cpu`), at any level. The first CI run of the standalone
repository found this: its toolchain step set `CARGO_INCREMENTAL=0` for every build, the
tool inherited it, and the `x86_64-linux` `dev` build differed from the list, while the five
release levels gave the same counts as the list's native record. With the tool setting the
variable itself, the `dev` level matched too; 27 entries at `os` and `oz` then differed only
in their slice hashes, because the runner's GNU objdump (binutils 2.46) spells the string
instructions without their implied segments (the canonical spelling above, since then).
The CI's check now passes at all six levels, as the native check in a Debian bookworm
container (binutils 2.40) does.

Opt-level 0 of `sad-hqc` is refused by the build
("[Warnings](../README.md#warnings-what-the-caller-must-do)"); opt-level 0 of `sha3` or
`keccak` is not checked.

Before anything is compared, instruction text is put in one spelling: lower case, symbol
names and layout-dependent displacements removed, addresses inside the binary masked (and on
AArch64 the page parts above), the string instructions' implied `es:` and `ds:` segments
dropped (GNU objdump prints them up to binutils 2.40 and not in 2.46; x86-64 ignores those
bases), other constants kept. This makes the LLVM and GNU listings, GNU listings of
different binutils versions, and builds that differ only in layout, compare equal
(`--self-test`).

## The reason codes

Each reason starts with a code, and the check refuses a code on the
wrong kind or in the wrong function:

| Code | Kind | Meaning |
|---|---|---|
| C | branch | the sampler's count_x continuation test, the one secret-dependent branch. Accepted only in `KeygenSupports::sample` (and `internals::keygen_supports`, which inlines it) |
| L | branch | a branch on a public value, named in the text |
| O | branch | a bounds, overflow, allocation or copy-precondition check that no input can make fail, with the reason it cannot |
| S | select | a conditional select, set, increment, invert or negate: a data-independent instruction |
| I | indexed | an access at a public index, named in the text |
| V | shift by a register | a public shift amount, named in the text |
| K | multiply | the carry-less product's multiplications on secret words. Accepted only in `poly::karatsuba` and the `clmul` functions, with the rule's text |
| M | multiply | a multiplication of public values, named in the text |
| P | select, indexed, shift, multiply (never a branch) | in a function on an explicit list of functions that see no secret data, with the rule's text |
| X | stop | a function not entered, with its category's text |

## How a reason is checked

Where a reason says how it was shown, the check shows it again
on the current code at every run:

- "(data flow)": re-derived by the data-flow analysis of `tools/asm-review.py`;
- "(data flow, read)": still public by data flow;
- "(data flow, group Gn, read)": public by data flow under that group's stated assumption;
- "(structure, group Gn, read)": the branch is followed to a panic or abort call; the
  group's text, a person's, says why no input takes that way;
- "(as opt 3)": equal to the reason of the identical opt-3 entry.

That one way of a branch panics does not show that no input takes it. The tools give such a
branch no reason, and a bare "(structure)" is refused (review 2, J-7). Each such branch has
a person's reason by group, G41 to G49 (below), naming why it cannot fail: an allocation's
result for a size fixed by the specification, a chunk size that is a constant, the sponge's
lengths and addresses, a fixed-length copy's addresses, Karatsuba's split points, and for
the `dev` overflow checks the value range worked out from the source. In `rm::decode`
(`adds; b.vs` on AArch64, `add; jo` on x86-64) every bit count is at most 5 and each of the
seven Hadamard stages at most doubles the largest magnitude, so every value lies within -960
and 960. In `rs::error_locator` the degrees and indices lie within -30 and 88 whatever the
syndromes. In `sample_support2` the sum i + scale(r, n - i) stays below n. All 263 entries
that had "(structure)" now cite one of these groups.

The other reasons are a person's, by group: `tools/asm-reasons.txt` defines each group (its
kind, the functions it may cover, its text), and the check accepts a group's reason only for
that kind and those functions. In the sampler, the one function with a secret-dependent
branch, an L or O reason must be one the tools prove or a group's. A person's reason is
checked for its kind and its function, not for its truth: the groups say what was read.

`--self-test` checks the canonical form and these rules on built-in cases, among them the
ten ways the first independent review found to make the earlier check accept a wrong reason
(P on a branch, K outside the product, a C test under L or O, a pattern that matched a
function handling the seed, a branch or multiply whose tested value changed under an
unchanged identity, two comparisons with different constants under one identity, flagged
instructions in an outlined body). All are refused. It also checks the second review's
cases, each seen to fail with its fault put back:

- J-3: the same code at another layout is one entry; a changed offset off a register that is
  not a page is another;
- J-4: functions reached only by a conditional tail call (`b.lo`, `tbnz`, `jbe`) are
  entered, and a `jcc` to a PLT entry is a stop;
- J-7: a branch on an argument of a function not on `ARGS_PUBLIC` is not public by data
  flow; a branch to a panic gets no reason from the tools, a bare "(structure)" is refused,
  and a structure group's reason is refused where the branch no longer leads to a panic
  call; `bcmp` is a stop with no acceptable text, and `--update` writes no stop reason;
  `cset`, `csetm`, `cinc`, `cinv`, `cneg` and `fcsel` are selects;
- J-1: `DEV_CONFIG` is exactly the three lines.

## How the reasons were found

With `tools/asm-review.py`:

- **The analysis.** For each function, a data-flow analysis computes reaching definitions
  over the control-flow graph, then the greatest fixed point of "public". Public values are:
  - constants and static addresses;
  - loop counters over constants;
  - the arguments of the functions on an explicit, reviewed list (`ARGS_PUBLIC` in
    `tools/asm-review.py`): each was read against its signature, and every parameter is a
    reference, slice, box or pointer (an address, not data), a length or count of the
    specification's fixed sizes, a layout or a public constant;
  - the results of the allocator and iterator helpers on an explicit list;
  - stack slots written only with public values.

  Not public: loads from other memory, the results of other calls, the arguments of the
  field, barrier and lane helpers (`SECRET_ARGS`), and the arguments of every function not
  on `ARGS_PUBLIC`. The premise is that list, not a function's name: a new helper that takes
  a secret by value is analysed with secret arguments until a person reads its signature and
  adds it (review 2, J-7).
- **What it models conservatively.** A store through a pointer derived from the stack
  pointer, and any call, may write every stack slot whose address the function takes.
  Landing pads start from an unknown state. x86's flag-reading and flag-keeping instructions
  (`adc`, `sbb`, `inc`, `dec`, rotates, shifts by `cl`) and AArch64 instructions that read
  their destination are modelled. Its assumptions are listed in its docstring.
- **Its limit.** It is a review aid, not a proof: it has no model of what memory outside the
  frame holds. 217 entries are public by data flow only if a function's stores into its own
  local buffers do not reach the slots where it spills its counters (groups G38 to G40, read
  in the code, and re-proved under that assumption at every run). A stricter model that
  never trusts a read of an address-taken slot would lose 317 of the 4,812 data-flow entries
  of the `aarch64` and `x86_64` builds (measured on the list before the second review's
  changes).
- **The residue.** What the analysis could not show public was grouped by function, kind and
  the shape of its sources into the groups of `tools/asm-reasons.txt`. Each group was read
  in the disassembly (a sample of each shape, every build it occurs in) and given one
  argument, marked "(group Gn, read)". An independent sample of 80 group-argued entries of
  the earlier list found each to depend only on public values; it also found eight whose
  group's words did not describe them, which were corrected with their whole shapes.

The groups (G1, G14 and G25 are retired: they have no entry left, and citing one is
refused):

| Group | What | Code |
|---|---|---|
| G2 | the key check: the last byte of the public key against 0x20 | L |
| G3 | **count_x < 132, the sampler continuation**: the loop's entry and latch, after the candidate buffer's wipe | **C** |
| G4 to G6 | SampleSupport1: XOF position, candidate and wiping loops; slot index j; the shift by the reduction's loop counter | L, I, V |
| G7 to G9 | ComputeVectorFromSupport: shifts by 16 · lane and the hidden constants, loop counters, group and word indices | V, L, I |
| G10, G11 | SampleVect and SampleSupport2: XOF position, position and word counters | L, I |
| G12, G13 | dRM: codeword, byte and transform counters; the vectoriser's run-time check that two buffers do not overlap (their addresses) | L, I |
| G15, G16 | RS: coefficient, byte and error counters | L, I |
| G17 | RS: `gf::broadcast`'s shifts by s, 2s and 4s with s = `black_box(8)`: the public constants 8, 16 and 32, hidden from the optimiser (the shifted value is the secret one) | V |
| G18 to G20 | the sponge: input lengths (fixed sizes), block position, lane counters; length divided by the rate | L, I, V |
| G21, G22 | the product: Karatsuba's lengths and offsets (all from 901), word counters | L, I |
| G23, G24 | KEM and PKE glue: fixed-size copying, XOR and wiping loops, allocation results, the overlap check, the inlined sponge's block position | L, I |
| G26, G27 | vector allocation: capacity, layout and null checks; filling with zeros | L, I |
| G28, G29 | drop glue of results and boxes; the shared secret's wipe | L, I |
| G30 | `zeroize`'s and the drops' wiping loops, and `scrub_stack` | L, I |
| G31 to G33 | slice, zip and array iterators; a length divided by a chunk size | L, I, V |
| G34, G35 | Keccak's round loop; `sha3`'s block loop | L |
| G36 | the probes: `encapsulate`'s result (the key check's error) | L |
| G37 | drop flags in code that runs only while a panic unwinds | L |
| G38 to G40 | public by data flow if a function's stores into its own buffers do not reach its spilled counters (above) | L, I, V |
| G41 | structure: the standard library's allocation checks for buffers of the specification's sizes (a null pointer or an error result, a reallocation's result, a shrink's capacity) | O |
| G42 | structure: a chunk size against zero before a length is divided by it (the sizes are constants: `chunks(4)`, `chunks_exact(8)`, `chunks_mut(8)`) | O |
| G43 | structure: the sponge's bounds checks (block position against the rate or the buffer, split points, an 8-byte lane's length) and, in `dev`, the copy-precondition check on two addresses | O |
| G44 | structure, `dev`: the copy-precondition check of a fixed-length copy (32, 7,200 or 7,237 bytes): addresses and lengths | O |
| G45 | structure: Karatsuba's split checks, on lengths derived from 901 | O |
| G46 | structure, `dev`: `rm::decode`'s i32 overflow checks: every value within -960 and 960 | O |
| G47 | structure, `dev`: `rs::error_locator`'s i32 overflow checks: degrees and indices within -30 and 88 | O |
| G48 | structure, `dev`: `sample_support2`'s u32 overflow check: i + scale(r, n - i) below n | O |
| G49 | structure, `dev`: `vector_from_support`'s shift-amount check: the constants 16 and 32 hidden by `black_box` | O |
| M1 to M6 | multiplications of public values: divisions of public lengths by constants (by a reciprocal), a block or chunk index times its size, a group index times 40 added to an address, a capacity times an element size | M |

## The list today

The list today (rustc 1.100.0) has 15,266 entries: 4,231 for `aarch64`, 5,482 for
`x86_64` and 5,553 for `x86_64-linux`, of which 263 are stops (89, 87, 87). **None is TODO,
and the check passes for all three builds at all six levels**: 9,713 items and no problem
for `aarch64` and `x86_64` together, 5,553 items and no problem for `x86_64-linux` (in a
`linux/amd64` container). The only secret-dependent branch at any level is count_x's (code
C, group G3). Entries per level:

| Build | o3 | o2 | o1 | os | oz | dev | total |
|---|---|---|---|---|---|---|---|
| `aarch64` | 472 | 608 | 917 | 800 | 725 | 709 | 4,231 |
| `x86_64` | 874 | 1,108 | 1,100 | 708 | 619 | 1,073 | 5,482 |
| `x86_64-linux` | 884 | 1,122 | 1,106 | 721 | 630 | 1,090 | 5,553 |

The second review's changes added 154 entries and changed the key of 8. The 154 are 145
AArch64 selects (`cinc`, `cinv` and `cneg` were not counted as selects before; the `aarch64`
selects are now 193 at o1, 48 at oz and 105 at `dev`, against 115, 46 and 19, and unchanged
at the other levels), all public by data flow, and 9 in `RawVecInner::shrink_unchecked`
(`x86_64` `oz`), which `RawVecInner::shrink` reaches by a conditional tail call (`jbe`) and
the earlier check did not enter: 5 by data flow, 4 under G26 and 1 under M5. The 8 changed
keys are the layout fix's (above). Where the reasons came from:

| Provenance | Entries |
|---|---|
| data flow, proved again at every run | 8,340 |
| data flow under a group's assumption (G38 to G40) | 217 |
| data flow, a person's reading confirmed by it | 135 |
| structure: a branch to a panic or abort call, a person's reason by group (G41 to G49), the path confirmed at every run | 263 |
| a group's argument, read in the disassembly | 1,967 |
| a person's reason for that exact entry, from the earlier list | 255 |
| inherited from the opt-3 entry ("as opt 3") | 462 |
| by rule: K 2,404, P 960 | 3,364 |
| a stop's category text, chosen by a person (X) | 263 |

Flagged instructions at opt 3 (branch, indexed, multiply, select, shift by a register,
stops):

| Build | branch | indexed | multiply | select | shift | stops |
|---|---|---|---|---|---|---|
| `aarch64` | 193 | 46 | 208 | 23 | 19 | 12 |
| `x86_64` | 220 | 583 | 105 | 34 | 39 | 12 |
| `x86_64-linux` | 226 | 587 | 105 | 34 | 39 | 12 |

## Running it

```sh
python3 -I tools/asm-check.py                     # every level, this host's builds
python3 -I tools/asm-check.py --levels o3         # release only
python3 -I tools/asm-check.py --self-test         # the canonical form and the reason rules
python3 -I tools/asm-check.py --update            # rescan; new items become TODO
python3 -I tools/asm-review.py --builds aarch64-o3 --out P --residue R
python3 -I tools/asm-check.py --no-scan --reasons tools/asm-reasons.txt
```

The tools need cargo, python3 and objdump. The cross build also needs rustup's `llvm-tools`
and the target `x86_64-unknown-freebsd`. On another compiler version the list changes, and
the check fails until the new items are reviewed. That is by design. `tools/asm-allow.txt`
(3.4 MB) and `tools/asm-reasons.txt` (0.9 MB) are most of this package's size; they are its
evidence.
