#!/usr/bin/env python3
"""Regression check of sad-hqc's compiled code (docs/ASSEMBLY.md, "The assembly check").

Builds `examples/asm_probe` (feature `unstable-internals`) at every optimisation level
(release = opt 3, opt 2, 1, s, z, and the dev profile with exactly the three lines of
README.md, "Warnings: what the caller must do": sad-hqc, sha3 and keccak at opt-level 3,
every other crate at the dev profile's 0, debug assertions and overflow checks on; opt-level
0 of these crates is not supported and not checked) for:

* `aarch64`: native, on an AArch64 host (aarch64-apple-darwin, where it was made);
* `x86_64`: cross, x86_64-unknown-freebsd with rust-lld and empty stub libraries, on a
  non-x86 host (a static, non-PIE build: no linker or C library is needed; `--emit-relocs`
  keeps the names of the library functions it calls through the GOT);
* `x86_64-linux`: native, on an x86-64 Linux host (or in a linux/amd64 container). Its code
  is not the cross build's (PIE, calls through the GOT), so its entries have their own label.

**What is listed.** It disassembles each build and follows every call, jump and
conditional branch into another function (a conditional tail call: AArch64 `b.cond`,
`cbz`/`cbnz`, `tbz`/`tbnz`; x86 `jcc`, also to a PLT entry or through the GOT) from the
probe functions (`probe_*`) through every function they reach, whatever its name: the
crate's functions, generic code instantiated for it, the probes' own bodies, and the code of
other crates that the operations run (`keccak::p1600`, `sha3`'s and `zeroize`'s functions,
the standard library's iterator and slice helpers). Bodies that the machine outliner moved
out of a function (`OUTLINED_FUNCTION_n`, AArch64 `oz`) are put back into each function that
calls them (spliced in place of the call), so their instructions are listed, and analysed,
as that function's. In every reached function it lists each conditional branch, indirect
jump, conditional select, register-indexed load or store, shift by a register (and
division) and multiply.

**What is not entered**, and so is listed by name only, as a `stop` entry with its own
reason (code X), so that a new one fails the check: the panic and abort entry points
(reached only from the branches of bounds, overflow and allocation checks), the allocator's
entry points (`__rust_alloc` and the like: they see sizes and pointers), the C library
(`memcpy`, `memset`, `memmove`, `bzero`), a C library comparison (`bcmp`, `memcmp`: no
acceptable reason, its time depends on the bytes), and any call whose target the listing
does not name (no acceptable reason). Nothing else is skipped.

**An entry's identity** is its function, its kind, the flagged instruction with the two
before it in canonical form, and a hash of its data slice: the canonical text of every
instruction that the tested flags or register (the index, the shift amount, the
multiplied registers) are computed from, followed back through the function's reaching
definitions (through stack slots, loads and their address registers) to constants, the
function's arguments and calls. So an entry whose tested value is computed differently is a
different entry, and its reason is not kept. What depends only on where the linker put
static data is masked (AArch64, review 2, J-3): an `adrp` page, an `adr` or literal-load
target, and the low 12 bits added to a page an `adrp` made (`[x9,#0x870]` and `[x9]` alike
become `[x9,#lo12]`); every other immediate is kept.

**The check fails** (exit 1) on anything not in the list, a different count of a listed item,
a listed item that is gone, an entry whose reason is TODO, and an entry whose reason does not
pass `reason_problem` and the verifications of `verify` (docs/ASSEMBLY.md, "The reason codes"):

* every code is allowed only for its kinds; C only in the sampler; K only in the carry-less
  product's functions; P only in the functions of `P_FUNCTIONS`, never on a branch; X only
  on a stop;
* in the sampler (the one function with a secret-dependent branch) a branch's L or O
  reason must be one the tool verifies (data flow) or a group's;
* a group reason ("(group Gn, read)") must be that group's text, for its kind and functions
  (tools/asm-reasons.txt);
* a data-flow reason ("(data flow)") is proved again by the analysis of tools/asm-review.py
  on the current code;
* a branch one way of which leads to a panic call has no reason by that alone (review 2,
  J-7): "(structure)" is refused; a person gives the group's reason, which says why no
  input takes that way ("(structure, group Gn, read)"), and the check confirms at every run
  that the branch still leads to a panic call;
* an inherited reason ("(as opt 3)") must equal the reason of the identical opt-3 entry.

**`--update` never blesses a branch.** It rewrites the list from the current code, keeping
the reason of every entry still present with the same count; every new or changed item gets
TODO, except multiplies inside the carry-less product (code K) and selects, indexed
accesses, shifts and multiplies in the functions of `P_FUNCTIONS` (code P). A new stop is
TODO too: a person reads the call and writes its category's text (code X). A person
replaces TODO with a reason (`--reasons FILE`, or by editing the list;
`tools/asm-review.py` proposes reasons by data flow and prints the rest for reading).

Run it after every change to the crate and after every compiler update:
`core::hint::black_box`, which keeps masks from becoming branches, is a hint, not a
guarantee. The list is exact for one compiler (rustc 1.100.0); another compiler changes it.

Usage (from anywhere; the crate is found from this file's location):

    python3 -I tools/asm-check.py [--levels o3 | all | o3,o2,o1,os,oz,dev]
        [--archs aarch64,x86_64 | --archs x86_64-linux] [--update] [--reasons FILE]
        [--no-scan] [--keep-listings DIR] [--no-verify] [--self-test]

Default levels: all six. Default architectures: aarch64 and x86_64 on an AArch64 host,
x86_64-linux on an x86-64 Linux host.

Needs: cargo (builds run with --offline: fetch the dependencies first), python3, objdump.
On the cross path also rustup's llvm-tools (llvm-ar, rust-lld) and the target
x86_64-unknown-freebsd.

Instruction text is canonicalised (lower case, no spaces around , [ ] + - * :, addresses,
symbol names and layout-dependent displacements removed; in the static cross build, an
immediate that falls inside one of the binary's sections is an address and becomes `abs`,
every other constant is kept) so that GNU and LLVM listings, and builds that differ only in
layout, compare equal (`--self-test`).

--reasons FILE: lines "arch<TAB>level<TAB>kind<TAB>function<TAB>text<TAB>reason" (the
text as in the list) set the reasons of the matching entries; "*" as level matches every
level, "*" as text every entry of that function and kind. Applied after a scan (with
--update) or to the list alone (with --no-scan).
"""
import bisect
import collections
import gzip
import hashlib
import importlib.util
import os
import re
import shutil
import subprocess
import sys

sys.dont_write_bytecode = True
# one instance of this module, whichever tool loaded it first (asm-review.py loads it too)
if __name__ in sys.modules:
    sys.modules.setdefault('sad_hqc_asm_check', sys.modules[__name__])
CRATE =os.path.abspath(os.path.join(os.path.dirname(__file__), '..'))
ALLOW = os.path.join(CRATE, 'tools', 'asm-allow.txt')
REASONS = os.path.join(CRATE, 'tools', 'asm-reasons.txt')
SYMBOLS = ('probe_keygen,probe_expand,probe_encaps,probe_decaps,probe_decaps_expanded,'
           'probe_mul,probe_vector_from_support,probe_support2,probe_keygen_supports,'
           'probe_rm_decode,probe_rs_decode')
# The functions the check does not enter, by the start of their name, and why (code X).
STOP_CATEGORIES = {
    # noreturn entry points of a panic or an abort: reached only from the branches of
    # bounds, overflow and allocation checks, which have their own entries
    'core::panicking::': 'panic', 'std::panicking::': 'panic',
    'core::slice::index::slice_': 'panic', 'core::str::slice_error_fail': 'panic',
    'core::option::unwrap_failed': 'panic', 'core::option::expect_failed': 'panic',
    'core::result::unwrap_failed': 'panic', 'alloc::alloc::handle_alloc_error': 'panic',
    'alloc::raw_vec::handle_error': 'panic', 'alloc::raw_vec::capacity_overflow': 'panic',
    'std::process::abort': 'panic', 'std::alloc::rust_oom': 'panic',
    # the unwinder, called by landing pads: only while a panic unwinds
    '_Unwind_Resume': 'unwind', 'Unwind_Resume': 'unwind',
    # the allocator's entry points: they see a size and an alignment, and return or take a
    # pointer
    '__rustc::__rust_alloc': 'allocator', '__rustc::__rust_dealloc': 'allocator',
    '__rustc::__rust_realloc': 'allocator', '__rustc::__rust_no_alloc_shim_is_unstable': 'allocator',
    '__rust_alloc': 'allocator', '__rust_dealloc': 'allocator', '__rust_realloc': 'allocator',
    '__rust_no_alloc_shim_is_unstable': 'allocator', '__rdl_': 'allocator',
}
STOP = ','.join(STOP_CATEGORIES)
# The only text a stop entry (code X: "not entered") may have, by category. A category with
# no text here ('compare': a C library comparison, whose time depends on the bytes it
# compares; 'unnamed': a call the listing does not name) has no acceptable reason: the check
# fails while the code calls it. `--update` writes no stop reason: a new stop is TODO until a
# person has read the call and written its category's text (review 2, J-7).
STOP_REASONS = {
    'panic': 'X: a panic or abort entry point (no return): called only on the path of a bounds, '
             'overflow or allocation check, whose branch has its own entry; not entered',
    'allocator': 'X: the allocator\'s entry point: it is given a size and an alignment (public) '
                 'and returns or takes a pointer; not entered',
    'library': 'X: a C library memory copy or fill (memcpy, memmove, memset, bzero): not part of '
               'this crate\'s code and not examined; its time depends on the length and '
               'alignment it is given',
    'unwind': 'X: the unwinder\'s resume, called by landing pads (clean-up code that runs only '
              'while a panic unwinds); not entered',
}
LEVELS = {'o3': '3', 'o2': '2', 'o1': '1', 'os': 's', 'oz': 'z', 'dev': None}
X86_CROSS = 'x86_64-unknown-freebsd'
# The `dev` level is the dev profile as README.md, "Warnings: what the caller must do", requires:
# exactly the three lines sad-hqc, sha3 and keccak at opt-level 3, no more and no less
# (review 2, J-1; `--self-test` checks it); every other crate (zeroize, digest and the like)
# at the dev profile's 0; debug assertions and overflow checks on, which add branches of
# their own. Opt-level 0 of these three is not supported and not checked. Passed here so that
# every tree (this repository's workspace, which sets the same three, a published crate, a
# packed tree) builds the same.
DEV_CONFIG = ['--config', 'profile.dev.package.sad-hqc.opt-level=3',
              '--config', 'profile.dev.package.sha3.opt-level=3',
              '--config', 'profile.dev.package.keccak.opt-level=3']
# A reviewed reason: a code allowed for the item's kind, ": ", and a text of 10 characters or
# more naming what is public (or why the function sees no secret data).
REASON_CODES = {'branch': 'CLO', 'select': 'SP', 'indexed': 'IP', 'vartime': 'VP', 'mul': 'KMP',
                'stop': 'X'}
REASON = re.compile(r'^([A-Z]): (\S.{9,})$')
# The one secret-dependent branch (code C) is the key-generation sampler's continuation.
C_FUNCTIONS = re.compile(r'^(<sad_hqc::sample::KeygenSupports>::sample|sad_hqc::internals::keygen_supports)$')
# The carry-less product's multiplications on secret words (code K).
K_FUNCTIONS = re.compile(r'^sad_hqc::poly::(karatsuba|clmul\w*)$')
K_REASON = 'K: carry-less product (Karatsuba leaves): integer multiplication of secret words'
# Functions that never read a secret value (code P): they allocate zeroed memory, or wipe
# (write zeros over) memory without reading it. Named one by one.
P_FUNCTIONS = re.compile(
    r'^(<sad_hqc::pke::Work>::new|<sad_hqc::poly::MulWork>::new'
    r'|sad_hqc::poly::zeroed::<(u8|u32|u64), \d+>'
    r'|<sad_hqc::(pke::Work|Expanded|SharedSecret|DecapsulationKey) as core::ops::drop::Drop>::drop'
    r'|core::ptr::drop_glue::<sad_hqc::(Expanded|SharedSecret|DecapsulationKey|ExpandedDecapsulationKey)>'
    r'|core::ptr::drop_glue::<alloc::boxed::Box<sad_hqc::(pke::Work|Expanded)>>)$')
P_REASON = ('P: function never reads a secret value: it allocates zeroed memory or writes zeros '
            'over memory (a wipe) (by rule)')
# what reaches a panic call: the stops of category panic
PANIC_TARGET = re.compile(r'^_*(' + '|'.join(re.escape(p) for p, c in STOP_CATEGORIES.items()
                                              if c == 'panic') + ')')
# The C library functions a listing may call, by category: copies and fills ('library'),
# comparisons ('compare', whose time depends on the bytes compared: no reason is accepted),
# and the allocator below the Rust one ('allocator').
LIBRARY = re.compile(r'^_*(memcpy|memmove|memset|bzero|bcmp|memcmp|malloc|calloc|realloc|free|'
                     r'posix_memalign|aligned_alloc|_Unwind_Resume)(\$\w+)?(@\S*)?$')
LIBRARY_CATEGORY = {'bcmp': 'compare', 'memcmp': 'compare', 'malloc': 'allocator',
                    'calloc': 'allocator', 'realloc': 'allocator', 'free': 'allocator',
                    'posix_memalign': 'allocator', 'aligned_alloc': 'allocator'}


def feature_name():
    """The crate's feature that exposes the internals (`unstable-internals`)."""
    with open(os.path.join(CRATE, 'Cargo.toml')) as f:
        text = f.read()
    for name in ('unstable-internals', 'internals'):
        if re.search(r'^' + re.escape(name) + r'\s*=', text, re.M):
            return name
    raise SystemExit('no internals feature in Cargo.toml')


def run(cmd, env=None, cwd=None):
    p = subprocess.run(cmd, cwd=cwd or CRATE, env=env, capture_output=True, text=True,
                       errors='replace')
    if p.returncode != 0:
        sys.stderr.write(p.stdout + p.stderr)
        raise SystemExit('command failed: ' + ' '.join(cmd))
    return p.stdout + p.stderr


def workspace_root():
    out = run(['cargo', 'locate-project', '--workspace', '--message-format', 'plain'])
    return os.path.dirname(out.strip().splitlines()[-1])


def target_dir():
    return os.environ.get('ASM_CHECK_TARGET') or os.path.join(workspace_root(), 'target', 'asm-check')


def host_triple():
    out = subprocess.check_output(['rustc', '-vV'], text=True)
    return re.search(r'host: (\S+)', out).group(1)


def sysroot_bin():
    sr = subprocess.check_output(['rustc', '--print', 'sysroot'], text=True).strip()
    return os.path.join(sr, 'lib', 'rustlib', host_triple(), 'bin')


def default_archs():
    host = host_triple()
    if host.startswith('x86_64') and 'linux' in host:
        return ['x86_64-linux']
    if host.startswith('aarch64'):
        return ['aarch64', 'x86_64']
    raise SystemExit(f'no default architectures for host {host}: pass --archs')


def cross_rustflags(stubs):
    """The cross build's rustc flags, as CARGO_ENCODED_RUSTFLAGS (separated by 0x1f): RUSTFLAGS
    is split at spaces, so a stub directory whose path holds a space (the package unpacked
    below such a directory) would become several arguments and the build would fail."""
    flags = ['-C', 'relocation-model=static', '-C', 'linker-flavor=ld.lld', '-L', stubs,
             '-C', 'link-arg=--unresolved-symbols=ignore-all',
             '-C', 'link-arg=--no-dynamic-linker', '-C', 'link-arg=-static',
             '-C', 'link-arg=-no-pie', '-C', 'link-arg=--entry=main',
             '-C', 'link-arg=--emit-relocs']
    return {'CARGO_ENCODED_RUSTFLAGS': '\x1f'.join(flags)}


def cargo_env(level, base):
    """The environment of a level's build: what it inherits that changes the compiled code is
    removed (rustc flags, and cargo's profile and incremental settings given as variables),
    then each level is built as its profile builds by default. Incremental compilation splits
    a crate into codegen units differently, and so changes the code that is inlined where: the
    dev profile compiles incrementally unless told otherwise (CARGO_INCREMENTAL=1 here), the
    release profile does not (0). A CI that sets CARGO_INCREMENTAL=0 for every build made the
    dev level differ from the reviewed list (docs/ASSEMBLY.md, "The builds")."""
    env = {k: v for k, v in base.items()
           if k not in ('RUSTFLAGS', 'CARGO_ENCODED_RUSTFLAGS', 'CARGO_INCREMENTAL',
                        'CARGO_BUILD_RUSTFLAGS', 'CARGO_BUILD_INCREMENTAL')
           and not k.startswith('CARGO_PROFILE_')}
    if LEVELS[level] is not None:
        env['CARGO_PROFILE_RELEASE_OPT_LEVEL'] = LEVELS[level]
        env['CARGO_INCREMENTAL'] = '0'
    else:
        env['CARGO_INCREMENTAL'] = '1'
    return env


def build(arch, level):
    env = cargo_env(level, os.environ)
    tdir = os.path.join(target_dir(), f'{arch}-{level}')
    env['CARGO_TARGET_DIR'] = tdir
    cmd = ['cargo', 'build', '--offline', '-q', '-p', 'sad-hqc', '--example', 'asm_probe',
           '--features', feature_name()]
    if LEVELS[level] is not None:
        cmd.append('--release')
        profile = 'release'
    else:
        cmd += DEV_CONFIG
        profile = 'debug'
    host = host_triple()
    if arch == 'x86_64':
        if host.startswith('x86_64'):
            raise SystemExit('on an x86-64 host use --archs x86_64-linux (native build)')
        stubs = os.path.join(target_dir(), 'stubs')
        os.makedirs(stubs, exist_ok=True)
        llvm_ar = os.path.join(sysroot_bin(), 'llvm-ar')
        for lib in ['c', 'm', 'rt', 'pthread', 'execinfo', 'util', 'kvm', 'procstat', 'gcc_s',
                    'devstat', 'memstat', 'elf']:
            path = os.path.join(stubs, f'lib{lib}.a')
            if not os.path.exists(path):
                run([llvm_ar, 'rc', path])
        env['CARGO_TARGET_X86_64_UNKNOWN_FREEBSD_LINKER'] = os.path.join(sysroot_bin(), 'rust-lld')
        env.update(cross_rustflags(stubs))
        cmd += ['--target', X86_CROSS]
        binary = os.path.join(tdir, X86_CROSS, profile, 'examples', 'asm_probe')
    elif arch == 'x86_64-linux':
        if not (host.startswith('x86_64') and 'linux' in host):
            raise SystemExit('x86_64-linux is built natively on an x86-64 Linux host only')
        binary = os.path.join(tdir, profile, 'examples', 'asm_probe')
    elif arch == 'aarch64':
        if not host.startswith('aarch64'):
            raise SystemExit('aarch64 is built natively on an AArch64 host only')
        binary = os.path.join(tdir, profile, 'examples', 'asm_probe')
    else:
        raise SystemExit('unknown arch ' + arch)
    run(cmd, env)
    return binary


# ---------------------------------------------------------------------------------------
# Canonical instruction text


def strip_symbols(s):
    while True:
        t = re.sub(r'<[^<>]*>', '', s)
        if t == s:
            return s
        s = t


def canon_insn(ins):
    """One instruction in a form common to GNU and LLVM objdump."""
    # an address is printed with its symbol: "0x21d2d8 <f+0x58>" (LLVM) or "21d2d8 <f+0x58>"
    # (GNU); x86 comments start with "# " (AArch64 immediates are "#0x...", without a space)
    ins = re.sub(r'(0x)?[0-9a-fA-F]+(\s*<)', r'addr\2', ins)
    ins = strip_symbols(ins)
    ins = re.sub(r'\s#\s.*$', '', ins)
    ins = ins.lower()
    # the string instructions' implied segments: GNU objdump printed them up to binutils 2.40
    # ("rep movs byte ptr es:[rdi],byte ptr ds:[rsi]") and not in 2.46 ("rep movs byte ptr
    # [rdi],byte ptr [rsi]"); x86-64 ignores the es and ds bases. One spelling, without them.
    # (An explicit cs: prefix, as in the padding "nop word ptr cs:[rax+rax]", is kept.)
    ins = re.sub(r'(?<![0-9a-z_])(es|ds):(?=\[)', '', ins)
    ins = re.sub(r'\s*([,\[\]+\-*:])\s*', r'\1', ins)
    ins = re.sub(r'\s+', ' ', ins).strip()
    # GNU spells a memory operand without a displacement "[rax+rax*1+0x0]"
    # and a scale of one "[rsp+r11*1+0x1b0]" (LLVM: "[rsp+r11+0x1b0]")
    ins = ins.replace('*1+0x0]', ']').replace('+0x0]', ']')
    ins = re.sub(r'\*1(?=[+\-\]])', '', ins)
    return ins


def mask_addresses(p, ranges):
    """In the static cross build, an immediate inside one of the binary's sections is an
    address: `abs`. Every other constant is kept."""
    if not ranges:
        return p

    def sub(m):
        v = int(m.group(0), 16)
        i = bisect.bisect_right(ranges, (v, float('inf'))) - 1
        return 'abs' if i >= 0 and ranges[i][0] <= v < ranges[i][1] else m.group(0)
    return re.sub(r'(?<![0-9a-zx])0x[0-9a-f]+\b', sub, p)


def layout_free(ctx, arch, ranges=None):
    """Removes from a canonical context what depends on where things are placed in the
    binary, not on the code: rip-relative displacements (x86-64), the low 12 bits added to
    an `adrp` page in the same context (AArch64), and absolute addresses of the static cross
    build (x86_64: immediates that fall inside the binary's sections, `ranges`)."""
    parts = ctx.split(' ; ')
    out = []
    pages = set()
    for p in parts:
        p = re.sub(r'\[rip([+-])0x[0-9a-f]+\]', r'[rip\1addr]', p)
        if arch == 'x86_64':
            p = mask_addresses(p, ranges)
        m = re.match(r'adrp (x\d+),addr$', p)
        if m:
            pages.add(m.group(1))
        elif pages:
            m = re.match(r'add (x\d+),(x\d+),#(0x[0-9a-f]+|lo12)$', p)
            if m and m.group(2) in pages:
                p = f'add {m.group(1)},{m.group(2)},#lo12'
                pages.add(m.group(1))
            else:
                p = re.sub(r'\[(x\d+)(,#0x[0-9a-f]+)?\]',
                           lambda q: f'[{q.group(1)},#lo12]' if q.group(1) in pages else q.group(0), p)
                d = re.match(r'\S+ (x\d+|w\d+),', p)
                if d and ('x' + d.group(1)[1:]) in pages and not p.startswith(('st', 'cmp', 'tst')):
                    pages.discard('x' + d.group(1)[1:])
        out.append(p)
    return ' ; '.join(out)


SLICE = ' ;; slice:'


def normalise(ctx, arch='', ranges=None):
    """The scanner's context (the flagged instruction and the two before it, joined by
    " ; ", then the data slice's hash) in canonical form. LLVM's "; =N" value comments are
    dropped first."""
    ctx, sep, sig = ctx.partition(SLICE)
    ctx = re.sub(r'\s;\s=-?\d+(?=\s;|$)', '', ctx)
    out = layout_free(' ; '.join(canon_insn(p) for p in ctx.split(' ; ') if p.strip()), arch, ranges)
    return out + sep + sig


def function_name(f):
    f = re.sub(r'@[0-9a-f]+$', '', f)
    f = re.sub(r' \(\.llvm\.\d+\)$', '', f)
    return re.sub(r'\s+', ' ', f).strip()


# ---------------------------------------------------------------------------------------
# The scanner


def disassembler(arch):
    tool = os.environ.get('ASM_CHECK_OBJDUMP') or shutil.which('objdump')
    if tool is None:
        llvm = os.path.join(sysroot_bin(), 'llvm-objdump')
        tool = llvm if os.path.exists(llvm) else None
    if tool is None:
        raise SystemExit('no objdump found (set ASM_CHECK_OBJDUMP)')
    cmd = [tool, '-d', '-C', '--no-show-raw-insn']
    if arch.startswith('x86_64'):
        cmd += ['-M', 'intel']
    return cmd


def objdump(binary, arch, *flags):
    p = subprocess.run([disassembler(arch)[0], *flags, binary], capture_output=True, text=True,
                       errors='replace')
    return p.stdout if p.returncode == 0 else ''


def section_ranges(binary, arch):
    """(start, end) of every allocated section of the static cross build."""
    if arch != 'x86_64':
        return None
    out = []
    for line in objdump(binary, arch, '-h').splitlines():
        f = line.split()
        if len(f) >= 4 and f[0].isdigit():
            try:
                size, vma = int(f[2], 16), int(f[3], 16)
            except ValueError:
                continue
            if vma and size:
                out.append((vma, vma + size))
    return sorted(out)


def stub_names(binary, arch, text):
    """Names for calls the listing does not name: Mach-O stubs (AArch64), and the cross
    build's GOT calls (its relocations, kept by --emit-relocs)."""
    names = {}
    if arch == 'aarch64':
        for line in objdump(binary, arch, '--macho', '--indirect-symbols').splitlines():
            f = line.split()
            if len(f) == 3 and f[0].startswith('0x'):
                names[int(f[0], 16)] = f[2].lstrip('_')
    elif arch == 'x86_64':
        relocs = []
        for line in objdump(binary, arch, '-r', '-C').splitlines():
            f = line.split()
            if len(f) >= 3 and 'GOTPC' in f[1]:
                try:
                    relocs.append((int(f[0], 16), re.sub(r'[-+]0x[0-9a-f]+$', '', f[2])))
                except ValueError:
                    pass
        relocs.sort()
        offs = [r[0] for r in relocs]
        # a call the cross link left at address 0 (an undefined symbol, e.g. _Unwind_Resume):
        # named by its own relocation, keyed by the call's address
        at = {}
        for line in objdump(binary, arch, '-r', '-C').splitlines():
            f = line.split()
            if len(f) >= 3 and f[1].endswith(('PLT32', 'PC32')):
                try:
                    at[int(f[0], 16)] = re.sub(r'[-+]0x[0-9a-f]+$', '', f[2])
                except ValueError:
                    pass
        for line in text.splitlines():
            # call and jmp rel32: the field 1 byte in; jcc rel32 (0f 8x): 2 bytes in
            m = re.match(r'^\s*([0-9a-f]+):\s*(call|jmp|j[a-z]+)\s+0x0\b', line)
            if not m:
                continue
            a = int(m.group(1), 16)
            for off in ((1,) if m.group(2) in ('call', 'jmp') else (2,)):
                if a + off in at:
                    names[('at', a)] = at[a + off]
        for line in text.splitlines():
            m = re.match(r'^\s*([0-9a-f]+):.*\[rip\s*[+-]\s*0x[0-9a-f]+\].*#\s*(?:0x)?([0-9a-f]+)', line)
            if not m:
                continue
            a = int(m.group(1), 16)
            i = bisect.bisect_right(offs, a)
            if i < len(offs) and offs[i] - a <= 7:
                names[int(m.group(2), 16)] = relocs[i][1]
    return names


def disassemble(binary, arch):
    text = objdump(binary, arch, *disassembler(arch)[1:])
    if not text:
        raise SystemExit('objdump failed on ' + binary)
    got = {}
    if arch == 'x86_64-linux':
        got = parse_dynamic_relocs(objdump(binary, arch, '-R'))
    return text, got


def parse_entries(text):
    out = []
    for line in text.splitlines():
        t = line.rstrip()
        m = re.match(r'^([0-9a-fA-F]+) <(.*)>:$', t)
        if m:
            out.append([int(m.group(1), 16), m.group(2), []])
            continue
        if out and ':' in t and t.lstrip()[:1] in '0123456789abcdefABCDEF' and t.strip():
            out[-1][2].append(t)
    return out


def a64_parts(line):
    after = line.split(':', 1)[1].strip() if ':' in line else ''
    bits = after.split(None, 1)
    return (bits[0] if bits else ''), (bits[1].strip() if len(bits) > 1 else '')


X86_PREFIXES = {'lock', 'rep', 'repz', 'repnz', 'repe', 'repne', 'bnd', 'notrack', 'data16',
                'cs', 'ds', 'es', 'ss', 'addr32'}


def x86_parts(line):
    after = line.split(':', 1)[1].strip() if ':' in line else ''
    # the comment starts at " # " (a symbol's "{closure#0}" has no space before its '#')
    m = re.search(r'\s#(\s|$)', after)
    code, comment = (after[:m.start()], after[m.end():]) if m else (after, '')
    toks = code.split()
    while len(toks) > 1 and toks[0] in X86_PREFIXES:
        toks.pop(0)
    m = toks[0] if toks else ''
    return m, ' '.join(toks[1:]), comment.strip()


def call_target(ops):
    if '<' not in ops:
        return None
    inner = ops.split('<', 1)[1]
    if not inner.endswith('>'):
        return None
    inner = inner[:-1]
    i = inner.rfind('+0x')
    return inner[:i] if i >= 0 else inner


def is_external(t):
    return ('$stub' in t or '@plt' in t or '@GLIBC' in t or '@@' in t or t.endswith('@GOT')
            or 'dyld' in t or 'DYLD' in t or bool(LIBRARY.match(t)))


def is_x86_reg(t):
    t = t.strip()
    return bool(t) and t[0].isalpha() and t.isalnum() and not t.startswith('0x')


def classify_x86(line):
    m, ops, comment = x86_parts(line)

    def target():
        return call_target(ops) or call_target(comment)
    code = ops.split('<', 1)[0].strip()  # the operand without its symbol ("<[u8; 90] as ...>")
    if m == 'jmp':
        if '[' in code or (len(code.split(',')) == 1 and is_x86_reg(code)):
            return ('indirect', None)
        return ('jump', target())
    if m == 'call':
        if '[' in code or is_x86_reg(code):
            return ('call', None)
        return ('call', target())
    if m.startswith('j'):
        return ('branch', None)
    if m.startswith('cmov') or (m.startswith('set') and len(m) <= 6):
        return ('select', None)
    var_shift = m in ('shl', 'shr', 'sar', 'sal', 'rol', 'ror', 'rcl', 'rcr', 'shld', 'shrd') \
        and len(ops.split(',')) >= 2 and ops.split(',')[-1].strip() == 'cl'
    if var_shift or m in ('shlx', 'shrx', 'sarx', 'div', 'idiv', 'divss', 'divsd', 'divps',
                          'divpd', 'vdivss', 'vdivsd', 'vdivps', 'vdivpd', 'sqrtss', 'sqrtsd',
                          'sqrtps', 'sqrtpd', 'vsqrtss', 'vsqrtsd', 'vsqrtps', 'vsqrtpd',
                          'pdep', 'pext', 'bsf', 'bsr'):
        return ('vartime', None)
    if m == 'lea' or m.startswith('nop') or m.startswith('prefetch') or m == 'endbr64':
        return ('other', None)
    if '[' in ops and ']' in ops.split('[', 1)[1]:
        mem = ops.split('[', 1)[1].split(']', 1)[0]
        regs = [t.strip() for t in re.split(r'[+\-*]', mem) if is_x86_reg(t)]
        if 'rip' in regs:
            return ('baseimm', None)
        if len(regs) >= 2 or '*' in mem:
            return ('indexed', None)
        if regs and regs[0] in ('rsp', 'rbp'):
            return ('stack', None)
        return ('baseimm', None)
    return ('other', None)


SELECT_A64 = ('cset', 'csetm', 'cinc', 'cinv', 'cneg', 'fcsel')


def classify_a64(line):
    m, ops = a64_parts(line)
    if m == 'b':
        return ('jump', call_target(ops))
    if m == 'br':
        return ('indirect', None)
    if m == 'bl':
        return ('call', call_target(ops))
    if m == 'blr':
        return ('call', None)
    if m.startswith('b.') or m in ('cbz', 'cbnz', 'tbz', 'tbnz'):
        return ('branch', None)
    # csel, csinc, csinv, csneg, cset, csetm and their aliases cinc, cinv, cneg; fcsel
    if m.startswith('cs') or m in SELECT_A64:
        return ('select', None)
    is_load = m.startswith(('ldr', 'ldp', 'ldur', 'ld1', 'ld2', 'ld3', 'ld4', 'ldnp', 'ldar', 'ldxr'))
    if is_load or m.startswith('st'):
        addr = ops.split('[', 1)[1] if '[' in ops else ''
        base = re.split(r'[,\]]', addr)[0].strip() if addr else ''
        inner = addr.split(']')[0]
        f = inner.split(',')
        reg_off = len(f) > 1 and f[1].strip()[:1] in ('x', 'w')
        if reg_off:
            return ('indexed', None)
        if base in ('sp', 'x29'):
            return ('stack', None)
        return ('baseimm', None)
    if m in ('udiv', 'sdiv', 'lslv', 'lsrv', 'asrv', 'rorv'):
        return ('vartime', None)
    if m in ('lsl', 'lsr', 'asr', 'ror'):
        f = ops.split(',')
        if len(f) > 2 and f[2].strip()[:1] in ('x', 'w'):
            return ('vartime', None)
    return ('other', None)


MUL = re.compile(r'^\s*[0-9a-f]+:\s+(v?p?mul\S*|imul|umulh|umull2?|smull2?|smulh|madd|msub|'
                 r'umaddl|smaddl|umsubl|smsubl|mneg|umnegl|smnegl|mulx|pmuludq|pmuldq|pmullw|'
                 r'pmulld|pmulhw|pmulhuw|vpmul\S*)\s', re.IGNORECASE)


def context(lines, i, arch):
    a = max(0, i - 2)
    if arch == 'aarch64':
        return ' ; '.join('{} {}'.format(*a64_parts(x)) for x in lines[a:i + 1])
    return ' ; '.join('{} {}'.format(*x86_parts(x)[:2]) for x in lines[a:i + 1])


def parse_dynamic_relocs(text):
    m = {}
    for line in text.splitlines():
        f = line.split()
        if len(f) < 3:
            continue
        try:
            slot = int(f[0], 16)
        except ValueError:
            continue
        if f[1].endswith('RELATIVE'):
            if '+0x' in f[2]:
                try:
                    m[slot] = '@addr:%x' % int(f[2].split('+0x')[1], 16)
                except ValueError:
                    pass
        else:
            m[slot] = f[2]
    return m


def comment_address(line):
    if '#' not in line:
        return None
    c = line.split('#', 1)[1].split()
    try:
        return int(c[0], 16) if c else None
    except ValueError:
        return None


def register_source(lines, i):
    """For `call reg` (x86): the load of reg from a GOT slot or rip-relative address, if
    the function loads it in one way only."""
    _, ops, _ = x86_parts(lines[i])
    reg = ops.strip()
    if not is_x86_reg(reg):
        return None

    def loads_reg(line):
        m, o, _ = x86_parts(line)
        return o.split(',')[0].strip() == reg and m in ('mov', 'lea') and '[rip' in o
    for line in reversed(lines[:i]):
        m, o, _ = x86_parts(line)
        if m == 'call':
            # an earlier `call reg` reads reg; a call keeps the callee-saved registers
            if reg in ('rbx', 'rbp', 'r12', 'r13', 'r14', 'r15'):
                continue
            break
        if o.split(',')[0].strip() == reg:
            if loads_reg(line):
                return line
            break
    loads = [line for line in lines if loads_reg(line)]
    if not loads:
        return None
    first = x86_parts(loads[0])[2]
    return loads[0] if all(x86_parts(x)[2] == first for x in loads) else None


def operand_address(line, arch):
    ops = a64_parts(line)[1] if arch == 'aarch64' else x86_parts(line)[1]
    # the address printed before a symbol (the target of cbz x0, 0x1000 <f+0x10>)
    m = re.search(r'(?:^|[\s,])(?:0x)?([0-9a-f]+)\s*<', ops)
    if m:
        return int(m.group(1), 16)
    first = ops.split()[0] if ops.split() else ''
    try:
        return int(first[2:] if first.startswith('0x') else first, 16)
    except ValueError:
        return None


OUTLINED = re.compile(r'^_*OUTLINED_FUNCTION_\d+(@[0-9a-f]+)?$')


def line_address(line):
    return int(line.split(':', 1)[0], 16)


def with_address(line, addr):
    return f'{addr:x}:' + line.split(':', 1)[1]


class Fn:
    """One reached function: its lines with outlined bodies spliced in, and for each line
    the resolved name of what it calls or jumps to."""
    __slots__ = ('key', 'name', 'lines', 'callee', 'insns', 'reaching', 'analysis', 'assumed')

    def __init__(self, key, lines, callee):
        self.key, self.name, self.lines, self.callee = key, function_name(key), lines, callee
        self.insns = self.reaching = self.analysis = self.assumed = None


def review_module():
    """tools/asm-review.py: the instruction decoder and the data-flow analysis."""
    mod = sys.modules.get('sad_hqc_asm_review')
    if mod is None:
        spec = importlib.util.spec_from_file_location(
            'sad_hqc_asm_review', os.path.join(CRATE, 'tools', 'asm-review.py'))
        mod = importlib.util.module_from_spec(spec)
        sys.modules['sad_hqc_asm_review'] = mod
        spec.loader.exec_module(mod)
    return mod


def decode_lines(fn, arch):
    """The function's instructions decoded (asm-review.decode), with the callees named."""
    rv = review_module()
    out = []
    for i, line in enumerate(fn.lines):
        m = re.match(r'^\s*([0-9a-f]+):\s+(\S+)\s*(.*)$', line)
        if not m:
            continue
        mn, ops = rv.drop_prefixes(m.group(2).lower(), m.group(3))
        x = rv.decode(int(m.group(1), 16), mn, ops, arch)
        x.callee = fn.callee.get(i)
        out.append(x)
    return out


def decoded(fn, arch):
    if fn.insns is None:
        fn.insns = decode_lines(fn, arch)
    return fn.insns


def reaching_of(fn, arch):
    if fn.reaching is None:
        fn.reaching = review_module().reaching_definitions(decoded(fn, arch), arch)
    return fn.reaching


def insn_text(fn, k, arch, ranges):
    """The canonical, layout-free text of instruction k of a function, for a data slice."""
    x = decoded(fn, arch)[k]
    t = canon_insn(f'{x.mn} ' + re.sub(r'\s;\s.*$', '', x.raw))
    t = re.sub(r'\[rip([+-])0x[0-9a-f]+\]', r'[rip\1addr]', t)
    if arch == 'x86_64':
        t = mask_addresses(t, ranges)
    if x.call:
        # the callee by name, without the ".llvm.N" suffix LLVM gives a local symbol: N is a
        # hash of its module, which any change to the crate's source (a comment) changes
        callee = re.sub(r'\s*\(?\.llvm\.\d+\)?', '', x.callee) if x.callee else '?'
        t = t.split(' ', 1)[0] + ' ' + function_name(callee)
    return mask_static(t, fn, k, arch)


def page_reg(fn, k, r, arch):
    """Register r (AArch64 name) at instruction k holds a page address: every definition of
    it that reaches k is an `adrp`."""
    loc = review_module().reg(r, arch)
    if loc is None or not loc.isdigit():
        return False
    ins = decoded(fn, arch)
    ds = reaching_of(fn, arch)(k, loc)
    return bool(ds) and all(d >= 0 and ins[d].mn == 'adrp' for d in ds)


def mask_static(t, fn, k, arch):
    """A canonical AArch64 instruction text with what depends on where the linker put static
    data removed (review 2, J-3): the page of an `adrp` and the target of an `adr` or of a
    literal load (`addr`), and the low 12 bits of an address added to a page that an `adrp`
    made, whether in a memory operand (`[x9,#0xf90]`, and `[x9]`, where they are 0) or in an
    add (`#lo12`). The page register is found by the function's reaching definitions, not
    by the `adrp` being next to its use. Registers, operations and every other immediate (a
    stride, an offset into a structure or a symbol) are kept."""
    if arch != 'aarch64':
        return t
    mn, _, ops = t.partition(' ')
    if mn in ('adrp', 'adr'):
        return f'{mn} {ops.split(",")[0]},addr'
    if mn.startswith(('ldr', 'prfm')) and '[' not in ops:
        return re.sub(r',(0x)?[0-9a-f]+$', ',addr', t)
    m = re.search(r'\[(x\d+)(,#(0x[0-9a-f]+|\d+))?\]', t)
    if m and page_reg(fn, k, m.group(1), arch):
        t = t[:m.start()] + f'[{m.group(1)},#lo12]' + t[m.end():]
    m = re.fullmatch(r'add (x\d+),(x\d+),#(0x[0-9a-f]+|\d+)', t)
    if m and page_reg(fn, k, m.group(2), arch):
        t = f'add {m.group(1)},{m.group(2)},#lo12'
    return t


def masked_context(fn, lines, i, arch):
    """The context of flagged line i (the instruction and the two before it), each in
    canonical form with mask_static applied (AArch64), joined as `context` joins them."""
    if arch != 'aarch64':
        return context(lines, i, arch)
    index = {x.addr: j for j, x in enumerate(decoded(fn, arch))}
    out = []
    for line in lines[max(0, i - 2):i + 1]:
        text = re.sub(r'\s;\s=-?\d+$', '', '{} {}'.format(*a64_parts(line)))
        k = index.get(line_address(line))
        out.append(mask_static(canon_insn(text), fn, k, arch) if k is not None else text)
    return ' ; '.join(out)


def slice_locations(x, kind, arch):
    rv = review_module()
    if kind == 'branch':
        locs = [u for u in x.uses if isinstance(u, str)]
        return locs or rv.regs_of(x.ops, arch)
    if kind == 'select':
        return ['flags']
    if kind == 'indexed':
        mems = re.findall(r'\[[^\]]*\]', x.ops)
        return rv.regs_of(mems[0], arch) if mems else []
    if kind == 'vartime':
        parts = rv.split_ops(x.ops)
        if x.mn in ('udiv', 'sdiv', 'div', 'idiv') or x.mn.startswith(('div', 'vdiv', 'sqrt', 'vsqrt')):
            return [u for u in x.uses if isinstance(u, str)]
        if arch == 'aarch64':
            return rv.regs_of(parts[-1], arch) if parts else []
        return ['c'] if 'cl' in x.ops.split(',')[-1] else rv.regs_of(parts[-1], arch)
    # mul: every register operand read
    out = [u for u in x.uses if isinstance(u, str) and u != 'flags']
    for u in x.uses:
        if isinstance(u, tuple) and u[0] == 'mem':
            out += [u[1]] if u[1] else u[3]
    return out


def data_slice(fn, k, kind, arch, ranges):
    """Hash of the canonical texts of the instructions the tested value is computed from."""
    rv = review_module()
    ins = decoded(fn, arch)
    reaching = reaching_of(fn, arch)
    toks, seen = set(), set()
    work = [(k, loc) for loc in slice_locations(ins[k], kind, arch)]
    while work:
        j, loc = work.pop()
        if loc in (None, 'sp', 'zr'):
            continue
        for d in reaching(j, loc):
            if d < 0:
                toks.add(('entry:' if d == -1 else 'unknown:') + str(loc))
                continue
            if (d, loc) in seen:
                continue
            seen.add((d, loc))
            x = ins[d]
            toks.add(insn_text(fn, d, arch, ranges))
            if x.call:
                continue
            for u in x.uses:
                if isinstance(u, str):
                    work.append((d, u))
                elif u[0] == 'mem':
                    if u[1]:
                        work.append((d, u[1]))
                    else:
                        work += [(d, r) for r in u[3]]
                elif u[0] == '*':
                    if loc in x.maydefs:
                        work += [(d, r) for r in (u[1] or [])]
                elif u[0] != 'static' and len(u) == 2 and u[0] == loc:
                    work += [(d, r) for r in u[1]]
    _ = rv
    return hashlib.sha256('\n'.join(sorted(toks)).encode()).hexdigest()[:12]


def leads_to_panic(fn, k, arch):
    """True if one successor of branch k reaches a call of a panic entry point before any
    other call, return or conditional branch (following unconditional jumps)."""
    ins = decoded(fn, arch)
    index = {x.addr: j for j, x in enumerate(ins)}
    if ins[k].callee and PANIC_TARGET.match(ins[k].callee):
        return True  # a conditional branch straight into a panic function
    starts = []
    if ins[k].target is not None and ins[k].target in index:
        starts.append(index[ins[k].target])
    if k + 1 < len(ins):
        starts.append(k + 1)
    for j in starts:
        seen = set()
        while 0 <= j < len(ins) and j not in seen and len(seen) < 64:
            seen.add(j)
            x = ins[j]
            if x.call or (x.term and x.mn in ('b', 'jmp') and x.target not in index):
                if x.callee and PANIC_TARGET.match(x.callee):
                    return True
                break
            if x.cond or x.mn in ('ret', 'br', 'ud2', 'brk', 'udf', 'hlt'):
                break
            if x.term:  # an unconditional jump inside the function
                j = index.get(x.target, -1)
                continue
            j += 1
    return False


def splice(key, fns, resolve, arch, outer=None):
    """The lines of function `key` with the bodies of outlined functions put in place of the
    calls to them, each copy at its own address (offset by 2^40 per copy), and the resolved
    target of every call and jump (by line index). A body reached by `bl` loses its final
    `ret`; one that ends in `b f` (a thunk) gets `bl f` there."""
    lines, callee = [], {}
    outer = outer if outer is not None else {'copies': 0, 'depth': 0, 'spliced': set()}
    outer.setdefault('spliced', set())
    for line in fns[key][1]:
        kind, t = classify_a64(line) if arch == 'aarch64' else classify_x86(line)
        if arch != 'aarch64' and kind == 'indirect' and '[rip' in line.split('#')[0]:
            t2 = resolve(None, line)  # a tail call through the GOT
            if t2 is not None:
                kind, t = 'jump', t2
        elif kind in ('call', 'jump'):
            t = resolve(t, line)
        if kind in ('call', 'jump') and t is not None and OUTLINED.match(t) and t in fns \
                and outer['depth'] < 4:
            outer['depth'] += 1
            outer['spliced'].add(t)
            body, bcallee = splice(t, fns, resolve, arch, outer)
            outer['depth'] -= 1
            outer['copies'] += 1
            off = outer['copies'] << 40
            if kind == 'call' and body:
                last = a64_parts(body[-1])[0] if arch == 'aarch64' else x86_parts(body[-1])[0]
                if last in ('ret', 'retq'):
                    body = body[:-1]
                elif last in ('b', 'jmp'):
                    m, ops = a64_parts(body[-1]) if arch == 'aarch64' else x86_parts(body[-1])[:2]
                    body[-1] = body[-1].split(':', 1)[0] + ':\t' + ('bl' if arch == 'aarch64' else 'call') + '\t' + ops
            for j, bl in enumerate(body):
                if j in bcallee:
                    callee[len(lines)] = bcallee[j]
                # the first instruction of the body takes the call's address (a branch to
                # the call goes on into the body); the others are moved by `off`
                lines.append(with_address(bl, line_address(line) if j == 0 else line_address(bl) + off))
            continue
        if kind in ('call', 'jump') and t is not None:
            callee[len(lines)] = t
        lines.append(line)
    return lines, callee


def scan_listing(text, got, arch, prefixes, stop, ranges=None, names=None, detail=None):
    """Every flagged instruction of every function reachable from the probes: {(kind,
    function, position): context}, the context being the canonical-ready text of the
    instruction and the two before it, then the hash of its data slice. Each instruction
    once per function that contains it (an outlined body once per caller). `detail`, a dict,
    receives the reached functions (`fns`), each item's place (`where`) and the stops."""
    names = names or {}
    entries = parse_entries(text)
    count = collections.Counter(n for _, n, _ in entries)

    def key_of(addr, name):
        return f'{name}@{addr:x}' if count[name] > 1 else name
    fns, starts = {}, {}
    for a, n, lines in entries:
        k = key_of(a, n)
        starts[a] = k
        fns[k] = (a, lines)
    sorted_starts = sorted(starts)

    def by_address(t, line):
        if count[t] <= 1:
            return t
        a = operand_address(line, arch)
        if a is None:
            return t
        i = bisect.bisect_right(sorted_starts, a) - 1
        return starts[sorted_starts[i]] if i >= 0 else t

    def resolve(t, line):
        if arch != 'aarch64' and '[rip' in line.split('#')[0]:
            slot = comment_address(line)
            v = got.get(slot) if slot is not None else None
            if v is None:
                v = names.get(slot) if slot is not None else None
                return v
            if v.startswith('@addr:'):
                return starts.get(int(v[6:], 16))
            return v.split('@')[0]
        if arch == 'x86_64' and re.match(r'^\s*[0-9a-f]+:\s*(call|jmp|j[a-z]+)\s+0x0\b', line):
            return names.get(('at', line_address(line)), t)
        if t is None:
            return None
        if arch == 'aarch64' and ('dyld' in t or 'DYLD' in t):
            a = operand_address(line, arch)
            return names.get(a, t)
        return by_address(t, line)

    def stop_category(t):
        u = t.lstrip('_')
        for p in stop:
            if u.startswith(p.lstrip('_')):
                return STOP_CATEGORIES.get(p, 'panic')
        if is_external(t):
            m = LIBRARY.match(t)
            return LIBRARY_CATEGORY.get(m.group(1), 'library') if m else 'library'
        return None
    found, where, stops = {}, {}, collections.defaultdict(set)
    reached = {}
    roots = [k for k in fns if any(k.startswith(p) or k.startswith('_' + p) for p in prefixes)]
    work = list(roots)
    while work:
        f = work.pop()
        if f in reached or f not in fns:
            continue
        outer = {'copies': 0, 'depth': 0, 'spliced': set()}
        lines, callee = splice(f, fns, resolve, arch, outer)
        own = {f} | outer['spliced']
        fn = reached[f] = Fn(f, lines, callee)
        flagged = []
        for i, line in enumerate(lines):
            kind, t = (classify_a64(line) if arch == 'aarch64' else classify_x86(line))
            if kind == 'indirect' and i in callee:  # a tail call through the GOT
                kind = 'jump'
            if kind == 'branch':
                # a conditional branch whose target is in another function (a conditional
                # tail call: AArch64 b.cond, cbz, cbnz, tbz, tbnz; x86 jcc, to a function or
                # its PLT entry) is a branch of this function and also a way into that one
                # (review 2, J-4)
                ops = a64_parts(line)[1] if arch == 'aarch64' else x86_parts(line)[1]
                t = resolve(call_target(ops), line)
                if t is not None and t not in own:
                    callee[i] = t
                    cat = stop_category(t)
                    if cat is not None:
                        stops[(cat, function_name(t))].add(fn.name)
                    elif t in fns:
                        work.append(t)
                    else:
                        stops[('unnamed', function_name(t))].add(fn.name)
            if kind in ('call', 'jump'):
                t = callee.get(i)
                if t is None and arch != 'aarch64' and kind == 'call':
                    src = register_source(lines, i)
                    if src is not None:
                        t = call_target(x86_parts(src)[2]) if x86_parts(src)[0] == 'lea' \
                            else resolve(None, src)
                        if t is not None:
                            callee[i] = t
                if t is None:
                    stops[('unnamed', 'indirect call in ' + fn.name)].add(fn.name)
                    continue
                if kind == 'jump' and t == f:
                    continue
                cat = stop_category(t)
                if cat is not None:
                    stops[(cat, function_name(t))].add(fn.name)
                    continue
                if t in fns:
                    work.append(t)
                else:
                    stops[('unnamed', function_name(t))].add(fn.name)
                continue
            if kind == 'indirect':
                kind = 'branch'
            if kind in ('branch', 'select', 'indexed', 'vartime'):
                flagged.append((kind, i))
            elif MUL.match(line):
                flagged.append(('mul', i))
        if not flagged:
            continue
        index = {}
        for j, x in enumerate(decoded(fn, arch)):
            index[x.addr] = j
        for kind, i in flagged:
            k = index[line_address(lines[i])]
            ctx = masked_context(fn, lines, i, arch) + SLICE + data_slice(fn, k, kind, arch, ranges)
            found[(kind, f, i)] = ctx
            where[(kind, f, i)] = (f, k)
    if detail is not None:
        detail['fns'] = reached
        detail['where'] = where
        detail['stops'] = stops
    return found


def multiplies(text):
    """Kept for callers of the earlier interface: multiplies are now listed by
    `scan_listing`, with their context and data slice, in every reached function."""
    return collections.Counter()


def builtin_scan(binary, arch, keep=None, tag='', detail=None):
    text, got = disassemble(binary, arch)
    if keep:
        os.makedirs(keep, exist_ok=True)
        with gzip.open(os.path.join(keep, tag + '.objdump.gz'), 'wt') as f:
            f.write(text)
    ranges = section_ranges(binary, arch)
    names = stub_names(binary, arch, text)
    detail = detail if detail is not None else {}
    found = scan_listing(text, got, arch, SYMBOLS.split(','), STOP.split(','), ranges, names, detail)
    items = collections.Counter()
    occ = collections.defaultdict(list)
    for key, ctx in found.items():
        kind, f, _ = key
        ident = (kind, function_name(f), normalise(ctx, arch, ranges))
        items[ident] += 1
        occ[ident].append(detail['where'][key])
    for (cat, name), callers in detail['stops'].items():
        items[('stop', name, cat)] = 1
    detail['occ'] = occ
    detail['ranges'] = ranges
    return items


# ---------------------------------------------------------------------------------------
# The list


def load_groups(path=REASONS):
    """The groups of tools/asm-reasons.txt: {id: (kind, function regex, reason text)}."""
    groups = {}
    if not os.path.exists(path):
        return groups
    with open(path) as f:
        for line in f:
            m = re.match(r'^#\s+([GMX]\d+) \(\d+\): (\w+) in (\S.*?): ([A-Z]: .*)$', line.rstrip('\n'))
            if m:
                groups[m.group(1)] = (m.group(2), re.compile(m.group(3)), m.group(4))
    return groups


GROUPS = None


def groups():
    global GROUPS
    if GROUPS is None:
        GROUPS = load_groups()
    return GROUPS


def rule_reason(arch, level, kind, fn, text):
    """Reasons given without a person: multiplies inside the carry-less product (expected
    there), and selects, indexed accesses, shifts and multiplies in the functions that never
    read a secret value. Every branch and every stop is left TODO: a stop's category text
    is written by the person who read the call (review 2, J-7)."""
    if kind == 'mul' and K_FUNCTIONS.search(fn):
        return K_REASON
    if kind in ('select', 'indexed', 'vartime', 'mul') and P_FUNCTIONS.search(fn):
        return P_REASON
    return None


def provenance(reason):
    m = re.search(r' \(([^()]*)\)$', reason)
    return m.group(1) if m else ''


def reason_problem(key, reason):
    """None if the reason is a valid reviewed reason for the entry (its form, its code for
    the kind, and the object the code is tied to), else what is wrong. The verifications
    that need the code (data flow, structure, inheritance) are in `verify`."""
    arch, level, kind, fn, text = key
    if reason.startswith('TODO'):
        return 'TODO'
    m = REASON.match(reason)
    if not m:
        return 'no code and text'
    code = m.group(1)
    if code not in REASON_CODES.get(kind, ''):
        return f'code {code} not allowed for a {kind}'
    prov = provenance(reason)
    if code == 'C' and not C_FUNCTIONS.search(fn):
        return 'code C outside the key-generation sampler'
    if code == 'K' and not (K_FUNCTIONS.search(fn) and reason == K_REASON):
        return 'code K outside the carry-less product, or not its rule text'
    if code == 'P' and not (P_FUNCTIONS.search(fn) and reason == P_REASON):
        return 'code P outside the functions named in P_FUNCTIONS, or not its rule text'
    if code == 'X' and (kind != 'stop' or reason != STOP_REASONS.get(text)):
        return 'code X not the text of its stop category (or a category that has none)'
    own = provenance(reason[:-len(' (as opt 3)')] if prov == 'as opt 3' else reason)
    if own in ('structure', 'data flow, structure'):
        # that one way of a branch panics does not show that no input takes it (review 2,
        # J-7): a person says why, by group, and the check confirms the path to the panic
        return ('a branch to a panic call needs a person\'s reason, by group: '
                '"(structure, group Gn, read)"')
    g = re.match(r'(data flow, |structure, )?group ([GMX]\d+), read$', prov)
    if g:
        grp = groups().get(g.group(2))
        if grp is None:
            return f'group {g.group(2)} is not in tools/asm-reasons.txt'
        gkind, gfn, gtext = grp
        body = reason[:-(len(prov) + 3)]
        if gkind != kind or not gfn.search(fn) or body != gtext:
            return f'not group {g.group(2)}\'s reason, kind or function'
    if C_FUNCTIONS.search(fn) and kind == 'branch' and code in 'LO':
        if own not in TOOL_PROVENANCE and not re.match(r'(data flow, |structure, )?group [GMX]\d+, read$', own):
            return ('in the sampler a branch\'s L or O reason must be one the tools verify '
                    '(data flow) or a group\'s, not ' + repr(own or 'free text'))
    return None


def verify(items, allow, detail_of, arch_levels):
    """Problems of reasons that need the code: every "(data flow)" reason proved again by
    the analysis, every "(structure, group Gn, read)" reason checked by following the branch
    to its panic call, every "(as opt 3)" reason equal to its opt-3 entry's.
    `detail_of[(arch, level)]` is the scan's detail of that build."""
    rv = review_module()
    problems = []
    for key, (n, reason) in sorted(allow.items()):
        arch, level, kind, fn, text = key
        if (arch, level) not in arch_levels or key not in items:
            continue
        if reason.endswith(' (as opt 3)'):
            o3 = allow.get((arch, 'o3', kind, fn, text))
            if o3 is None or o3[1] != reason[:-len(' (as opt 3)')]:
                problems.append(('BADREASON', key, n, 'inherited reason without its opt-3 entry'))
            continue
        detail = detail_of[(arch, level)]
        occ = detail['occ'].get((kind, fn, text), [])
        if provenance(reason) in TOOL_PROVENANCE:
            got = [rv.propose(detail['fns'][fkey], k, kind, arch) for fkey, k in occ]
            if not got or None in got or rv.combined(got) != reason:
                problems.append(('UNVERIFIED', key, n, 'the tools now give '
                                 + (rv.combined(got) if got and None not in got else 'no reason')))
        elif provenance(reason) == 'data flow, read':
            # the analysis showed it public; a person named the public quantity
            got = [rv.propose(detail['fns'][fkey], k, kind, arch) for fkey, k in occ]
            if not got or any(g is None or not g.endswith('(data flow)') for g in got):
                problems.append(('UNVERIFIED', key, n, 'the analysis no longer shows it public'))
        elif provenance(reason).startswith('structure, group'):
            # one way leads to a panic call; the group says why no input takes it
            if not occ or not all(kind == 'branch' and leads_to_panic(detail['fns'][fkey], k, arch)
                                  for fkey, k in occ):
                problems.append(('UNVERIFIED', key, n, 'no longer a branch to a panic call'))
        elif provenance(reason).startswith('data flow, group'):
            # public by data flow if no store through a pointer into the frame writes the
            # slots the function spills to; the group argues that assumption
            got = [rv.assuming_frame_stores(detail['fns'][fkey], k, kind, arch) for fkey, k in occ]
            if not got or None in got:
                problems.append(('UNVERIFIED', key, n, 'not public by data flow even with the '
                                 'assumption its group argues'))
    return problems


# the provenance of the reasons that the tools prove again at every check
TOOL_PROVENANCE = ('data flow',)


def load_allow(path=ALLOW):
    allow = {}
    if os.path.exists(path):
        with open(path) as f:
            for line in f:
                if line.startswith('#') or not line.strip():
                    continue
                parts = line.rstrip('\n').split('\t')
                if len(parts) != 7:
                    raise SystemExit('bad allow-list line: ' + line)
                arch, level, kind, count, fn, text, reason = parts
                allow[(arch, level, kind, fn, text)] = (int(count), reason)
    return allow


HEADER = '''# sad-hqc: every flagged instruction of the compiled code that the probes reach, with the
# reason it is not a secret-dependent branch, address or variable-time instruction, and every
# function the check does not enter. Made and checked by tools/asm-check.py (docs/ASSEMBLY.md,
# "The assembly check"); --update writes TODO for every new or changed item (but multiplies in the
# carry-less product, code K, and items in the functions that never read a secret value,
# code P), and the check fails until a person has written the reason.
# Columns (tab-separated): arch, level, kind, count, function, canonical instruction context
# (the flagged instruction and the two before it, then " ;; slice:" and the hash of the
# instructions its tested value is computed from; for a stop: its category), reason.
# Kinds: branch (conditional branch or indirect jump), select (AArch64 csel and its forms
# cset, csetm, cinc, cinv, cneg, and fcsel; x86 cmovcc and setcc), indexed (register-indexed
# load or store), vartime (shift by a register, division), mul (multiply), stop (a function
# called from reached code that the check does not enter).
# Codes:
#   C  the sampler continuation test on count_x: the one secret-dependent branch, taken
#      with probability 2^-341.71 (branches of KeygenSupports::sample only)
#   L  a branch on a public value (named in the text)
#   O  a bounds, overflow or allocation check that no input can make fail: its outcome is the
#      same for every secret value
#   S  a conditional select or set: a data-independent instruction (its condition named)
#   I  a register-indexed access at a public index (named)
#   V  a shift by a register whose amount is public (named)
#   K  integer multiplication in the carry-less product: on secret words; constant-time
#      only with DIT (Apple) or DOITM (Intel)
#   M  a multiplication of public values (named)
#   P  in a function that never reads a secret value (named in asm-check.py, P_FUNCTIONS)
#   X  a function not entered (panic and abort entry points, the allocator, the C library)
# Where a reason came from: "(data flow)": proposed by tools/asm-review.py's analysis, and
# proved again by every run of the check; "(group Gn, read)" or "(group Mn, read)": what the
# analysis could not show public, read by a person and argued by group in
# tools/asm-reasons.txt (the check requires the group's text, kind and functions);
# "(structure, group Gn, read)": a branch one way of which leads to a panic call, the group
# saying why no input takes it (the check confirms the path to the panic call at every run);
# "(data flow, group Gn, read)": public by data flow under the one assumption the group
# argues (proved again under it at every run); "(as opt 3)": inherited from the identical
# entry of the opt-3 build of the same architecture (checked); "(read)": written by a person
# entry by entry ("(data flow, read)": an opt-3 branch the analysis proposed, the public
# quantity then named by the person who read it); K, P and X with no mark: by rule.
'''


def write_allow(out):
    with open(ALLOW, 'w') as f:
        f.write(HEADER)
        for key in sorted(out):
            n, reason = out[key]
            f.write('\t'.join([key[0], key[1], key[2], str(n), key[3], key[4], reason]) + '\n')


def apply_reasons(allow, path):
    n = 0
    with open(path) as f:
        for line in f:
            if line.startswith('#') or not line.strip():
                continue
            parts = line.rstrip('\n').split('\t')
            if len(parts) != 6:
                raise SystemExit('bad reasons line: ' + line)
            arch, level, kind, fn, text, reason = parts
            for key in allow:
                if key[0] == arch and (level == '*' or key[1] == level) and key[2] == kind \
                        and key[3] == fn and (text == '*' or key[4] == text):
                    allow[key] = (allow[key][0], reason)
                    n += 1
    return n


def inherit(allow):
    """Copy the reasons a person wrote for opt-3 entries to identical entries (same function,
    kind, context and slice) of the other levels that are still TODO. Not the analysis's
    reasons: tools/asm-review.py analyses every level itself."""
    reviewed = {(k[0], k[2], k[3], k[4]): v[1] for k, v in allow.items()
                if k[1] == 'o3' and reason_problem(k, v[1]) is None
                and not v[1].endswith('(data flow)') and k[2] != 'stop'}
    n = 0
    for key, (count, reason) in list(allow.items()):
        if key[1] != 'o3' and reason.startswith('TODO'):
            r = reviewed.get((key[0], key[2], key[3], key[4]))
            if r is not None:
                allow[key] = (count, r.split(' (as opt 3)')[0] + ' (as opt 3)')
                n += 1
    return n


# ---------------------------------------------------------------------------------------
# Self-test: the canonical form, and what the check must refuse (the independent review,
# H-1 and H-5: the reviewer's ten cases)

SELF_TEST = [
    # (LLVM objdump, GNU objdump): the same instruction context
    ('mov rax, qword ptr [rsp + 0x1d0] ; cmp dword ptr [rax + 0x42c], 0x84 ; jb 0x21d2d8 <sad_hqc::x+0x10>',
     'mov    rax,QWORD PTR [rsp+0x1d0] ; cmp    DWORD PTR [rax+0x42c],0x84 ; jb     21d2d8 <sad_hqc::x+0x10>'),
    ('xor bl, bh ; mov r8d, 0xffffffff ; je 0x21d2d8 <_ZN7sad_hqc2rs15error_positions+0x58>',
     'xor    bl,bh ; mov    r8d,0xffffffff ; je     21d2d8 <sad_hqc::rs::error_positions+0x58>'),
    ('nop word ptr cs:[rax + rax] ; mov r12d, 0xffff ; shl r12, cl',
     'nop    WORD PTR cs:[rax+rax*1+0x0] ; mov    r12d,0xffff ; shl    r12,cl'),
    ('mov w1, #0x8 ; =8 ; bl 0x1000014d0 <__rustc::__rust_alloc> ; cbz x0, 0x10000420c <sad_hqc::f+0xb00>',
     'mov w1, #0x8 ; bl 0x1000014d0 <__rust_alloc> ; cbz x0, 0x10000420c <sad_hqc::f+0xb00>'),
    # GNU binutils 2.40 and 2.46: the string instructions' implied segments; LLVM likewise
    ('xor eax,eax ; rep stos BYTE PTR es:[rdi],al ; rep movs QWORD PTR es:[rdi],QWORD PTR ds:[rsi]',
     'xor eax,eax ; rep stos BYTE PTR [rdi],al ; rep movs QWORD PTR [rdi],QWORD PTR [rsi]'),
    ('rep movsb byte ptr es:[rdi], byte ptr [rsi] ; mov rax, rbx ; jb 0x10 <f>',
     'rep movsb byte ptr [rdi], byte ptr [rsi] ; mov rax, rbx ; jb 0x10 <f>'),
    ('movabs rax, 0x3fffffffffffffff ; lea rcx, [rip + 0x1234] # 0x21f000 ; call 0x21cc00 <sad_hqc::rs::encode>',
     'movabs rax,0x3fffffffffffffff ; lea    rcx,[rip+0x1234]        # 21f000 <x> ; call   21cc00 <sad_hqc::rs::encode>'),
    # layout: the same code at another place in the binary
    ('call qword ptr [rip + 0x504f0] ; test rax, rax ; je 0x1e98d <f+0x7d>',
     'call   QWORD PTR [rip+0x4a240]        # 69190 <__rust_alloc_zeroed> ; test   rax,rax ; je     1e98d <f+0x7d>'),
]
CROSS_RANGES = [(0x200238, 0x203864), (0x203870, 0x20dbe4), (0x215cc0, 0x2663b3), (0x2673b8, 0x26b1bd)]
SELF_TEST_ARCH = [
    # (arch, one context, another placement of it): equal after layout_free
    ('aarch64', 'adrp x9, 0x100004000 <x> ; add x9, x9, #0x4b0 ; ldrb w9, [x9, x10]',
     'adrp x9, 0x100008000 <x> ; add x9, x9, #0x130 ; ldrb w9, [x9, x10]'),
    ('x86_64', 'mov rdx, rax ; movzx eax, byte ptr [r11 + 0x207478] ; xor al, byte ptr [rsp + r11 + 0x1b0]',
     'mov    rdx,rax ; movzx  eax,BYTE PTR [r11+0x2091f8] ; xor    al,BYTE PTR [rsp+r11*1+0x1b0]'),
]
# and what must stay apart
SELF_TEST_DIFFERENT = [
    ('x86_64', 'cmp eax, 0x83 ; ja 0x1000 <f>', 'cmp eax, 0x84 ; ja 0x1000 <f>'),
    ('aarch64', 'ldr x8, [x19, #0x158] ; cbz x8, 0x1000 <f>', 'ldr x8, [x19, #0x160] ; cbz x8, 0x1000 <f>'),
    ('x86_64-linux', 'mov r8d, 0xffffffff ; je 0x10 <f>', 'mov r8d, 0xfffffffe ; je 0x10 <f>'),
    # constants that are not addresses are kept in the cross build (review H-5, case 9):
    # 0x384940 is 64 n, 0x2fffff another number; neither is inside the binary
    ('x86_64', 'mov rax, qword ptr [rsp + 0x8] ; cmp rax, 0x384940 ; jb 0x21d2d8 <sad_hqc::x+0x10>',
     'mov rax, qword ptr [rsp + 0x8] ; cmp rax, 0x2fffff ; jb 0x21d2d8 <sad_hqc::x+0x10>'),
]

# Two listings of one function: in A the tested value is a public length (an argument's
# field), in B a byte loaded through the secret's pointer (review H-5, cases 7 and 8)
ATTACK_A = '''
0000000100000000 <probe_keygen>:
100000000: bl 0x100000100 <sad_hqc::demo::f>
100000004: ret

0000000100000100 <sad_hqc::demo::f>:
100000100: ldr w8, [x0, #0x10]
100000104: mov x11, x1
100000108: add w10, w8, #0x1
10000010c: cmp w10, #0x20
100000110: b.lo 0x100000118 <sad_hqc::demo::f+0x18>
100000114: mov w0, #0x1
100000118: ret
'''
ATTACK_B = ATTACK_A.replace('ldr w8, [x0, #0x10]', 'ldrb w8, [x1, #0x7]')
# a tested value that is a call's result: the callee's ".llvm.N" suffix (a hash of its
# module, changed by any edit of the source) must not change the entry
LLVM_SUFFIX_A = '''
0000000100000000 <probe_keygen>:
100000000: bl 0x100000100 <sad_hqc::demo::f>
100000004: ret

0000000100000100 <sad_hqc::demo::f>:
100000100: bl 0x100000200 <sad_hqc::demo::g (.llvm.1111)>
100000104: cmp w0, #0x20
100000108: b.lo 0x100000110 <sad_hqc::demo::f+0x10>
10000010c: mov w0, #0x1
100000110: ret

0000000100000200 <sad_hqc::demo::g (.llvm.1111)>:
100000200: mov w0, #0x3
100000204: ret
'''
LLVM_SUFFIX_B = LLVM_SUFFIX_A.replace('1111', '2222')
# flagged instructions in an outlined body (review H-1, case 10)
ATTACK_OUTLINED = '''
0000000100000000 <probe_keygen>:
100000000: bl 0x100000100 <sad_hqc::demo::f>
100000004: ret

0000000100000100 <sad_hqc::demo::f>:
100000100: ldr x9, [x1]
100000104: bl 0x100000200 <_OUTLINED_FUNCTION_25>
100000108: ret

0000000100000200 <_OUTLINED_FUNCTION_25>:
100000200: lsl x10, x8, x9
100000204: mul x8, x10, x9
100000208: ldrb w8, [x11, x9]
10000020c: csel x0, x8, x10, eq
100000210: ret
'''

# every function reached is entered, whatever its name; what is not entered is listed as a
# stop; a branch to the call of an outlined body goes into the body (review H-1)
ATTACK_REACH = '''
0000000100000000 <probe_keygen>:
100000000: bl 0x100000100 <sad_hqc::demo::g>
100000004: ret

0000000100000100 <sad_hqc::demo::g>:
100000100: cbz x0, 0x10000010c <sad_hqc::demo::g+0xc>
100000104: bl 0x100000200 <keccak::p1600>
100000108: bl 0x100000300 <memcpy>
10000010c: bl 0x100000500 <_OUTLINED_FUNCTION_7>
100000110: b 0x100000400 <core::panicking::panic>

0000000100000200 <keccak::p1600>:
100000200: lsl x10, x8, x9
100000204: ret

0000000100000500 <_OUTLINED_FUNCTION_7>:
100000500: lsr x11, x8, x9
100000504: ret
'''


# Review 2 (docs/HISTORY.md, "Project history"). J-3: the same code at another place in the binary
# (another adrp page, a zero or other offset in the page, another literal-pool address) is
# the same entry; a load off a register that is not a page base keeps its offset.
LAYOUT_A = '''
0000000100000000 <probe_keygen>:
100000000: bl 0x100000100 <sad_hqc::demo::f>
100000004: ret

0000000100000100 <sad_hqc::demo::f>:
100000100: adrp x9, 0x100004000 <x>
100000104: ldr x8, [x9]
100000108: ldr x10, [x9, #0x870]
10000010c: ldr x11, 0x100003000 <lit>
100000110: add x8, x8, x10
100000114: add x8, x8, x11
100000118: ldr x12, [x1, #0x10]
10000011c: cmp x8, x12
100000120: b.lo 0x100000128 <sad_hqc::demo::f+0x28>
100000124: mov w0, #0x1
100000128: ret
'''
LAYOUT_B = (LAYOUT_A.replace('adrp x9, 0x100004000', 'adrp x9, 0x100008000')
            .replace('ldr x8, [x9]', 'ldr x8, [x9, #0x40]')
            .replace('[x9, #0x870]', '[x9, #0x8b0]')
            .replace('0x100003000 <lit>', '0x100007f00 <lit>'))
LAYOUT_C = LAYOUT_A.replace('ldr x12, [x1, #0x10]', 'ldr x12, [x1, #0x18]')
# J-4: a conditional branch into another function (a conditional tail call) on every target
COND_TAIL = '''
0000000100000000 <probe_keygen>:
100000000: bl 0x100000100 <sad_hqc::demo::f>
100000004: ret

0000000100000100 <sad_hqc::demo::f>:
100000100: cmp x1, #0x20
100000104: b.lo 0x100000200 <sad_hqc::demo::g>
100000108: tbnz w1, #0x3, 0x100000300 <sad_hqc::demo::h>
10000010c: ret

0000000100000200 <sad_hqc::demo::g>:
100000200: ldrb w8, [x0]
100000204: cbz w8, 0x10000020c <sad_hqc::demo::g+0xc>
100000208: mov w0, #0x1
10000020c: ret

0000000100000300 <sad_hqc::demo::h>:
100000300: lsl x0, x0, x1
100000304: ret
'''
X86_COND_TAIL = '''
0000000000201000 <probe_keygen>:
  201000: call 0x201100 <sad_hqc::demo::f>
  201005: ret

0000000000201100 <sad_hqc::demo::f>:
  201100: cmp rsi, 0x20
  201104: jbe 0x201200 <sad_hqc::demo::g>
  20110a: jne 0x201300 <malloc@plt>
  201110: ret

0000000000201200 <sad_hqc::demo::g>:
  201200: movzx eax, byte ptr [rdi]
  201203: test al, al
  201205: je 0x20120c <sad_hqc::demo::g+0xc>
  201207: mov eax, 0x1
  20120c: ret
'''
# J-7 (a): a branch on an argument passed by value, in a function not reviewed as taking
# public arguments (ARGS_PUBLIC, tools/asm-review.py)
BY_VALUE = '''
0000000100000000 <probe_keygen>:
100000000: bl 0x100000100 <sad_hqc::demo::f>
100000004: ret

0000000100000100 <sad_hqc::demo::f>:
100000100: cbz w0, 0x100000108 <sad_hqc::demo::f+0x8>
100000104: mov w0, #0x1
100000108: ret
'''
# J-7 (b): a branch on a secret byte, one way of which panics
TO_PANIC = '''
0000000100000000 <probe_keygen>:
100000000: bl 0x100000100 <sad_hqc::rm::decode>
100000004: ret

0000000100000100 <sad_hqc::rm::decode>:
100000100: ldrb w8, [x0]
100000104: cmp w8, #0x10
100000108: b.hs 0x100000110 <sad_hqc::rm::decode+0x10>
10000010c: ret
100000110: bl 0x100000300 <core::panicking::panic_bounds_check>

0000000100000300 <core::panicking::panic_bounds_check>:
100000300: ret
'''
TO_RET = TO_PANIC.replace('bl 0x100000300 <core::panicking::panic_bounds_check>', 'mov w0, #0x1')
# J-7 (c): a call to a content-dependent comparison
CALLS_BCMP = '''
0000000100000000 <probe_keygen>:
100000000: bl 0x100000100 <sad_hqc::demo::f>
100000004: ret

0000000100000100 <sad_hqc::demo::f>:
100000100: bl 0x100009000 <_bcmp>
100000104: ret
'''
# J-7 (d): AArch64 conditional set, increment, invert and negate are selects
SELECTS_A64 = '''
0000000100000000 <probe_keygen>:
100000000: bl 0x100000100 <sad_hqc::demo::f>
100000004: ret

0000000100000100 <sad_hqc::demo::f>:
100000100: cset w8, eq
100000104: csetm x9, ne
100000108: cinc x10, x10, lo
10000010c: cinv w11, w11, hs
100000110: cneg x12, x12, ls
100000114: fcsel d0, d1, d2, gt
100000118: ret
'''


def listing_entries(text, arch, level='o3'):
    """The entries of a listing and the scan's detail, as builtin_scan gives them."""
    detail = {}
    found = scan_listing(text, {}, arch, ['probe_keygen'], STOP.split(','), detail=detail)
    items = collections.Counter()
    occ = collections.defaultdict(list)
    for key, ctx in found.items():
        ident = (key[0], function_name(key[1]), normalise(ctx, arch))
        items[(arch, level) + ident] += 1
        occ[ident].append(detail['where'][key])
    detail['occ'] = occ
    return items, detail


def listing_items(text, arch, detail=None):
    found = scan_listing(text, {}, arch, ['probe_keygen'], STOP.split(','), detail=detail)
    out = collections.Counter()
    for (kind, f, _), ctx in found.items():
        out[(kind, function_name(f), normalise(ctx, arch))] += 1
    return out


def self_test():
    ok = True

    def report(good, *what):
        nonlocal ok
        print('ok  ' if good else 'FAIL', *what)
        ok &= good
    for a, b in SELF_TEST:
        na, nb = normalise(a, 'x86_64-linux'), normalise(b, 'x86_64-linux')
        report(na == nb, na, '|', nb)
    for arch, a, b in SELF_TEST_ARCH:
        na, nb = normalise(a, arch, CROSS_RANGES), normalise(b, arch, CROSS_RANGES)
        report(na == nb, arch, na, '|', nb)
    for arch, a, b in SELF_TEST_DIFFERENT:
        na, nb = normalise(a, arch, CROSS_RANGES), normalise(b, arch, CROSS_RANGES)
        report(na != nb, arch, 'kept apart:', na, '|', nb)
    # reasons: what the check accepts and refuses
    secret_fn = 'sad_hqc::rs::error_locator'
    sampler = '<sad_hqc::sample::KeygenSupports>::sample'
    count_x = 'b.ne addr ; cmp w9,#0x84 ; b.lo addr ;; slice:000000000000'
    cases = [
        (('x', 'o3', 'branch', 'sad_hqc::rs::decode', 't'), 'L: loop counter compared with 0x1e', True),
        (('x', 'o3', 'branch', 'sad_hqc::rs::decode', 't'), 'TODO', False),
        (('x', 'o3', 'branch', 'sad_hqc::rs::decode', 't'), 'L: ok', False),
        (('x', 'o3', 'branch', 'sad_hqc::rs::decode', 't'), 'S: a select, not a branch', False),
        (('x', 'o3', 'branch', 'sad_hqc::rs::decode', 't'), 'C: the continuation test', False),
        (('x', 'o3', 'branch', sampler, 't'), 'C: the continuation test', True),
        (('x', 'o3', 'mul', 'sad_hqc::rs::decode', 'imul'), 'M: public operands (read)', True),
        (('x', 'o3', 'select', 'sad_hqc::rs::decode', 't'), 'L: public', False),
        # the review's cases 1 to 5 (finding H-5)
        (('aarch64', 'o3', 'branch', secret_fn, 'ldrb w8,[x9,x10] ; cmp w8,#0x0 ; b.ne addr'),
         P_REASON, False),
        (('aarch64', 'o3', 'vartime', secret_fn, 'ldr w9,[x1] ; mov x8,x2 ; lsl x8,x8,x9'),
         P_REASON, False),
        (('aarch64', 'o3', 'mul', secret_fn, 'mul'), K_REASON, False),
        (('aarch64', 'o3', 'branch', '<sad_hqc::pke::Work>::new', 't'), P_REASON, False),
        (('aarch64', 'o3', 'select', '<sad_hqc::pke::Work>::new', 't'), P_REASON, True),
        (('aarch64', 'o3', 'branch', sampler, count_x), 'L: a loop counter compared with 0x84', False),
        (('aarch64', 'o3', 'branch', sampler, count_x), 'O: a bounds check that cannot fail', False),
        # in the sampler a verified reason is accepted by the form (the check then proves it)
        (('aarch64', 'o3', 'branch', sampler, count_x), 'L: cmp x3, #0x83, public by data flow (data flow)', True),
        (('aarch64', 'o3', 'stop', 'memcpy', 'library'), STOP_REASONS['library'], True),
        (('aarch64', 'o3', 'stop', 'memcpy', 'library'), STOP_REASONS['panic'], False),
        (('aarch64', 'o3', 'branch', 'memcpy', 't'), STOP_REASONS['library'], False),
    ]
    for key, reason, want in cases:
        got = reason_problem(key, reason) is None
        report(got == want, 'reason', repr(reason[:60]), 'for a', key[2], 'in', key[3][-30:],
               'accepted' if got else 'refused')
    # case 6: the rule P must not match the seed key's encapsulation_key
    r = rule_reason('x86_64', 'dev', 'select', '<sad_hqc::DecapsulationKey>::encapsulation_key', 't')
    report(r is None, 'rule P for <DecapsulationKey>::encapsulation_key:', r)
    # cases 7 and 8: a tested value or a multiplied operand computed differently
    ia, ib = listing_items(ATTACK_A, 'aarch64'), listing_items(ATTACK_B, 'aarch64')
    report(ia != ib, 'a branch whose tested value changed is a different entry:', sorted(ia), '|', sorted(ib))
    sa, sb = listing_items(LLVM_SUFFIX_A, 'aarch64'), listing_items(LLVM_SUFFIX_B, 'aarch64')
    report(bool(sa) and sa == sb, "a callee's .llvm.N suffix does not change an entry:",
           sorted(sa), '|', sorted(sb))
    ma = listing_items(ATTACK_A.replace('add w10, w8, #0x1', 'mul w10, w8, w8'), 'aarch64')
    mb = listing_items(ATTACK_B.replace('add w10, w8, #0x1', 'mul w10, w8, w8'), 'aarch64')
    ka = {k for k in ma if k[0] == 'mul'}
    kb = {k for k in mb if k[0] == 'mul'}
    report(bool(ka) and ka != kb, 'a multiply whose operand changed is a different entry:', sorted(ka), '|', sorted(kb))
    # case 10: an outlined body's flagged instructions are listed, as the caller's
    io = listing_items(ATTACK_OUTLINED, 'aarch64')
    kinds = sorted(k[0] for k in io if k[1] == 'sad_hqc::demo::f')
    report(kinds == ['indexed', 'mul', 'select', 'vartime'],
           'an outlined body is listed in its caller:', kinds)
    detail = {}
    ir = listing_items(ATTACK_REACH, 'aarch64', detail)
    report(('vartime', 'keccak::p1600') in {k[:2] for k in ir},
           'a function of another crate that the probes reach is listed:', sorted(ir))
    stops = sorted(detail['stops'])
    report(stops == [('library', 'memcpy'), ('panic', 'core::panicking::panic')],
           'what is not entered is recorded as a stop:', stops)
    g = detail['fns']['sad_hqc::demo::g']
    ins = decoded(g, 'aarch64')
    at = {x.addr: x.mn for x in ins}
    report(at.get(0x10000010c) == 'lsr', 'a branch to an outlined call goes on into the body:',
           f'{at.get(0x10000010c)} at 10000010c')

    # review 2, J-3: layout operands do not change an entry; code does
    la, lb, lc = (listing_items(t, 'aarch64') for t in (LAYOUT_A, LAYOUT_B, LAYOUT_C))
    report(bool(la) and la == lb, 'J-3: the same code at another layout is the same entry:',
           sorted(la), '|', sorted(lb))
    report(bool(lc) and la != lc, 'J-3: a changed offset off a non-page register is another entry:',
           sorted(la), '|', sorted(lc))
    # J-4: conditional branches into other functions are followed (AArch64 b.cond and tbnz,
    # x86 jcc), and a jcc to a PLT stub is a stop
    detail = {}
    ic = listing_items(COND_TAIL, 'aarch64', detail)
    reached = {function_name(k[1]) for k in ic}
    report({'sad_hqc::demo::g', 'sad_hqc::demo::h'} <= reached,
           'J-4: functions reached by a conditional tail call (b.lo, tbnz) are entered:', sorted(reached))
    detail = {}
    ix = listing_items(X86_COND_TAIL, 'x86_64', detail)
    report('sad_hqc::demo::g' in {k[1] for k in ix}, 'J-4: the same on x86-64 (jbe):', sorted(ix))
    report(('allocator', 'malloc@plt') in detail['stops'],
           'J-4: a jcc to a PLT stub is a stop of its category:', sorted(detail['stops']))
    # J-7 (a): arguments are secret unless the function is reviewed as taking public ones
    rv = review_module()

    def proposed(text):
        items, d = listing_entries(text, 'aarch64')
        return [rv.propose(d['fns'][fk], k, key[2], 'aarch64')
                for key in items for fk, k in d['occ'][key[2:]]]
    got = proposed(BY_VALUE)
    report(not any(r and r.endswith('(data flow)') for r in got),
           'J-7a: a branch on an argument of an unreviewed function is not public by data flow:', got)
    got = proposed(BY_VALUE.replace('sad_hqc::demo::f', 'sad_hqc::rs::encode'))
    report(any(r and r.endswith('(data flow)') for r in got),
           'J-7a: control, the same in a function listed in ARGS_PUBLIC:', got)
    # J-7 (b): a branch to a panic gets no reason from the tools; "(structure)" alone is
    # refused; a group's reason is accepted by form and confirmed by following the branch
    got = proposed(TO_PANIC)
    report(not any(r for r in got), 'J-7b: the tools give no reason to a branch to a panic:', got)
    items, d = listing_entries(TO_PANIC, 'aarch64')
    key = next(k for k in items if k[2] == 'branch')
    report(reason_problem(key, 'O: a bounds check which no input reaches (structure)') is not None,
           'J-7b: a "(structure)" reason alone is refused')
    g46 = groups().get('G46')
    good = g46 and f'{g46[2]} (structure, group G46, read)'
    report(bool(good) and reason_problem(key, good) is None,
           'J-7b: a structure group\'s reason is accepted by form')
    vp = verify(items, {key: (1, good)}, {('aarch64', 'o3'): d}, {('aarch64', 'o3')})
    report(vp == [], 'J-7b: and confirmed where one way leads to a panic call:', vp)
    items_r, d_r = listing_entries(TO_RET, 'aarch64')
    key_r = next(k for k in items_r if k[2] == 'branch')
    vp = verify(items_r, {key_r: (1, good)}, {('aarch64', 'o3'): d_r}, {('aarch64', 'o3')})
    report(len(vp) == 1 and vp[0][0] == 'UNVERIFIED',
           'J-7b: and refused where no way leads to a panic call:', vp)
    # J-7 (c): a comparison of memory (bcmp) is a stop with no reason by rule or by category
    detail = {}
    listing_items(CALLS_BCMP, 'aarch64', detail)
    stops = sorted(detail['stops'])
    reasons = [rule_reason('aarch64', 'o3', 'stop', name, cat) for cat, name in stops]
    report([c for c, _ in stops] == ['compare'] and reasons == [None],
           'J-7c: bcmp is a compare stop that --update leaves TODO:', stops, reasons)
    r = rule_reason('aarch64', 'o3', 'stop', 'memcpy', 'library')
    report(r is None, 'J-7c: --update writes no stop reason, even for a category with a text:', r)
    refused = all(reason_problem(('aarch64', 'o3', 'stop', 'bcmp', 'compare'), r) is not None
                  for r in set(STOP_REASONS.values()))
    report(refused, 'J-7c: no stop text is accepted for a compare stop')
    # J-7 (d): cset, csetm, cinc, cinv, cneg and fcsel are selects
    kinds = sorted(k[0] for k in listing_items(SELECTS_A64, 'aarch64'))
    report(kinds == ['select'] * 6, 'J-7d: AArch64 conditional set/increment/invert/negate are selects:', kinds)
    # J-1: the dev level is the profile of README.md, "Warnings: what the caller must do", its
    # three lines and no more
    lines = [DEV_CONFIG[i + 1] for i in range(0, len(DEV_CONFIG), 2) if DEV_CONFIG[i] == '--config']
    report(len(DEV_CONFIG) == 6 and lines == [f'profile.dev.package.{p}.opt-level=3'
                                              for p in ('sad-hqc', 'sha3', 'keccak')],
           'J-1: the dev level sets sad-hqc, sha3 and keccak at opt-level 3, nothing else:', lines)
    # Each level builds as its profile does by default, whatever the environment says: the
    # dev level incrementally, the release levels not; no inherited flags or profile settings
    inherited = {'CARGO_INCREMENTAL': '0', 'CARGO_PROFILE_DEV_CODEGEN_UNITS': '1',
                 'CARGO_PROFILE_RELEASE_LTO': 'fat', 'RUSTFLAGS': '-C target-cpu=native',
                 'CARGO_BUILD_RUSTFLAGS': '-g', 'PATH': '/bin'}
    dev, o3 = cargo_env('dev', inherited), cargo_env('o3', dict(inherited, CARGO_INCREMENTAL='1'))
    report(dev == {'PATH': '/bin', 'CARGO_INCREMENTAL': '1'}
           and o3 == {'PATH': '/bin', 'CARGO_INCREMENTAL': '0', 'CARGO_PROFILE_RELEASE_OPT_LEVEL': '3'},
           'the build environment: dev incremental, release not, nothing inherited that changes '
           'the code:', dev, o3)
    # The cross build's flags keep a stub directory with spaces in its path as one argument
    stubs = '/a dir with spaces/target/asm-check/stubs'
    env = cross_rustflags(stubs)
    args = env.get('CARGO_ENCODED_RUSTFLAGS', '').split('\x1f')
    report('RUSTFLAGS' not in env and '-L' in args and args[args.index('-L') + 1] == stubs,
           'the x86_64 cross build passes a stub path with spaces as one argument:', args[:6])
    return 0 if ok else 1


def main():
    args = sys.argv[1:]

    def opt(name, default):
        if name in args:
            return args[args.index(name) + 1]
        return default
    if '--self-test' in args:
        return self_test()
    levels = opt('--levels', 'all')
    levels = list(LEVELS) if levels == 'all' else levels.split(',')
    archs = opt('--archs', None)
    archs = archs.split(',') if archs else default_archs()
    keep = opt('--keep-listings', None)
    reasons = opt('--reasons', None)
    update = '--update' in args
    allow = load_allow()
    if '--no-scan' in args:
        if reasons:
            print(f'reasons set on {apply_reasons(allow, reasons)} entries')
        print(f'inherited from opt 3: {inherit(allow)}')
        write_allow(allow)
        todo = sum(1 for v in allow.values() if v[1].startswith('TODO'))
        print(f'{len(allow)} entries, {todo} TODO')
        return 0
    current = {}
    details = {}
    for arch in archs:
        for level in levels:
            binary = build(arch, level)
            detail = {}
            items = builtin_scan(binary, arch, keep, f'{arch}-{level}', detail)
            details[(arch, level)] = detail
            for (kind, fn, text), n in items.items():
                current[(arch, level, kind, fn, text)] = n
            kinds = collections.Counter()
            for (kind, _, _), n in items.items():
                kinds[kind] += n
            print(f'{arch} {level}: ' + ', '.join(f'{k} {kinds[k]}' for k in sorted(kinds))
                  + f'; functions reached {len(detail["fns"])}')
    checked = {k: v for k, v in allow.items() if k[0] in archs and k[1] in levels}
    problems = []
    for key, n in sorted(current.items()):
        if key not in checked:
            problems.append(('NEW', key, n, None))
        elif checked[key][0] != n:
            problems.append(('COUNT', key, n, checked[key][0]))
        else:
            bad = reason_problem(key, checked[key][1])
            if bad == 'TODO':
                problems.append(('TODO', key, n, None))
            elif bad:
                problems.append(('BADREASON', key, n, bad))
    for key, (n, _) in sorted(checked.items()):
        if key not in current:
            problems.append(('GONE', key, None, n))
    if update:
        out = {k: v for k, v in allow.items() if not (k[0] in archs and k[1] in levels)}
        for key, n in current.items():
            old = allow.get(key)
            if old is not None and old[0] == n:
                out[key] = old
            else:
                out[key] = (n, rule_reason(*key) or 'TODO')
        if reasons:
            print(f'reasons set on {apply_reasons(out, reasons)} entries')
        print(f'inherited from opt 3: {inherit(out)}')
        write_allow(out)
        todo = sum(1 for k, v in out.items() if v[1].startswith('TODO')
                   and k[0] in archs and k[1] in levels)
        print(f'allow-list written: {len(out)} entries, {todo} TODO (the check fails until '
              'a person has written them)')
        return 0
    if '--no-verify' not in args:
        problems += verify(current, checked, details, set(details))
    by = collections.Counter(p[0] for p in problems)
    for p in problems[:200]:
        print(p[0], *p[1], 'now', p[2], 'listed', p[3])
    print(f'{len(current)} items; {len(problems)} problems'
          + (' (' + ', '.join(f'{k} {v}' for k, v in sorted(by.items())) + ')' if by else ''))
    stops = collections.Counter(k[4] for k in current if k[2] == 'stop')
    print('not entered (stops): ' + ', '.join(f'{c} {stops[c]}' for c in sorted(stops)))
    print('PASS' if not problems else 'FAIL')
    return 1 if problems else 0


if __name__ == '__main__':
    sys.exit(main())
