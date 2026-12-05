#!/usr/bin/env python3
"""Review aid for the TODO entries of tools/asm-allow.txt (docs/ASSEMBLY.md, "How the reasons
were found").

For every TODO entry of the given builds it finds the flagged instruction in the
disassembly and decides, by a data-flow analysis of its function, whether what it depends on
is *public*, and prints its evidence. It proposes a reason only when it can show that:

* a conditional branch's flags (or the register a cbz/cbnz/tbz/tbnz tests) are public;
* a conditional select's flags are public (else it is reported as a select on data: a
  select is a data-independent instruction, the intended constant-time form);
* an indexed access's index register is public;
* a shift's amount register is public.

"Public" is a fixed point over reaching definitions inside the function (a CFG of its basic
blocks): a value is public if it is a constant, a static address (`adrp`, `rip`-relative), a
load from static data, a stack slot or register written only with public values, or an
arithmetic, logical, shift, move or address result of public values. Not public: loads from
any other memory, and the arguments of every function that is not on the reviewed list
`ARGS_PUBLIC` (or is on `SECRET_ARGS`: the field, barrier and lane helpers). The functions on
`ARGS_PUBLIC` take only references, slices, boxes, lengths of fixed sizes, layouts and public
constants, read from their signatures; their argument registers, and their arguments on the
stack above the prologue's frame, are public at entry. A function the list does not name
(a new helper, or one reached for the first time) has secret arguments until a person has
read its signature and added it (review 2, J-7). Calls: the return registers are not public
unless the callee returns an address,
a length or nothing (`PUBLIC_RESULT`: allocators, memcpy and the like, the slice
iterators' helpers; the callee's name is read from the listing, the Mach-O stubs or the ELF
GOT); the other registers a call clobbers are assumed unread until written (as the ABI
makes them); and a call is a write, not public, of every stack slot at or above the lowest
offset whose address the function takes, unless the callee takes no pointer
(`VALUE_ONLY`). Code the CFG does not reach from the entry (landing pads, entered by the
unwinder) is analysed from an unknown state: nothing in it is public but what it computes
from constants. The base of an indexed access may also be an address loaded whole from a
structure field at a public address (a Box's, Vec's or slice's pointer). A branch to code
that calls a panic function, whose tested value it cannot show public, gets no reason: it is
printed with a note, for a person to say by group why no input takes it.

What the analysis does not model: the value a callee writes through a pointer other than to
the stack (heap buffers are memory, never public anyway); and a callee writing below the
lowest stack address it was given (a Rust callee given a reference or slice writes only
within it). It is a review aid: every proposal in the list carries
"(data flow)", and the person reviewing the list checked a sample of each shape.

Anything it cannot show public is printed with its context (25 instructions before, 4
after) for a person to read, and the person's reasons go in a reasons file for
`asm-check.py --reasons` (tools/asm-reasons.txt: the groups and their arguments). The
analysis's own proposals are written to `--out` in that format and end in "(data flow)".
`--recheck` analyses the entries whose reason came from it again (after a change to it).

    python3 -I tools/asm-review.py --builds aarch64-o3,x86_64-o3 \\
        --out proposals.txt --residue residue.txt [--kinds branch,select,indexed,vartime]
"""
import collections
import os
import re
import subprocess
import sys

sys.dont_write_bytecode = True
HERE = os.path.dirname(os.path.abspath(__file__))
import importlib.util  # noqa: E402

# one instance of this module, whichever tool loaded it first
if __name__ in sys.modules:
    sys.modules.setdefault('sad_hqc_asm_review', sys.modules[__name__])
if 'sad_hqc_asm_check' in sys.modules:
    ac = sys.modules['sad_hqc_asm_check']
else:
    _spec = importlib.util.spec_from_file_location('sad_hqc_asm_check', os.path.join(HERE, 'asm-check.py'))
    ac = importlib.util.module_from_spec(_spec)
    sys.modules['sad_hqc_asm_check'] = ac
    _spec.loader.exec_module(ac)

# callees whose result is an address (allocators; memcpy and the like return their first
# argument), or that return nothing used, or never return
PUBLIC_RESULT = re.compile(r'^_*(rustc::)?(__rust_alloc|__rust_alloc_zeroed|__rust_realloc|'
                           r'__rdl_alloc|__rdl_alloc_zeroed|__rdl_realloc|malloc|calloc|realloc|'
                           r'memcpy|memmove|memset|bzero|__rust_dealloc|free|'
                           r'__rust_no_alloc_shim_is_unstable|_Unwind_Resume|'
                           r'alloc::alloc::handle_alloc_error|alloc::raw_vec::handle_error|'
                           r'core::panicking|alloc::boxed::box_new_uninit)'
                           # the standard library's slice-iterator helpers that return a
                           # length or a reference (never an element's value)
                           r'|TrustedRandomAccessNoCoerce>::size$'
                           r'|^<core::slice::iter::(ChunksExact<u8>|IterMut<u64>|Iter<u64>) as '
                           r'core::iter::traits::iterator::Iterator>::__iterator_get_unchecked$'
                           r'|^<\[u(8|32|64)\]>::split_at(_mut)?$')
# callees that take and return values only (no pointer): they cannot write the caller's
# stack (sad_hqc::gf's field operations, sad_hqc::ct's barrier helpers but eq_bytes)
VALUE_ONLY = re.compile(r'^sad_hqc::gf::|^sad_hqc::ct::(?!eq_bytes)')
# functions whose results, in the return registers and in the caller's memory, are only
# addresses, lengths and tags: the slice iterators of core (and Zip over them: their state
# and their items are pointers and lengths), indexing an array by a range (a slice), the
# allocator's wrappers (a pointer, or an error with a layout), poly::zeroed (a Box) and a
# slice's split_at (two slices). A call to one may still write the caller's stack memory
# whose address escaped: that write is public but does not replace what was there (a
# possible definition).
PUBLIC_STATE = re.compile(
    r'^(?!.*IntoIter)<core::(slice::iter|iter::adapters::zip::Zip<core::slice::iter)::(Iter|IterMut|Chunks|'
    r'ChunksMut|ChunksExact|ChunksExactMut)<.* as core::iter::(traits::iterator::Iterator|'
    r'adapters::zip::ZipImpl<.*)>::(next|new|zip::<core::slice::iter::\w+<[\w;\[\] ]+>>)( \(\.llvm\.\d+\))?$'
    r'|^<\[u(8|32|64); \d+\] as core::ops::index::Index<core::ops::range::Range<usize>>>::index$'
    r'|^sad_hqc::poly::zeroed::<u(8|32|64), \d+>$'
    r'|^<\[u(8|32|64)\]>::split_at(_mut)?$'
    r'|^<alloc::alloc::Global>::alloc_impl_runtime( \(\.llvm\.\d+\))?$'
    r'|^<alloc::raw_vec::RawVecInner>::(try_allocate_in|finish_grow)(@[0-9a-f]+)?$')
A64_RETURN = ('0', '1')
X86_RETURN = ('a', 'd', 'xmm0', 'xmm1')
SECRET_ARGS = re.compile(r'sad_hqc::gf::|sad_hqc::ct::(?!eq_bytes)|clmul|reduce_mod_n|sample::scale|onehot|'
                         r'rs::le_mask|widen|select_u|Barrier')
# The functions whose arguments are public at entry (review 2, J-7): every parameter is a
# reference, a slice, a box or a pointer (an address, not data), a length or count of the
# specification's fixed sizes, a layout, a public constant (sha3_256's and sha3_512's
# domain byte), or `from_elem`'s fill value (always 0 here). Read against each function's
# signature: this crate's source, and the standard library's, `zeroize`'s, `sha3`'s,
# `block-buffer`'s, `generic-array`'s and `keccak`'s for the generic code instantiated for
# it. A reached function not on the list has secret arguments (as SECRET_ARGS), so nothing
# it computes from them is public by data flow: a new helper that takes a secret by value
# cannot be passed by its name. SECRET_ARGS wins over this list.
ARGS_PUBLIC = re.compile(
    # the probes (examples/asm_probe.rs): references
    r'^_?probe_(keygen|expand|encaps|decaps|decaps_expanded|mul|vector_from_support|support2|'
    r'keygen_supports|rm_decode|rs_decode)$'
    # this crate
    r'|^sad_hqc::(ciphertext_body|decaps_expanded|decapsulate|derive|encapsulate|expand|'
    r'generate_key_pair|scrub_stack)$'
    r'|^sad_hqc::ct::eq_bytes$'
    r'|^sad_hqc::hash::(g|h|i|j|sha3_256|sha3_512)(::\{closure#0\})?$'
    r'|^<sad_hqc::hash::Xof>::(new|read)(::\{closure#0\})?$'
    r'|^sad_hqc::internals::(keygen_supports|support2)$'
    r'|^sad_hqc::pke::(decrypt|encrypt|expand_h|keygen|xor_into)$'
    r'|^sad_hqc::poly::(from_bytes|karatsuba|mul|to_bytes|zeroed::<u(8|32|64), \d+>)$'
    r'|^sad_hqc::rm::(decode|encode)$'
    r'|^sad_hqc::rs::(correct_errors|decode|encode|error_locator|error_positions|evaluator|'
    r'syndromes|pack::<\d+>)$'
    r'|^sad_hqc::sample::((sample_support2|vector_from_support)::<\d+>|sample_vect)$'
    r'|^<sad_hqc::(DecapsulationKey|ExpandedDecapsulationKey)>::(encapsulation_key|expand|'
    r'from_bytes|decapsulate)$'
    r'|^<sad_hqc::(EncapsulationKey|Ciphertext|SharedSecret|DecapsulationKey)>::(from_bytes|as_bytes)$'
    r'|^<sad_hqc::(pke::Work|poly::MulWork)>::new$'
    r'|^<sad_hqc::sample::KeygenSupports>::sample$'
    r'|^<(alloc::boxed::Box<sad_hqc::[\w:]+>|sad_hqc::[\w:]+) as (core::ops::drop::Drop>::drop|'
    r'zeroize::Zeroize>::zeroize|core::default::Default>::default)$'
    r'|^core::ptr::drop_glue::<[^<>]*sad_hqc::[\w:, ()]*>$'
    r'|^core::ptr::drop_glue::<alloc::boxed::Box<sad_hqc::[\w:]+>>$'
    r'|^core::mem::drop::<alloc::boxed::Box<sad_hqc::[\w:]+>>$'
    # the standard library: vectors and boxes (sizes, layouts, pointers, from_elem's 0),
    # slices and their iterators, indexing by a range, drop glue of buffers
    r'|^<alloc::raw_vec::RawVecInner(<_>)?>::[\w:<>]+$'
    r'|^<alloc::raw_vec::RawVec<u(8|32|64)> as core::ops::drop::Drop>::drop$'
    r'|^<alloc::vec::Vec<u(8|32|64)>>::(extend_with|into_boxed_slice|reserve)$'
    r'|^alloc::vec::from_elem::<u(8|32|64)>$'
    r'|^<alloc::alloc::Global>::alloc_impl_runtime$'
    r'|^<alloc::alloc::Global as core::alloc::Allocator>::deallocate$'
    r'|^<alloc::boxed::Box<\[u8; \d+\]>>::(try_)?new_uninit_in$'
    r'|^alloc::boxed::box_new_uninit$'
    r'|^core::ptr::drop_glue::<(alloc::boxed::Box<\[u(8|32|64)(; \d+)?\]>|core::result::Result<'
    r'alloc::boxed::Box<\[u(8|32|64); \d+\]>, alloc::boxed::Box<\[u(8|32|64)\]>>)>$'
    r'|^<\[u(8|64)\]>::split_at(_mut)?$'
    r'|^<\[u(8|64); \d+\] as core::ops::index::Index<core::ops::range::(Range|RangeTo)<usize>>>::index$'
    r'|^<core::ops::range::(RangeFrom|RangeTo)<usize> as core::slice::index::SliceIndex<\[u8\]>>::index_mut$'
    r'|^core::slice::copy_from_slice_impl::(<u(8|64)>|len_mismatch_fail)$'
    r'|^<core::(slice::iter|iter::adapters::zip|array::iter)::.+ as core::iter::'
    r'(traits::iterator::Iterator|adapters::zip::ZipImpl<.*>|adapters::zip::TrustedRandomAccessNoCoerce)>::'
    r'(next|new|size|__iterator_get_unchecked|zip::<.*>)$'
    # zeroize: wipes of arrays, slices and integers through a reference
    r'|^<(\[[iu](8|32|64)(; \d+)?\]|core::slice::iter::IterMut<[iu](8|32|64)>|u64) as zeroize::Zeroize>::zeroize$'
    # sha3, keccak, block-buffer, generic-array: the state, blocks and buffers by reference,
    # the round count
    r'|^<sha3::Sha3_(256|512)Core as digest::core_api::UpdateCore>::update_blocks$'
    r'|^<sha3::state::Sha3State as core::ops::drop::Drop>::drop$'
    r'|^keccak::(p1600|keccak_p::<u64>)$'
    r'|^<block_buffer::BlockBuffer<.*> as core::default::Default>::default$'
    r'|^<generic_array::GenericArray<u8, .*> as generic_array::sequence::GenericSequence<u8>>::'
    r'generate::<.*>$')


def args_secret(name):
    """A function's arguments are secret at entry unless it is on ARGS_PUBLIC (and not on
    SECRET_ARGS)."""
    return bool(SECRET_ARGS.search(name)) or not ARGS_PUBLIC.search(name)
A64_ARGS = [str(i) for i in range(8)]
X86_ARGS = ['di', 'si', 'd', 'c', 'r8', 'r9']
A64_CALL_CLOBBER = [str(i) for i in range(19)]
X86_CALL_CLOBBER = ['a', 'c', 'd', 'si', 'di', 'r8', 'r9', 'r10', 'r11']
A64_FLAG_SET = {'cmp', 'cmn', 'tst', 'subs', 'adds', 'ands', 'bics', 'negs', 'ccmp', 'ccmn',
                'fcmp', 'adcs', 'sbcs'}
A64_FLAG_USE = {'csel', 'csinc', 'csinv', 'csneg', 'cset', 'csetm', 'cinc', 'cinv', 'cneg', 'fcsel',
                'ccmp', 'ccmn', 'adc', 'sbc', 'adcs', 'sbcs'}
X86_NO_FLAGS = {'mov', 'movabs', 'movzx', 'movsx', 'movsxd', 'lea', 'push', 'pop', 'nop',
                'movd', 'movq', 'movdqa', 'movdqu', 'movups', 'movaps', 'not', 'xchg',
                'cmovne', 'cmove', 'bswap', 'cdqe', 'cqo', 'cdq', 'punpcklqdq', 'pshufd'}
# x86 instructions that leave the flags as they were (SSE/AVX, BMI2, moves, string moves)
X86_KEEP_FLAGS = re.compile(
    r'^(mov\w*|cmov\w+|set\w+|lea|push|pop|nop\w*|not|xchg|bswap|cdqe|cqo|cdq|cwde|cwd|'
    r'v\w+|p[a-z]\w+|\w+ps|\w+pd|\w+ss|\w+sd|unpck\w+|shuf\w+|cvt\w+|'
    r'shlx|shrx|sarx|rorx|mulx|pdep|pext|movs\w*|stos\w*|lods\w*|endbr64|prefetch\w*|'
    r'lfence|mfence|sfence|pause|ldmxcsr|stmxcsr)$')
# ... except these, which do set flags
X86_SETS_FLAGS = {'ptest', 'vptest', 'popcnt', 'vtestps', 'vtestpd', 'comiss', 'comisd',
                  'ucomiss', 'ucomisd', 'vcomiss', 'vcomisd', 'vucomiss', 'vucomisd',
                  'pcmpestri', 'pcmpistri', 'pcmpestrm', 'pcmpistrm'}
# AArch64 instructions that read their destination register
A64_READS_DEST = re.compile(r'^(bsl|bit|bif|mla|mls|tbx|sli|sri|saba|uaba|sabal2?|uabal2?|'
                            r'[su]ml[as]l2?|[su]qdml[as]l2?|fml[as]|[su]adalp|sqrdml[as]h|'
                            r'ssra|usra|srsra|ursra|movk|bfi|bfxil|bfm|ins)$')
NONPUBLIC = 'mem:unknown'  # a location nothing defines and that is not public at entry


def binary_of(build):
    arch, level = build.rsplit('-', 1)
    profile = 'debug' if level == 'dev' else 'release'
    tdir = os.path.join(ac.target_dir(), build)
    if arch == 'x86_64':
        return arch, level, os.path.join(tdir, ac.X86_CROSS, profile, 'examples', 'asm_probe')
    return arch, level, os.path.join(tdir, profile, 'examples', 'asm_probe')


X86_ALIAS = {}
for _b, _n in {'a': 'rax eax ax al ah', 'b': 'rbx ebx bx bl bh', 'c': 'rcx ecx cx cl ch',
               'd': 'rdx edx dx dl dh', 'si': 'rsi esi si sil', 'di': 'rdi edi di dil',
               'bp': 'rbp ebp bp bpl', 'sp': 'rsp esp sp spl'}.items():
    for _x in _n.split():
        X86_ALIAS[_x] = _b
for _i in range(8, 16):
    for _s in ('', 'd', 'w', 'b'):
        X86_ALIAS[f'r{_i}{_s}'] = f'r{_i}'
for _i in range(32):
    X86_ALIAS[f'xmm{_i}'] = f'xmm{_i}'
    X86_ALIAS[f'ymm{_i}'] = f'xmm{_i}'


def reg(tok, arch):
    tok = tok.lower()
    if arch == 'aarch64':
        m = re.fullmatch(r'[xw](\d+)', tok)
        if m:
            return m.group(1)
        m = re.fullmatch(r'[qdsbhv](\d+)(\.\w+)?', tok)
        if m:
            return 'v' + m.group(1)
        if tok in ('sp', 'wsp'):
            return 'sp'
        if tok in ('xzr', 'wzr'):
            return 'zr'
        return None
    return X86_ALIAS.get(tok)


def strip(ops):
    # demangled names nest ("<<sad_hqc::x::T>::f+0xa8>"): strip until none is left, or a
    # branch target is lost and the code after it looks unreachable
    ops = ac.strip_symbols(ops)
    ops = re.sub(r'\s#\s.*$', '', ops)
    ops = re.sub(r'\s;.*$', '', ops)
    return ops.strip()


def split_ops(ops):
    out, depth, cur = [], 0, ''
    for ch in ops:
        if ch in '[{':
            depth += 1
        elif ch in ']}':
            depth -= 1
        if ch == ',' and depth == 0:
            out.append(cur.strip())
            cur = ''
        else:
            cur += ch
    if cur.strip():
        out.append(cur.strip())
    return out


def regs_of(text, arch):
    # a token that starts right after a number character is part of an immediate ("0x3850")
    toks = re.findall(r'(?<![0-9a-zA-Z_])[a-zA-Z][a-zA-Z0-9.]*', text)
    return [r for r in (reg(t, arch) for t in toks) if r]


def slot_of(mem, arch):
    """A stack slot name for a memory operand addressed off sp/x29/rsp/rbp at a constant."""
    inner = re.search(r'\[([^\]]*)\]', mem)
    if not inner:
        return None
    t = inner.group(1).replace(' ', '').lower()
    if arch == 'aarch64':
        m = re.fullmatch(r'(sp|x29)(,#(-?0x[0-9a-f]+|-?\d+))?', t)
        if m:
            return f'slot:{m.group(1)}{int(m.group(3), 0) if m.group(3) else 0}'
        return None
    m = re.fullmatch(r'(rsp|rbp)([+-]0x[0-9a-f]+|[+-]\d+)?', t)
    if m:
        return f'slot:{m.group(1)}{int(m.group(2), 0) if m.group(2) else 0}'
    return None


class Insn:
    __slots__ = ('addr', 'mn', 'ops', 'raw', 'defs', 'uses', 'kind', 'target', 'static_load',
                 'call', 'cond', 'term', 'callee', 'maydefs', 'fx')


def decode(addr, mn, ops, arch):
    """defs, uses and the nature of one instruction."""
    i = decode1(addr, mn, ops, arch)
    if arch == 'aarch64':
        if A64_READS_DEST.match(mn) and i.defs and i.defs[0] and i.defs[0] not in i.uses:
            i.uses = list(i.uses) + [i.defs[0]]
        return i
    if i.call or i.cond or i.term:
        return i
    # flags (x86): kept, read, or partly kept by the instruction
    if X86_KEEP_FLAGS.match(mn) and mn not in X86_SETS_FLAGS and 'flags' in i.defs \
            and i.kind != 'store':
        i.defs = [d for d in i.defs if d != 'flags']
    if mn in ('adc', 'sbb', 'rcl', 'rcr', 'adcx', 'adox'):
        i.uses = list(i.uses) + ['flags']
    if 'flags' in i.defs and (mn in ('inc', 'dec', 'rol', 'ror', 'rcl', 'rcr')
                              or (mn in ('shl', 'shr', 'sar', 'sal', 'shld', 'shrd')
                                  and i.ops.replace(' ', '').endswith(',cl'))):
        # inc and dec keep CF, rotations keep SF, ZF and PF, a shift by a count of zero keeps
        # every flag: the old flags flow into the new
        i.fx = True
    return i


def decode1(addr, mn, ops, arch):
    i = Insn()
    i.addr, i.mn, i.raw = addr, mn, ops
    i.ops = strip(ops)
    i.defs, i.uses, i.kind, i.target = [], [], 'alu', None
    i.static_load, i.call, i.cond, i.term = False, False, False, False
    i.callee = None
    i.maydefs, i.fx = [], False
    parts = split_ops(i.ops)
    is_jump = (mn in ('b', 'bl', 'cbz', 'cbnz', 'tbz', 'tbnz') or mn.startswith('b.')) \
        if arch == 'aarch64' else (mn.startswith('j') or mn == 'call')
    if is_jump and parts:
        t = re.fullmatch(r'(?:0x)?([0-9a-f]+)', parts[-1].strip().lower())
        if t:
            i.target = int(t.group(1), 16)
    mem = [p for p in parts if '[' in p]
    nomem = [p for p in parts if '[' not in p]
    if arch == 'aarch64':
        if mn in ('bl', 'blr'):
            i.call = True
            i.defs = [*A64_CALL_CLOBBER, 'flags']
            i.kind = 'call'
            return i
        if mn in ('ret', 'b', 'br'):
            i.term = True
            i.kind = 'jump'
            if mn == 'br':
                i.target = None
            return i
        if mn.startswith('b.'):
            i.cond, i.kind, i.uses = True, 'cbranch', ['flags']
            return i
        if mn in ('cbz', 'cbnz', 'tbz', 'tbnz'):
            i.cond, i.kind = True, 'cbranch'
            i.uses = regs_of(parts[0], arch)
            return i
        if mn in A64_FLAG_SET:
            i.defs = ['flags']
            if mn in ('subs', 'adds', 'ands', 'bics', 'negs', 'adcs', 'sbcs'):
                i.defs.append(reg(parts[0], arch))
                i.uses = regs_of(','.join(parts[1:]), arch)
            else:
                i.uses = regs_of(i.ops, arch)
            if mn in ('ccmp', 'ccmn'):
                i.uses.append('flags')
            return i
        if mn.startswith('st') or mn in ('stur', 'sturb', 'sturh'):
            i.kind = 'store'
            srcs = [p for p in parts if '[' not in p and not p.startswith('#')]
            if mn in ('stp', 'stnp'):
                s = slot_of(mem[0], arch) if mem else None
                if s:
                    base, off = re.match(r'(slot:\D+)(-?\d+)', s).groups()
                    i.defs = [s, f'{base}{int(off) + 8}']
                    i.uses = [(i.defs[0], regs_of(srcs[0], arch)), (i.defs[1], regs_of(srcs[1], arch))]
                else:
                    # through a pointer: may write any stack slot whose address escaped
                    i.uses = [('*', [r for p in srcs for r in regs_of(p, arch)])]
            else:
                s = slot_of(mem[0], arch) if mem else None
                if s:
                    i.defs = [s]
                    i.uses = [(s, regs_of(srcs[0], arch) if srcs else [])]
                else:
                    i.uses = [('*', [r for p in srcs for r in regs_of(p, arch)])]
            wb = re.search(r'\[(\w+)(?:,[^\]]*)?\](!|,\s*#)', i.ops)
            if wb:
                b = reg(wb.group(1), arch)
                if b:
                    i.defs = list(i.defs) + [b]
            return i
        if mn.startswith('ld'):
            i.kind = 'load'
            dsts = [reg(p, arch) for p in parts if '[' not in p and not p.startswith('#')]
            dsts = [d for d in dsts if d]
            s = slot_of(mem[0], arch) if mem else None
            base = regs_of(mem[0].split(',')[0], arch) if mem else []
            i.defs = dsts
            i.uses = [('mem', s, base, regs_of(mem[0], arch) if mem else [])]
            wb = re.search(r'\[(\w+)(?:,[^\]]*)?\](!|,\s*#)', i.ops)
            if wb:
                b = reg(wb.group(1), arch)
                if b:
                    i.defs = list(i.defs) + [b]
            return i
        if mn == 'adrp':
            i.kind = 'static'
            i.defs = [reg(parts[0], arch)]
            return i
        # ALU: first operand written, the rest read
        d = reg(parts[0], arch) if parts else None
        i.defs = [d] if d else []
        i.uses = regs_of(','.join(parts[1:]), arch)
        if mn in A64_FLAG_USE:
            i.uses.append('flags')
        if mn in ('movk', 'bfi', 'bfxil', 'ins', 'mov.') or mn.startswith('mov.') or mn.startswith('ins'):
            i.uses.append(d)
        return i
    # x86-64
    if mn == 'call':
        i.call, i.kind = True, 'call'
        i.defs = [*X86_CALL_CLOBBER, 'flags'] + [f'xmm{k}' for k in range(16)]
        return i
    if mn in ('ret', 'jmp', 'ud2', 'hlt'):
        i.term, i.kind = True, 'jump'
        if mn == 'jmp' and '[' in i.ops:
            i.target = None
        return i
    if mn.startswith('j'):
        i.cond, i.kind = True, 'cbranch'
        i.uses = ['c'] if mn in ('jrcxz', 'jecxz') else ['flags']
        return i
    if mn in ('cmp', 'test', 'bt', 'ptest', 'ucomisd', 'comisd'):
        i.defs = ['flags']
        i.uses = memuse(parts, arch) + [r for p in nomem for r in regs_of(p, arch)]
        return i
    if mn.startswith('set'):
        i.defs = [reg(parts[0], arch)] if parts and '[' not in parts[0] else []
        i.uses = ['flags']
        return i
    if mn.startswith('cmov'):
        i.defs = [reg(parts[0], arch)]
        i.uses = ['flags', reg(parts[0], arch)] + memuse(parts[1:], arch) + regs_of(','.join(p for p in parts[1:] if '[' not in p), arch)
        return i
    if mn in ('push', 'nop', 'endbr64', 'int3', 'lfence', 'mfence', 'sfence', 'pause', 'prefetcht0'):
        return i
    if mn == 'pop':
        i.defs = [reg(parts[0], arch)]
        i.uses = [('mem', None, [], [])]
        return i
    if mn == 'lea':
        i.defs = [reg(parts[0], arch)]
        i.uses = regs_of(parts[1], arch)
        if 'rip' in parts[1]:
            i.kind = 'static'
            i.uses = []
        return i
    if mn in ('mul', 'imul') and len(parts) == 1 or mn in ('div', 'idiv'):
        i.defs = ['a', 'd', 'flags']
        i.uses = ['a', 'd'] + memuse(parts, arch) + regs_of(','.join(p for p in parts if '[' not in p), arch)
        return i
    if mn in ('cqo', 'cdq', 'cdqe'):
        i.defs, i.uses = ['d' if mn != 'cdqe' else 'a'], ['a']
        return i
    # stores: first operand memory
    if parts and '[' in parts[0]:
        s = slot_of(parts[0], arch)
        i.kind = 'store'
        srcregs = [r for p in parts[1:] for r in regs_of(p, arch)]
        plain = mn in ('mov', 'movq', 'movd', 'movups', 'movaps', 'movdqu', 'movdqa', 'movnti',
                       'vmovdqu', 'vmovdqa', 'vmovups', 'vmovaps') or mn.startswith('set')
        if s:
            i.defs = [s]
            uses = list(srcregs)
            if not plain:
                uses.append(s)  # read-modify-write
            i.uses = [(s, uses)]
        else:
            # through a pointer: may write any stack slot whose address escaped; a
            # read-modify-write of memory stores a value made from memory (not public)
            i.uses = [('*', None if not plain else list(srcregs))]
        if not plain and not mn.startswith('set') and not X86_KEEP_FLAGS.match(mn):
            i.defs = list(i.defs) + ['flags']
        return i
    d = reg(parts[0], arch) if parts else None
    i.defs = [d] if d else []
    if mn not in X86_NO_FLAGS:
        i.defs.append('flags')
    zeroing = mn in ('xor', 'sub', 'pxor', 'xorps') and len(parts) == 2 and parts[0] == parts[1]
    if zeroing:
        i.uses = []
        return i
    srcs = parts[1:] if mn in ('mov', 'movabs', 'movzx', 'movsx', 'movsxd', 'movd', 'movq',
                               'movdqa', 'movdqu', 'movups', 'movaps', 'lea') else parts
    i.uses = memuse(srcs, arch) + [r for p in srcs if '[' not in p for r in regs_of(p, arch)]
    if any('[' in p for p in srcs):
        i.kind = 'load'
    return i


def memuse(parts, arch):
    out = []
    for p in parts:
        if '[' in p:
            if 'rip' in p:
                out.append(('static',))
            else:
                out.append(('mem', slot_of(p, arch), regs_of(p.split('+')[0].split('-')[0], arch),
                            regs_of(p, arch)))
    return out


def drop_prefixes(mn, ops):
    """GNU objdump prints prefixes as words before the mnemonic ("cs nop WORD PTR ..."); the
    scanner's context leaves them out (asm-check.py, x86_parts), and so does this."""
    while mn in ac.X86_PREFIXES and ops.strip():
        mn, _, ops = ops.strip().partition(' ')
        mn = mn.lower()
    return mn, ops


def first_symbol(text):
    """The first <...> of an operand text, nested brackets included, without the brackets."""
    i = text.find('<')
    if i < 0:
        return None
    depth = 0
    for j in range(i, len(text)):
        if text[j] == '<':
            depth += 1
        elif text[j] == '>':
            depth -= 1
            if depth == 0:
                return text[i + 1:j]
    return None


def callee_resolver(binary, arch, raw):
    """A function giving the name of a call's target: from the listing's symbol; through
    the stubs of a Mach-O binary; through the dynamic relocations of an ELF binary's GOT.
    None when unknown (the cross build's unresolved library calls)."""
    stubs, got, starts = {}, {}, {}
    if arch == 'aarch64':
        p = subprocess.run([ac.disassembler(arch)[0], '--macho', '--indirect-symbols', binary],
                           capture_output=True, text=True, errors='replace')
        for line in p.stdout.splitlines():
            f = line.split()
            if len(f) == 3 and f[0].startswith('0x'):
                stubs[int(f[0], 16)] = f[2]
    else:
        p = subprocess.run([ac.disassembler(arch)[0], '-R', binary], capture_output=True,
                           text=True, errors='replace')
        if p.returncode == 0:
            got = ac.parse_dynamic_relocs(p.stdout)
        for line in raw.splitlines():
            m = re.match(r'^([0-9a-f]+) <(.*)>:$', line)
            if m:
                starts[int(m.group(1), 16)] = m.group(2)

    def clean(name):
        name = re.sub(r'\+0x[0-9a-f]+$', '', name)
        return name.split('@')[0]

    def resolve(ins):
        sym = first_symbol(ins.raw)
        if arch == 'aarch64':
            if ins.target in stubs:
                return stubs[ins.target].lstrip('_') or None
            return clean(sym) if sym and not sym.startswith('dyld_stub') else None
        m = re.search(r'#\s*(?:0x)?([0-9a-f]+)', ins.raw)
        if '[' in ins.raw.split('#')[0]:
            if not m:
                return None
            slot = int(m.group(1), 16)
            v = got.get(slot)
            if v is None:
                return clean(sym) if sym and '@' in sym else None
            if v.startswith('@addr:'):
                t = starts.get(int(v[6:], 16))
                return clean(t) if t else None
            return clean(v)
        return clean(sym) if sym else None
    return resolve


def frame_size(insns, arch):
    """Bytes between the stack pointer after the prologue and the first incoming stack
    argument, from the prologue's pushes and stack adjustments (None if it cannot be read:
    then no stack slot counts as an argument)."""
    total = 0 if arch == 'aarch64' else 8  # x86-64: the return address
    for ins in insns[:24]:
        t = f'{ins.mn} {ins.ops}'.lower()
        if arch == 'aarch64':
            m = re.fullmatch(r'stp x\d+, x\d+, \[sp, #-(0x[0-9a-f]+|\d+)\]!', t)
            if m:
                total += int(m.group(1), 0)
                continue
            m = re.fullmatch(r'sub sp, sp, #(0x[0-9a-f]+|\d+)(, lsl #12)?', t)
            if m:
                total += int(m.group(1), 0) << (12 if m.group(2) else 0)
                continue
            if ins.mn in ('stp', 'str', 'add', 'mov') and 'sp' in ins.ops and 'x29' in ins.ops:
                continue
            if ins.mn == 'stp' and '[sp' in ins.ops:
                continue
            break
        else:
            if ins.mn == 'push':
                total += 8
                continue
            m = re.fullmatch(r'sub rsp, ?(0x[0-9a-f]+|\d+)', t)
            if m:
                total += int(m.group(1), 0)
                continue
            if ins.mn in ('mov', 'lea', 'endbr64') and 'rsp' not in ins.ops:
                continue
            if ins.mn == 'mov' and 'rbp, rsp' in ins.ops.replace(',', ', ').replace(',  ', ', '):
                continue
            break
    return total


def address_taken(insns, arch):
    """Lowest stack offset, per base register, whose address the function computes (a local
    array passed to memcpy, a hash function, a callee writing its result): a call may write
    any slot from there up, so a call is a definition (not public) of every such slot."""
    low = {}
    for ins in insns:
        if arch == 'aarch64':
            m = re.fullmatch(r'(add|sub) [xw]\d+, (sp|x29), #(0x[0-9a-f]+|\d+)', f'{ins.mn} {ins.ops}')
            if m:
                off = int(m.group(3), 0) * (1 if m.group(1) == 'add' else -1)
                low[m.group(2)] = min(low.get(m.group(2), off), off)
            elif ins.mn in ('mov',) and re.fullmatch(r'x\d+, sp', ins.ops):
                low['sp'] = min(low.get('sp', 0), 0)
        else:
            m = re.fullmatch(r'lea \w+, ?\[(rsp|rbp)(?: ?([+-]) ?(0x[0-9a-f]+|\d+))?\]',
                             f'{ins.mn} {ins.ops.lower()}')
            if m:
                off = int(m.group(3), 0) * (-1 if m.group(2) == '-' else 1) if m.group(3) else 0
                base = m.group(1)
                low[base] = min(low.get(base, off), off)
            elif ins.mn == 'mov' and re.fullmatch(r'\w+, ?(rsp|rbp)', ins.ops.lower()):
                base = re.fullmatch(r'\w+, ?(rsp|rbp)', ins.ops.lower()).group(1)
                low[base] = min(low.get(base, 0), 0)
    return low


def reaching_definitions(insns, arch, frame_stores=True):
    """Reaching definitions over the function's control-flow graph. Returns reaching(k,
    loc): the set of instructions whose definition of loc reaches instruction k (-1: the
    function's entry, -2: an unknown state). Prepares the instructions first: writes to the
    zero register dropped; every call a definition (not public) of every stack slot whose
    address the function takes, and every store through a pointer a possible definition
    (it does not kill the others) of each of those slots."""
    for ins in insns:
        # writes to the zero register are discarded; it is always 0
        ins.defs = [d for d in ins.defs if d not in ('zr',)]
    # a call may write the stack memory whose address was taken (address_taken)
    low = address_taken(insns, arch)
    slots = set()
    for ins in insns:
        for loc in list(ins.defs) + [u for u in ins.uses if isinstance(u, str)] + \
                [u[1] for u in ins.uses if isinstance(u, tuple) and u[0] == 'mem' and u[1]]:
            if isinstance(loc, str) and loc.startswith('slot:'):
                slots.add(loc)
    escaped = []
    for s in slots:
        m = re.fullmatch(r'slot:(sp|x29|rsp|rbp)(-?\d+)', s)
        if m and m.group(1) in low and int(m.group(2)) >= low[m.group(1)]:
            escaped.append(s)
    for ins in insns:
        ins.maydefs = []
        if ins.call and not (ins.callee and VALUE_ONLY.search(ins.callee)):
            if ins.callee and PUBLIC_STATE.search(ins.callee):
                ins.maydefs = [s for s in escaped if s not in ins.defs]
            else:
                ins.defs = list(ins.defs) + [s for s in escaped if s not in ins.defs]
    n = len(insns)
    index = {ins.addr: k for k, ins in enumerate(insns)}
    targets = {ins.target for ins in insns if ins.target is not None}
    for k in range(1, n):
        # "push imm ; pop reg" (x86 size optimisation of a move of a constant), when
        # nothing jumps to the pop: the register gets the constant
        if insns[k].mn == 'pop' and insns[k - 1].mn == 'push' and insns[k].addr not in targets \
                and re.fullmatch(r'(0x)?[0-9a-f]+', insns[k - 1].ops.strip()):
            insns[k].uses, insns[k].kind = [], 'alu'
    succ = [[] for _ in range(n)]
    for k, ins in enumerate(insns):
        if ins.target is not None and ins.target in index and (ins.cond or ins.kind == 'jump'):
            succ[k].append(index[ins.target])
        if not ins.term and k + 1 < n:
            succ[k].append(k + 1)
    # reaching definitions per location: map loc -> frozenset of def ids (ENTRY = -1)
    IN = [None] * n
    # where a location has no definition on some path into an instruction: the function's
    # entry (ENTRY = -1), or, in code reached only by the unwinder or an indirect jump,
    # an unknown state (UNKNOWN = -2: nothing known, so nothing public)
    default = [None] * n

    def propagate(seeds, dflt):
        work = []
        for k in seeds:
            IN[k], default[k] = {}, dflt
            work.append(k)
        while work:
            k = work.pop()
            state = dict(IN[k])
            for d in insns[k].defs:
                if d is not None:
                    state[d] = frozenset([k])
            for d in insns[k].maydefs:
                state[d] = state.get(d, frozenset([dflt])) | frozenset([k])
            for s in succ[k]:
                if default[s] is not None and default[s] != dflt:
                    continue  # reached from the other kind of root: left as it is
                cur = IN[s]
                if cur is None:
                    IN[s], default[s] = state, dflt
                    work.append(s)
                    continue
                miss = frozenset([dflt])
                changed = False
                new = dict(cur)
                for loc, ds in state.items():
                    old = new.get(loc)
                    if old is None:
                        # undefined on the paths seen so far: their default joins
                        new[loc] = ds | miss
                        changed = True
                    elif not ds <= old:
                        new[loc] = old | ds
                        changed = True
                for loc in list(new):
                    if loc not in state and dflt not in new[loc]:
                        new[loc] = new[loc] | miss
                        changed = True
                if changed:
                    IN[s] = new
                    work.append(s)
    def solve():
        IN[:] = [None] * n
        default[:] = [None] * n
        propagate([0], -1)
        # roots of the code not reached from the entry: landing pads (cleanup after a
        # panic, entered by the unwinder) and the like
        pads = [k for k in range(n) if IN[k] is None and (k == 0 or IN[k - 1] is not None
                                                         or insns[k - 1].term)]
        propagate(pads, -2)
        for k in range(n):
            if IN[k] is None:
                IN[k], default[k] = {}, -2

    def reaching(k, loc):
        return IN[k].get(loc, frozenset([default[k]]))
    solve()
    # a store through a pointer may write a stack slot whose address escaped, unless the
    # pointer cannot hold an address in this function's frame (foreign_pointer); such a
    # store is a possible definition of each escaped slot (it does not kill the others)
    stores = [k for k, ins in enumerate(insns)
              if any(isinstance(u, tuple) and u[0] == '*' for u in ins.uses)]
    if stores and escaped and frame_stores:
        foreign = foreign_pointer(insns, arch, reaching)
        for k in stores:
            if not all(foreign(k, r) for r in pointer_registers(insns[k], arch)):
                insns[k].maydefs = [s for s in escaped if s not in insns[k].defs]
        if any(insns[k].maydefs for k in stores):
            solve()
    return reaching


def pointer_registers(ins, arch):
    """The registers of a store's memory operand (its address)."""
    mems = re.findall(r'\[[^\]]*\]', ins.ops)
    return regs_of(mems[0], arch) if mems else ['sp']


WRITEBACK = re.compile(r'\[(\w+)(?:,[^\]]*)?\](!|,\s*#)')


def foreign_pointer(insns, arch, reaching):
    """foreign(k, r): the value of register r at instruction k cannot be an address in this
    function's stack frame. Such an address can only be computed from the stack pointer
    (the frame does not exist before the function makes it, so no value it is given holds
    one); and a value loaded from memory or returned by a call might be one that was
    stored there. So: a register is foreign if every definition reaching it is the
    function's entry (any register but sp), a constant, a load of static data, or an
    operation on foreign registers alone; not if any is sp, a load, a call or unknown.
    A greatest fixed point over the definitions of registers."""
    sites = {}
    for d, x in enumerate(insns):
        for r in x.defs:
            if isinstance(r, str) and not r.startswith('slot:') and r != 'flags':
                sites[(d, r)] = True

    def reg_foreign(k, r):
        if r == 'sp':
            return False
        for d in reaching(k, r):
            if d == -1:
                continue
            if d < 0 or not sites.get((d, r), False):
                return False
        return True

    def evaluate(d, r):
        x = insns[d]
        if r == 'sp' or x.call:
            return False
        mems = [u for u in x.uses if isinstance(u, tuple) and u[0] == 'mem']
        if x.kind in ('load', 'store') or mems:
            wb = WRITEBACK.search(x.ops) if arch == 'aarch64' else None
            if wb and reg(wb.group(1), arch) == r:
                return reg_foreign(d, r)  # the base register, moved on
            return bool(x.static_load) and x.kind != 'store'
        if x.kind == 'static':
            return True
        if arch != 'aarch64' and x.mn in ('xor', 'sub') and len(split_ops(x.ops)) == 2 \
                and len(set(regs_of(x.ops, arch))) == 1:
            return True  # xor r, r: zero
        ins_regs = [u for u in x.uses if isinstance(u, str) and u not in ('flags', 'zr')]
        if any(isinstance(u, tuple) for u in x.uses):
            return False
        return all(reg_foreign(d, u) for u in ins_regs)
    changed = True
    while changed:
        changed = False
        for key in sites:
            if sites[key] and not evaluate(*key):
                sites[key] = False
                changed = True
    return reg_foreign


def analyse(insns, arch, secret_args, reaching=None):
    """The public fixed point over the reaching definitions. Returns pub(index,
    location) -> bool, and the reaching-definition sets."""
    if reaching is None:
        reaching = reaching_definitions(insns, arch)
    n = len(insns)
    args = A64_ARGS if arch == 'aarch64' else X86_ARGS
    frame = frame_size(insns, arch)

    def entry_public(loc):
        if loc in ('sp', 'zr'):
            return True
        if isinstance(loc, str) and loc.startswith('slot:'):
            # an incoming argument on the stack (above the frame the prologue makes) is an
            # argument like the others; any other slot read before it is written is unknown
            m = re.fullmatch(r'slot:(sp|x29|rsp|rbp)(-?\d+)', loc)
            if not m or secret_args or frame is None:
                return False
            base, off = m.group(1), int(m.group(2))
            if base == 'x29':
                return off >= 16
            if base == 'rbp':
                return off >= 16
            return off >= frame
        if loc in args:
            return not secret_args
        if loc == 'flags':
            return False
        return True  # callee-saved registers and the like: the caller's, not data here

    # non-public definitions: least fixed point
    nonpub = set()

    def def_inputs(k, loc):
        """(locations read, extra_nonpublic) for the definition of loc by insn k."""
        ins = insns[k]
        if ins.call:
            # a call's result (return registers) and the stack memory it may write are not
            # public, unless the callee is one whose result is an address or nothing
            # (PUBLIC_RESULT); the other registers it clobbers hold no value the caller uses
            # (the code does not read them before writing them)
            if isinstance(loc, str) and loc.startswith('slot:'):
                return [], loc not in ins.maydefs  # PUBLIC_STATE: public, not replacing
            if loc in (A64_RETURN if arch == 'aarch64' else X86_RETURN):
                return [], not (ins.callee and (PUBLIC_RESULT.search(ins.callee)
                                                or PUBLIC_STATE.search(ins.callee)))
            return [], False
        if ins.kind == 'static':
            return [], False
        locs, bad = [], False
        if loc in ins.maydefs:
            # a store through a pointer that may write this slot: the value stored
            for u in ins.uses:
                if isinstance(u, tuple) and u[0] == '*':
                    if u[1] is None:
                        return [], True
                    return list(u[1]), False
            return [], True
        if loc == 'flags' and ins.kind == 'store':
            # a read-modify-write of memory: flags from the memory operand and the source
            slots = [d for d in ins.defs if isinstance(d, str) and d.startswith('slot:')]
            if not slots:
                return [], True
            for u in ins.uses:
                if isinstance(u, tuple) and len(u) == 2 and u[0] == slots[0]:
                    return list(u[1]) + ([slots[0]] if slots[0] not in u[1] else []), False
            return [slots[0]], False
        if loc == 'flags' and ins.fx:
            locs.append('flags')
        for u in ins.uses:
            if isinstance(u, tuple):
                if u[0] in ('static', '*'):
                    continue
                if u[0] == 'mem':
                    if ins.kind == 'store':
                        continue
                    slot, base, allregs = u[1], u[2], u[3]
                    if slot:
                        locs.append(slot)
                    elif base and all(static_reg(k, b) for b in base):
                        locs.extend(r for r in allregs if r not in base)
                    else:
                        bad = True
                elif len(u) == 2:  # store into slot u[0] of registers u[1]
                    if u[0] == loc:
                        locs.extend(u[1])
            else:
                if u is not None:
                    locs.append(u)
        if ins.kind == 'store' and isinstance(loc, str) and not loc.startswith('slot:'):
            # write-back of a base register: base + constant
            locs = [loc]
        return locs, bad

    static_cache = {}

    def static_reg(k, r):
        key = (k, r)
        if key in static_cache:
            return static_cache[key]
        static_cache[key] = False
        ds = reaching(k, r)
        ok = -1 not in ds and -2 not in ds and all(insns[d].kind == 'static' or (
            insns[d].mn in ('add', 'lea') and all(static_reg(d, x) or x in ('zr',) for x in
                                                   regs_of(','.join(split_ops(insns[d].ops)[1:2]), arch)))
            for d in ds)
        static_cache[key] = ok
        return ok

    defsites = [(k, loc) for k in range(n) for loc in list(insns[k].defs) + insns[k].maydefs
                if loc is not None]
    deps = {}
    for k, loc in defsites:
        locs, bad = def_inputs(k, loc)
        if bad:
            nonpub.add((k, loc))
        deps[(k, loc)] = [(d, l) for l in locs for d in reaching(k, l)]
    changed = True
    while changed:
        changed = False
        for site, ds in deps.items():
            if site in nonpub:
                continue
            for d, l in ds:
                if l in ('zr', 'sp'):  # the stack pointer is never data
                    continue
                if d == -2 or (d == -1 and not entry_public(l)) or (d >= 0 and (d, l) in nonpub):
                    nonpub.add(site)
                    changed = True
                    break

    def public(k, loc):
        if loc in ('zr', 'sp'):
            return True
        for d in reaching(k, loc):
            if d == -2:
                return False
            if d == -1:
                if not entry_public(loc):
                    return False
            elif (d, loc) in nonpub:
                return False
        return True

    def pointer(k, r, depth=0):
        """r at k is public, or an address loaded whole (64 bits, no index register) from
        a structure at a public or such an address, or that plus a public offset: a field
        holding a buffer's address (a Box, Vec or slice), which is not data."""
        if public(k, r):
            return True
        if depth > 3:
            return False
        for d in reaching(k, r):
            if d < 0:
                return False
            x = insns[d]
            mems = [u for u in x.uses if isinstance(u, tuple) and u[0] == 'mem']
            dest = split_ops(x.ops)[0] if x.ops else ''
            if mems and x.kind != 'store':
                _, slot, base, allregs = mems[0]
                wide = re.fullmatch(r'x\d+', dest) if arch == 'aarch64' else re.fullmatch(r'r(\w\w|\d+)', dest)
                mt = re.findall(r'\[[^\]]*\]', x.ops)
                mb, mi = mem_parts(mt[0], arch) if mt else ([], ['?'])
                ok = (slot is None and wide and x.mn in ('ldr', 'ldur', 'ldp', 'mov')
                      and mb and not mi and '!' not in x.ops
                      and all(pointer(d, b, depth + 1) for b in mb))
                if not ok:
                    return False
                continue
            if x.mn in ('mov', 'add', 'sub', 'lea') and not x.call:
                regs = [u for u in x.uses if isinstance(u, str)]
                if regs and sum(0 if public(d, u) else 1 for u in regs) <= 1 and \
                        all(public(d, u) or pointer(d, u, depth + 1) for u in regs):
                    continue
            return False
        return True
    public.pointer = pointer

    def blame(k, loc, limit=200):
        """Why loc at k is not public: the non-public definitions it is computed from
        whose own inputs are public (a call's result, a load of data through a pointer, a
        store that may write the slot), and the non-public entry values (-1) or unknown
        states (-2), as (site, loc) pairs. For reading what the analysis could not show."""
        out, seen = set(), set()
        work = [(d, loc) for d in reaching(k, loc)]
        while work and len(seen) < limit:
            d, l = work.pop()
            if (d, l) in seen or l in ('zr', 'sp'):
                continue
            seen.add((d, l))
            if d < 0:
                if d == -2 or not entry_public(l):
                    out.add((d, l))
                continue
            if (d, l) not in nonpub:
                continue
            inner = [(e, m) for e, m in deps[(d, l)] if m not in ('zr', 'sp') and (
                e == -2 or (e == -1 and not entry_public(m)) or (e >= 0 and (e, m) in nonpub))]
            if not inner or def_inputs(d, l)[1]:
                out.add((d, l))
            work.extend(inner)
        return out
    public.blame = blame
    return public, reaching


def mem_parts(mem, arch):
    """(base registers, index registers) of a memory operand."""
    t = mem.strip('[]').replace(' ', '').lower()
    if arch == 'aarch64':
        f = t.split(',')
        b = regs_of(f[0], arch)
        i = regs_of(f[1], arch) if len(f) > 1 and f[1][:1] in 'xw' else []
        return b, i
    base, index = [], []
    for term in re.split(r'[+-]', t):
        if not term:
            continue
        if '*' in term:
            index += regs_of(term, arch)
        else:
            base += regs_of(term, arch)
    if len(base) == 2 and not index:  # [r1 + r2]: which is the index is not written
        return [], base
    return base, index


def check_entry(arch, kind, fn, insns, k, public):
    """The reason the analysis can give the flagged instruction k, or None."""
    ins = insns[k]
    if kind == 'branch':
        locs = [u for u in ins.uses if isinstance(u, str)]
        if not locs and ins.kind == 'jump':  # an indirect jump: its target register
            locs = regs_of(ins.ops, arch)
        if locs and all(public(k, l) for l in locs):
            return 'L: ' + flags_text(insns, k, arch) + ', public by data flow'
        return None
    if kind == 'select':
        if public(k, 'flags'):
            return 'S: condition public by data flow'
        return 'S: condition on data; a conditional select/set is a data-independent instruction'
    if kind == 'indexed':
        mems = re.findall(r'\[[^\]]*\]', ins.ops)
        if not mems:
            return None
        regsx = regs_of(mems[0], arch)
        if arch.startswith('x86_64') and 'rip' in mems[0]:
            return 'I: static data at a public index'
        if all(public(k, r) for r in regsx):
            return 'I: address registers public by data flow'
        # [base + index]: the index public, the base a buffer's address loaded from a field
        base, index = mem_parts(mems[0], arch)
        if base and all(public(k, r) for r in index) and all(public.pointer(k, r) for r in base):
            return 'I: index public by data flow; base a buffer address loaded from a structure'
        return None
    if kind == 'vartime':
        parts = split_ops(ins.ops)
        amt = regs_of(parts[-1], arch) if arch == 'aarch64' else (['c'] if 'cl' in ins.ops else regs_of(parts[-1], arch))
        if amt and all(public(k, r) for r in amt):
            return 'V: shift amount public by data flow'
        return None
    if kind == 'mul':
        locs = [u for u in ins.uses if isinstance(u, str) and u != 'flags']
        if locs and all(public(k, r) for r in locs) and not any(
                isinstance(u, tuple) and u[0] == 'mem' for u in ins.uses):
            return 'M: operands public by data flow'
        return None
    return None


def propose(fn, k, kind, arch):
    """The reason for flagged instruction k of a reached function (asm-check.py, Fn) that
    the analysis can show ("(data flow)"), or None. A branch that leads to a panic call but
    whose tested value the analysis cannot show public gets none: that one way panics does
    not show that no input takes it (review 2, J-7). It is left for a person, who says by
    group why no input reaches the panic ("(structure, group Gn, read)"; the check then
    confirms the path to the panic call at every run)."""
    insns = ac.decoded(fn, arch)
    if fn.analysis is None:
        fn.analysis = analyse(insns, arch, args_secret(fn.name), ac.reaching_of(fn, arch))
    r = check_entry(arch, kind, fn.name, insns, k, fn.analysis[0])
    if r is not None:
        return r + ' (data flow)'
    return None


def assuming_frame_stores(fn, k, kind, arch):
    """The data-flow reason for instruction k under one assumption: that no store through
    a pointer into the function's frame (a local buffer's element) writes the stack slots
    the function reads at constant offsets (its spilled values). None if even then the
    analysis does not show it public. The groups "(data flow, group Gn, read)" of
    tools/asm-reasons.txt rest on it; the check proves each such entry again with it."""
    if fn.assumed is None:
        insns = ac.decode_lines(fn, arch)
        reaching = reaching_definitions(insns, arch, frame_stores=False)
        fn.assumed = (insns, analyse(insns, arch, args_secret(fn.name), reaching))
    insns, analysis = fn.assumed
    return check_entry(arch, kind, fn.name, insns, k, analysis[0])


def combined(reasons):
    """One reason for an entry whose instructions (count > 1) got these reasons."""
    bodies = sorted({r.rsplit(' (', 1)[0] for r in reasons})
    return ' / '.join(bodies) + ' (data flow)'


def flags_text(insns, k, arch):
    ins = insns[k]
    if ins.mn in ('cbz', 'cbnz', 'tbz', 'tbnz'):
        return f'{ins.mn} on {split_ops(ins.ops)[0]}'
    for j in range(k - 1, max(-1, k - 30), -1):
        if 'flags' in insns[j].defs:
            return f'{insns[j].mn} {insns[j].ops}'
    return 'flags'


def main():
    args = sys.argv[1:]

    def opt(name, default):
        return args[args.index(name) + 1] if name in args else default
    builds = opt('--builds', 'aarch64-o3,x86_64-o3').split(',')
    out = opt('--out', 'proposals.txt')
    residue = opt('--residue', None)
    kinds = opt('--kinds', 'branch,select,indexed,vartime,mul').split(',')
    # --recheck: also the entries whose reason came from the analysis ("(data flow)"), to
    # confirm them after a change; a confirmed one is proposed again
    recheck = '--recheck' in args
    allow = ac.load_allow()
    props, left = [], []
    for b in builds:
        arch, level, binary = binary_of(b)
        detail = {}
        ac.builtin_scan(binary, arch, detail=detail)
        todo = [(k, v) for k, v in allow.items() if k[0] == arch and k[1] == level
                and (v[1].startswith('TODO') or (recheck and v[1].endswith('(data flow)')))
                and k[2] in kinds]
        for key, (n, _) in todo:
            _, _, kind, fn, text = key
            hits = detail['occ'].get((kind, fn, text), [])
            reasons = [propose(detail['fns'][fk], i, kind, arch) for fk, i in hits]
            if hits and None not in reasons:
                props.append('\t'.join([arch, level, kind, fn, text, combined(reasons)]))
            else:
                ctx = []
                for fk, i in hits[:2]:
                    f = detail['fns'][fk]
                    ins = ac.decoded(f, arch)
                    note = ('    (one way leads to a panic call: a person must say why no input '
                            'takes it)\n' if kind == 'branch' and ac.leads_to_panic(f, i, arch) else '')
                    ctx.append(note + '\n'.join(f'    {x.addr:x}: {x.mn} {x.ops}' for x in
                                                ins[max(0, i - 25):i + 4]))
                left.append((key, n, len(hits), '\n  ----\n'.join(ctx)))
    with open(out, 'w') as f:
        for p in props:
            f.write(p + '\n')
    print(f'{" ".join(builds)}: proposed {len(props)}; left for a person {len(left)}')
    if residue:
        with open(residue, 'w') as f:
            for key, n, h, ctx in left:
                f.write('=== ' + '\t'.join(key) + f'\t(count {n}, found {h})\n{ctx}\n')
    return 0


if __name__ == '__main__':
    sys.exit(main())
