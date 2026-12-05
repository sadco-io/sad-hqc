#!/usr/bin/env python3
"""Check that every cross-reference in the crate's text resolves (docs/README.md,
"Citations").

Usage, from the crate's root (run with -I; reads files only):

    python3 -I tools/check-citations.py [--self-test]

It reads the Markdown, Rust, Python, TOML, YAML and text files of the tree (not `target/`,
`vectors/`, or the `records/` of `validation/`, which keep a run's files as they were
written), joins comment and string lines so that a citation broken across lines is read
whole, and checks three things:

* a section citation, a file name followed by a quoted title (`README.md, "Status"`,
  `the README's "Known limits"`, `docs/TESTS.md, "Verifying the known answers"`,
  `` (`docs/TIMING.md`, "Method") ``): the file exists and has a heading with exactly that
  title (backticks ignored);
* a path into the tree (`docs/BUILD.md`, `tests/api.rs`, `../docs/DIT.md`, a bare
  `WIPING.md`): the file exists;
* a Markdown link to a file of the tree, with or without `#anchor`: the file exists, and
  the anchor is a heading's GitHub anchor.

`README` and `README.md` without a directory mean the crate's README. A path is taken
relative to the citing file's directory when it starts with `../` or is a bare file name
there, else relative to the root. Where the tree has no `validation/` (the published
package), references into it are not checked.

Exit 0 when everything resolves; 1 with a list of what does not.
"""
import os
import re
import sys

ROOT = os.getcwd()
TEXT_EXT = ('.md', '.rs', '.py', '.toml', '.yml', '.yaml', '.txt')
TEXT_NAMES = ('NOTICE',)
SKIP_DIRS = {'target', '.git', 'vectors'}
# Lines of these files that are not comments are data (the assembly lists): only their
# comment lines are read.
COMMENTS_ONLY = ('tools/asm-allow.txt', 'tools/asm-reasons.txt')
SELF = 'tools/check-citations.py'

FILE_RE = r'(?:\.\./)*(?:[A-Za-z0-9_.-]+/)*[A-Za-z0-9_-]+\.md|README'
SECTION_RE = re.compile(
    r'(?P<file>' + FILE_RE + r')`?(?:\'s)?(?:,\s*|\s*\(\s*|\s+)"(?P<title>[^"\n]{2,90}?)"')
PATH_RE = re.compile(
    r'(?<![\w/.:-])(?P<path>(?:\.\./)*(?:(?:docs|src|tests|tools|examples|vectors|validation|'
    r'\.github|crates)/[\w./-]*[\w-]\.(?:md|rs|py|txt|toml|yml|sh|digests)'
    r'|[A-Z][A-Z0-9-]*\.md))(?![\w-])')
LINK_RE = re.compile(r'\]\((?P<target>[^)\s]+)\)')


def heading_titles(path, cache={}):
    if path not in cache:
        titles, fence = [], False
        with open(path, encoding='utf-8') as f:
            for line in f:
                if line.lstrip().startswith('```'):
                    fence = not fence
                    continue
                m = None if fence else re.match(r'#{1,6}\s+(.*?)\s*#*\s*$', line)
                if m:
                    titles.append(m.group(1))
        cache[path] = titles
    return cache[path]


def plain(title):
    return title.replace('`', '').strip()


def anchors(path):
    out, seen = set(), {}
    for t in heading_titles(path):
        a = re.sub(r'[^\w\- ]', '', plain(t).lower()).replace(' ', '-')
        n = seen.get(a, 0)
        seen[a] = n + 1
        out.add(a if n == 0 else f'{a}-{n}')
    return out


def text_of(rel):
    """The file's text with comment leaders removed and continued lines joined, and for each
    character offset of the result its line number."""
    out, lines = [], []
    ext = os.path.splitext(rel)[1]
    with open(os.path.join(ROOT, rel), encoding='utf-8', errors='replace') as f:
        for no, line in enumerate(f, 1):
            s = line.rstrip('\n')
            if rel in COMMENTS_ONLY and not s.startswith('#'):
                continue
            if ext == '.rs':
                s = re.sub(r'^\s*(//[!/]?|\*)\s?', '', s)
                s = s.replace('\\"', '"')
                s = re.sub(r'\\\s*$', '', s)
            elif ext in ('.py', '.toml', '.yml', '.yaml', '.txt') or rel in TEXT_NAMES:
                s = re.sub(r'^\s*#+\s?', '', s)
            s = s.strip()
            out.append(s)
            lines.extend([no] * (len(s) + 1))
    return ' '.join(out), lines


def resolve(rel_from, name):
    """-> path relative to ROOT, or None when it is not checked."""
    if name in ('README', 'README.md'):
        return 'README.md'
    here = os.path.dirname(rel_from)
    if name.startswith('../'):
        p = os.path.normpath(os.path.join(here, name))
    elif '/' not in name and here and os.path.exists(os.path.join(ROOT, here, name)):
        p = os.path.join(here, name)
    elif '/' not in name and not os.path.exists(os.path.join(ROOT, name)) and \
            os.path.exists(os.path.join(ROOT, 'docs', name)):
        p = os.path.join('docs', name)
    else:
        p = name
    if p.startswith('validation/') and not os.path.isdir(os.path.join(ROOT, 'validation')):
        return None
    return p


def files():
    for dp, dns, fns in os.walk(ROOT):
        rel_dir = os.path.relpath(dp, ROOT)
        dns[:] = sorted(d for d in dns if d not in SKIP_DIRS and not (
            rel_dir.startswith('validation') and d == 'records'))
        for fn in sorted(fns):
            rel = os.path.normpath(os.path.join(rel_dir, fn))
            # This file's own examples are not citations.
            if (fn.endswith(TEXT_EXT) or fn in TEXT_NAMES) and rel != SELF:
                yield rel


def check_file(rel):
    problems = []
    text, lines = text_of(rel)

    def at(i):
        return f'{rel}:{lines[min(i, len(lines) - 1)] if lines else 1}'
    for m in SECTION_RE.finditer(text):
        p = resolve(rel, m.group('file'))
        if p is None:
            continue
        full = os.path.join(ROOT, p)
        if not os.path.isfile(full):
            problems.append(f'{at(m.start())}: {m.group(0)!r}: no file {p}')
        elif plain(m.group('title')) not in {plain(t) for t in heading_titles(full)}:
            problems.append(f'{at(m.start())}: {m.group(0)!r}: {p} has no heading '
                            f'"{m.group("title")}"')
    for m in PATH_RE.finditer(text):
        p = resolve(rel, m.group('path'))
        if p is not None and not os.path.exists(os.path.join(ROOT, p)):
            problems.append(f'{at(m.start())}: {m.group("path")}: no such file in the tree')
    if rel.endswith('.md'):
        for m in LINK_RE.finditer(text):
            t = m.group('target')
            if re.match(r'[a-z]+:', t):
                continue
            path, _, anchor = t.partition('#')
            target = os.path.normpath(os.path.join(os.path.dirname(rel), path)) if path else rel
            if target.startswith('validation') and not os.path.isdir(os.path.join(ROOT, 'validation')):
                continue
            full = os.path.join(ROOT, target)
            if not os.path.exists(full):
                problems.append(f'{at(m.start())}: link {t}: no such file')
            elif anchor and (not full.endswith('.md') or anchor not in anchors(full)):
                problems.append(f'{at(m.start())}: link {t}: no heading with that anchor')
    return problems


def self_test():
    ok = True

    def report(cond, what):
        nonlocal ok
        ok &= bool(cond)
        print(('ok   ' if cond else 'FAIL ') + what)
    s = 'see README.md, "Status" and the README\'s "Known limits" and (`docs/TIMING.md`, "Method")'
    found = [(m.group('file'), m.group('title')) for m in SECTION_RE.finditer(s)]
    report(found == [('README.md', 'Status'), ('README', 'Known limits'),
                     ('docs/TIMING.md', 'Method')], f'section citations are found: {found}')
    s = 'docs/BUILD.md, tests/api.rs, ../docs/DIT.md, WIPING.md, crates/x/y.py and kats/a/b.rsp'
    found = [m.group('path') for m in PATH_RE.finditer(s)]
    report(found == ['docs/BUILD.md', 'tests/api.rs', '../docs/DIT.md', 'WIPING.md',
                     'crates/x/y.py'], f'paths are found: {found}')
    report(re.sub(r'[^\w\- ]', '', 'Warnings: what the caller must do'.lower()).replace(' ', '-')
           == 'warnings-what-the-caller-must-do', 'anchors follow GitHub\'s form')
    return 0 if ok else 1


def main():
    if '--self-test' in sys.argv[1:]:
        return self_test()
    if not os.path.isfile(os.path.join(ROOT, 'Cargo.toml')) or \
            not os.path.isfile(os.path.join(ROOT, 'README.md')):
        raise SystemExit('run from the crate\'s root')
    problems, n = [], 0
    for rel in files():
        n += 1
        problems += check_file(rel)
    for p in problems:
        print(p)
    print(f'{n} files read; {len(problems)} unresolved citations')
    return 1 if problems else 0


if __name__ == '__main__':
    sys.exit(main())
