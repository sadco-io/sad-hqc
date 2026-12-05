#!/usr/bin/env python3
"""Reduce the HQC team's v5.1.0 HQC-5 known-answer file and worked example to the digest
files kept in vectors/ (the originals are 4.4 MB and 0.6 MB).

Usage (run with -I; reads only the two given files, writes the two outputs):

    python3 -I tools/extract-digests.py PQCkemKAT_32.rsp intermediates_values OUTDIR

Outputs:
  OUTDIR/PQCkemKAT_32.rsp.digests: one line per record,
      count seed sha3_256(pk) sk sha3_256(ct) ss      (hex; sk and ss in full)
  OUTDIR/intermediates_values.digests: one line per value of the worked example, in
      file order, "label<TAB>value"; a hexadecimal value longer than 128 characters is
      replaced by "sha3-256:<digest of its bytes>:<number of bytes>". Lines that are not
      "label: value" (titles, section marks) are kept as "#<TAB>line".

Each output starts with comment lines naming the source file and its SHA-256.
"""
import hashlib
import re
import sys


def sha256_file(path):
    with open(path, "rb") as f:
        return hashlib.sha256(f.read()).hexdigest()


def kat(src, out):
    records = []
    cur = {}
    with open(src) as f:
        for line in f:
            line = line.strip()
            if not line or line.startswith("#"):
                continue
            k, _, v = line.partition(" = ")
            if k == "count":
                if cur:
                    records.append(cur)
                cur = {"count": int(v)}
            else:
                cur[k] = v.lower()
    if cur:
        records.append(cur)
    with open(out, "w") as o:
        o.write("# HQC-5 v5.1.0 known answers, reduced by tools/extract-digests.py\n")
        o.write("# source: kats/ref/hqc-5/PQCkemKAT_32.rsp, SHA-256 %s\n" % sha256_file(src))
        o.write("# count seed sha3_256(pk) sk sha3_256(ct) ss\n")
        for r in records:
            pk = bytes.fromhex(r["pk"])
            ct = bytes.fromhex(r["ct"])
            assert len(pk) == 7237 and len(ct) == 14421 and len(r["sk"]) == 64
            o.write(
                "%d %s %s %s %s %s\n"
                % (
                    r["count"],
                    r["seed"],
                    hashlib.sha3_256(pk).hexdigest(),
                    r["sk"],
                    hashlib.sha3_256(ct).hexdigest(),
                    r["ss"],
                )
            )
    return len(records)


HEX = re.compile(r"^[0-9a-fA-F]+$")


def intermediates(src, out):
    n = 0
    with open(src) as f, open(out, "w") as o:
        o.write("# HQC-5 v5.1.0 worked example, reduced by tools/extract-digests.py\n")
        o.write("# source: kats/ref/hqc-5/intermediates_values, SHA-256 %s\n" % sha256_file(src))
        for line in f:
            line = line.rstrip("\n").rstrip()
            if not line.strip():
                continue
            label, sep, value = line.partition(": ")
            value = value.strip()
            if not sep or label.startswith("#") or label.startswith("*"):
                o.write("#\t%s\n" % line.strip())
                continue
            if HEX.match(value) and len(value) > 128:
                b = bytes.fromhex(value)
                value = "sha3-256:%s:%d" % (hashlib.sha3_256(b).hexdigest(), len(b))
            o.write("%s\t%s\n" % (label.strip(), value))
            n += 1
    return n


if __name__ == "__main__":
    rsp, inter, outdir = sys.argv[1], sys.argv[2], sys.argv[3]
    a = kat(rsp, outdir + "/PQCkemKAT_32.rsp.digests")
    b = intermediates(inter, outdir + "/intermediates_values.digests")
    print("records %d, worked-example values %d" % (a, b))
