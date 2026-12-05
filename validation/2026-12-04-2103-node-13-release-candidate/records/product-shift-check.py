"""Independent check of review 3's K-1: is node-13's product difference a shift of the whole
distribution? Two estimators, neither the reviewer's code:

 A. de-attenuate the record's own statistic: D(T) = mean_fixed - mean_random below T reads
    a(T) * d for a pure shift d, a(T) = 1 - f(T) (T - m(T)) / F(T). Per process, a(T) from
    that process's pooled counts and means; d = D / a; mean and se over processes.
 B. counts with a POOLED density: F_random(T) - F_fixed(T) per process, divided by the
    median over processes of the density at T (so one noisy density cannot dominate).
Usage: python3 -I k1check.py RESULTS_DIR SUBSTRING...
"""
import glob, json, math, os, sys, statistics as st

root = sys.argv[1]; wanted = sys.argv[2:]
units = {}
for p in sorted(glob.glob(os.path.join(root, 'timing', 'core*', 'round*', '*', 'timing.jsonl'))):
    u = os.path.basename(os.path.dirname(p))
    if wanted and not any(w in u for w in wanted):
        continue
    for line in open(p):
        if line.strip():
            units.setdefault(u, []).append(json.loads(line))

def ms(v):
    m = sum(v) / len(v); return m, math.sqrt(sum((x - m) ** 2 for x in v) / (len(v) - 1) / len(v))

for u in sorted(units):
    recs = units[u]
    A = {}; gaps = {}; dens = {}
    for d in recs:
        cs = d['crops']; nf, nr = cs[0]['n_fixed'], cs[0]['n_random']; N = nf + nr
        for i, c in enumerate(cs):
            T = c['threshold_ns']
            if T is None or i == 0 or i + 1 >= len(cs):
                continue
            hi, lo = cs[i - 1], cs[i + 1]
            if hi['threshold_ns'] is None:
                continue
            f = ((hi['n_fixed'] + hi['n_random']) - (lo['n_fixed'] + lo['n_random'])) / N / (hi['threshold_ns'] - lo['threshold_ns'])
            if f <= 0:
                continue
            n_below = c["n_fixed"] + c["n_random"]; F = n_below / N
            if c["n_fixed"] == 0 or c["n_random"] == 0:
                continue
            m = (c['mean_fixed_ns'] * c['n_fixed'] + c['mean_random_ns'] * c['n_random']) / n_below
            a = 1 - f * (T - m) / F
            p = c['percentile']
            if a > 0.05:
                A.setdefault(p, []).append((c['mean_fixed_ns'] - c['mean_random_ns']) / a)
            gaps.setdefault(p, []).append(c['n_random'] / nr - c['n_fixed'] / nf)
            dens.setdefault(p, []).append(f)
    print(f'{u}: {len(recs)} processes')
    for p in sorted(A, reverse=True):
        am, ase = ms(A[p]); gm, gse = ms(gaps[p]); fd = st.median(dens[p])
        print(f'   p{p:<6g} A: {am:+8.1f} +- {ase:5.1f} ns    B: {gm / fd:+8.1f} +- {gse / fd:5.1f} ns')
