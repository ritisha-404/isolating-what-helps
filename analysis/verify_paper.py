#!/usr/bin/env python3
"""Recomputes the paper's main numbers from the stored responses and compares them with the paper.

    python analysis/verify_paper.py

Uses only the files in results/. GPT numbers come from the raw responses; the qwen numbers come from the
per-function majority votes. Nothing is sent to any model.
"""
import csv
import json
import os
import sys
from collections import Counter, defaultdict

import numpy as np

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
sys.path.insert(0, ROOT)
from vulnctx.stats import ClusterBootstrap, holm, mcnemar_exact  # noqa: E402

RES = os.path.join(ROOT, "results")
CONDS = ["A", "B", "C", "D", "Bp", "Cs"]
MAIN = [("B", "A"), ("C", "A"), ("D", "A"), ("D", "B"), ("D", "C")]
CTRL = [("B", "Bp"), ("C", "Cs")]
MODELS = ["qwen2.5-coder-7b_T0.7", "gpt-4.1-mini_T0.7", "gpt-4.1-mini_T0", "gpt-4.1_T0"]
# printed in the paper
PC = {MODELS[0]: [10.0, 8.4, 2.4, 3.2, 4.4, 8.4], MODELS[1]: [12.8, 10.4, 8.8, 9.6, 10.4, 10.8],
      MODELS[2]: [11.2, 8.8, 10.8, 7.6, 9.2, 10.8], MODELS[3]: [8.0, 10.0, 14.4, 11.2, 9.2, 11.2]}
NET = {MODELS[0]: [2.0, -2.4, 2.0, 2.0, -4.8, 2.8], MODELS[1]: [6.0, 6.8, 4.8, 2.8, 6.4, 5.2],
       MODELS[2]: [6.4, 5.2, 8.8, 3.2, 4.8, 5.6], MODELS[3]: [3.2, 5.2, 11.2, 6.4, 4.4, 5.6]}
PC_P = {MODELS[0]: [1.00, .003, .018, .07, 1.00, .013, .003], MODELS[1]: [1.00, .72, 1.00, 1.00, 1.00, 1.00, .72],
        MODELS[2]: [.94, 1.00, .94, 1.00, .94, 1.00, 1.00], MODELS[3]: [.86, .035, .86, .86, .86, .81, .30]}
ACC = {MODELS[0]: [(-2.2, -6.0, 1.4), (0.0, -2.8, 2.8), (0.0, -3.0, 2.8), (2.2, -1.0, 5.2), (0.0, -1.0, 1.2), (1.2, -1.2, 3.4), (-.4, -2.6, 2.0)],
       MODELS[1]: [(.4, -2.6, 3.4), (-.6, -3.8, 2.6), (-1.6, -5.0, 1.8), (-2.0, -5.0, 1.4), (-1.0, -3.8, 2.0), (.2, -2.0, 2.4), (-.2, -2.6, 2.2)],
       MODELS[2]: [(-.6, -3.0, 2.2), (1.2, -1.4, 4.0), (-1.6, -4.6, 1.4), (-1.0, -3.6, 1.6), (-2.8, -5.4, -.2), (.2, -2.0, 2.6), (1.6, -.8, 3.8)],
       MODELS[3]: [(1.0, -1.4, 3.6), (4.0, 1.2, 6.8), (1.6, -1.4, 4.4), (.6, -2.4, 3.6), (-2.4, -5.4, .6), (.4, -2.0, 3.0), (2.8, .6, 5.2)]}
CHANGED = {MODELS[1]: 14, MODELS[2]: 18, MODELS[3]: 22}
bad = 0


def jl(*p):
    with open(os.path.join(RES, *p), encoding="utf8") as f:
        return [json.loads(x) for x in f if x.strip()]


def check(what, got, paper, tol=0.0501):
    global bad
    ok = abs(got - paper) <= tol
    bad += not ok
    if not ok:
        print(f"  MISMATCH {what}: computed {got:.4f}, paper {paper}")


man = {m["id"]: m for m in jl("inputs", "manifest.jsonl")}
prep = {r["id"]: r for r in jl("inputs", "prepared.jsonl")}
ids = sorted(man)
pos = {i: k for k, i in enumerate(ids)}
y = np.array([man[i]["label"] for i in ids])
pairs = defaultdict(dict)
for i in ids:
    pairs[man[i]["pair_id"]][man[i]["version"]] = pos[i]
V, Q = np.array([p["vuln"] for p in pairs.values()]), np.array([p["patched"] for p in pairs.values()])
boot = ClusterBootstrap([man[i]["pair_id"] for i in ids], n_boot=2000, seed=7)

print("Sample and inputs")
ctx = [prep[i]["context"]["tokens"] for i in ids if prep[i]["context_text"].strip()]
found = [f for i in ids for f in prep[i]["findings"]]
rule = [f for f in found if f["rule"] == "returnImplicitInt"]
both = [(prep[ids[v]]["findings"], prep[ids[p]]["findings"]) for v, p in zip(V, Q)]
both = [(a, b) for a, b in both if a and b]
key = lambda fs: sorted((f["tool"], f["rule"], f["severity"], f["message"]) for f in fs)
for what, got, paper in [
        ("pairs", len(pairs), 250), ("functions with context", len(ctx), 335), ("mean context tokens", np.mean(ctx), 609),
        ("functions with findings", sum(bool(prep[i]["findings"]) for i in ids), 234), ("findings", len(found), 628),
        ("Cppcheck findings", sum(f["tool"] == "cppcheck" for f in found), 378), ("omitted return type findings", len(rule), 119),
        ("whole-file analysis", sum(prep[i]["sa_status"]["scope"] == "file" for i in ids), 225),
        ("pairs with findings on both versions", len(both), 112), ("of those, same findings", sum(key(a) == key(b) for a, b in both), 95)]:
    print(f"  {what}: {got:.0f}")
    check(what, got, paper, 0.5)

for m in MODELS:
    if m.startswith("qwen"):
        with open(os.path.join(RES, m, "derived", "predictions_majority.csv"), encoding="utf8") as f:
            ans = {(r["sample_id"], r["condition"]): r["pred"] == "True" for r in csv.DictReader(f)}
    else:
        raw = {(r["sample_id"], r["condition"]): r for r in jl(m, "raw_outputs.jsonl")}
        assert len(raw) == 3000 and not any(r["error"] for r in raw.values())
        ans = {k: bool(r["pred_label"]) for k, r in raw.items()}
    P = {c: np.array([ans[i, c] for i in ids]) for c in CONDS}
    pc = {c: P[c][V] & ~P[c][Q] for c in CONDS}
    pr = {c: ~P[c][V] & P[c][Q] for c in CONDS}
    print(f"\n{m}\n  cond   acc  recall   FPR   P-C   P-R   net")
    for k, c in enumerate(CONDS):
        a, n = 100 * pc[c].mean(), 100 * (pc[c].mean() - pr[c].mean())
        print(f"  {c:4}{100 * (P[c] == y).mean():6.1f}{100 * P[c][V].mean():8.1f}{100 * P[c][Q].mean():6.1f}{a:6.1f}{100 * pr[c].mean():6.1f}{n:6.1f}")
        check(f"P-C {c}", a, PC[m][k]); check(f"net {c}", n, NET[m][k])
    k = 0
    for fam in (MAIN, CTRL):
        ps = holm([mcnemar_exact(pc[a], pc[b])["p"] for a, b in fam])
        for (a, b), p in zip(fam, ps):
            est, lo, hi, _ = boot.ci(lambda ix: np.mean((P[a] == y)[ix]) - np.mean((P[b] == y)[ix]))
            print(f"  {a} vs {b}: accuracy {100 * est:+.1f} [{100 * lo:.1f}, {100 * hi:.1f}]; "
                  f"pair-correct {100 * (pc[a].mean() - pc[b].mean()):+.1f}, Holm p = {p:.3f}")
            for got, paper in zip((est, lo, hi), ACC[m][k]):
                check(f"accuracy {a} vs {b}", 100 * got, paper)
            check(f"Holm p {a} vs {b}", p, PC_P[m][k], 0.0051)
            k += 1
    if m.startswith("qwen"):
        t = mcnemar_exact(pc["Bp"], pc["A"])["p"]
        print(f"  unplanned, Bp vs A: pair-correct {100 * (pc['Bp'].mean() - pc['A'].mean()):+.1f}, p = {t:.4f} uncorrected")
        check("Bp vs A", t, 0.007, 0.0005)
    else:
        same = [(i, a, b) for a, b in CTRL for i in ids if raw[i, a]["prompt_hash"] == raw[i, b]["prompt_hash"]]
        ch = sum(ans[i, a] != ans[i, b] for i, a, b in same)
        print(f"  identical prompts: {len(same)}, answer changed in {ch} ({100 * ch / len(same):.1f}%)")
        check("identical prompts", len(same), 431, 0); check("changed answers", ch, CHANGED[m], 0)
    if m == "gpt-4.1_T0":
        second = np.array([ans[i, "Cs"] if raw[i, "C"]["prompt_hash"] == raw[i, "Cs"]["prompt_hash"] else ans[i, "C"] for i in ids])
        s = 100 * (second[V] & ~second[Q]).mean()
        print(f"  post hoc, C with the second answers where no findings exist: pair-correct {s:.1f}")
        check("second answers", s, 14.8)

print("\nAll numbers checked here match the paper." if not bad else f"\n{bad} MISMATCHES")
sys.exit(bool(bad))
