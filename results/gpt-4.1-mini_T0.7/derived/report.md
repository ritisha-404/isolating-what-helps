# Results (test split)

500 functions (250 vulnerable/patched pairs), conditions A, B, C, D, Bp, Cs, majority vote over all runs. Invalid-answer policy: `negative`. CIs: 2000 pair-clustered bootstrap resamples.

## Coverage of the added information

```
{
  "samples": 500,
  "fetch_status": {
    "ok": 398,
    "version-mismatch": 4,
    "no-file": 66,
    "no-commit": 32
  },
  "context_status": {
    "ok": 335,
    "empty": 63,
    "no-source": 102
  },
  "with_context": 335,
  "with_findings": 234,
  "with_findings_vulnerable": 118,
  "with_findings_patched": 116,
  "analysis_scope": {
    "function": 275,
    "file": 225
  },
  "mean_context_tokens": 408.1,
  "tools": {
    "cppcheck": "Cppcheck 2.13.0",
    "flawfinder": "2.0.20",
    "semgrep": "1.184.0"
  },
  "context_backend": "tree-sitter"
}
```

## Classification

| condition | accuracy | precision | recall | f1 | mcc | fpr | fnr | auc_confidence |
|---|---|---|---|---|---|---|---|---|
| A code only | 0.530 | 0.534 | 0.468 | 0.499 | 0.060 | 0.408 | 0.532 | 0.466 |
| B +context | 0.534 | 0.549 | 0.380 | 0.449 | 0.071 | 0.312 | 0.620 | 0.499 |
| C +evidence | 0.524 | 0.544 | 0.296 | 0.383 | 0.054 | 0.248 | 0.704 | 0.520 |
| D +both | 0.514 | 0.528 | 0.264 | 0.352 | 0.032 | 0.236 | 0.736 | 0.500 |
| Bp placebo ctx | 0.532 | 0.556 | 0.320 | 0.406 | 0.071 | 0.256 | 0.680 | 0.512 |
| Cs shuffled ev. | 0.526 | 0.558 | 0.252 | 0.347 | 0.062 | 0.200 | 0.748 | 0.500 |

95% CIs (pair bootstrap):

| condition | accuracy_ci_low | accuracy_ci_high | f1_ci_low | f1_ci_high | mcc_ci_low | mcc_ci_high |
|---|---|---|---|---|---|---|
| A code only | 0.502 | 0.556 | 0.456 | 0.540 | 0.004 | 0.113 |
| B +context | 0.512 | 0.556 | 0.400 | 0.492 | 0.025 | 0.118 |
| C +evidence | 0.502 | 0.546 | 0.329 | 0.432 | 0.005 | 0.102 |
| D +both | 0.490 | 0.540 | 0.298 | 0.404 | -0.025 | 0.091 |
| Bp placebo ctx | 0.510 | 0.556 | 0.352 | 0.456 | 0.022 | 0.123 |
| Cs shuffled ev. | 0.500 | 0.550 | 0.286 | 0.399 | 0.000 | 0.120 |

## Pair-wise (PrimeVul) metrics

P-C: both versions right. P-V: both called vulnerable. P-B: both called benign. P-R: reversed.

| condition | P-C | P-V | P-B | P-R |
|---|---|---|---|---|
| A code only | 0.128 | 0.340 | 0.464 | 0.068 |
| B +context | 0.104 | 0.276 | 0.584 | 0.036 |
| C +evidence | 0.088 | 0.208 | 0.664 | 0.040 |
| D +both | 0.096 | 0.168 | 0.668 | 0.068 |
| Bp placebo ctx | 0.104 | 0.216 | 0.640 | 0.040 |
| Cs shuffled ev. | 0.108 | 0.144 | 0.692 | 0.056 |

## Statistical tests (accuracy on majority predictions)

McNemar exact test; Holm correction within each family of comparisons. `acc_diff` = treatment minus reference, with 95% pair-bootstrap CI.

**main**

| comparison | acc_diff | ci_low | ci_high | treatment_only_correct | reference_only_correct | p_mcnemar | p_mcnemar_holm | pc_diff | p_mcnemar_pair_correct_holm |
|---|---|---|---|---|---|---|---|---|---|
| B vs A | 0.0040 | -0.0260 | 0.0340 | 40.0000 | 38.0000 | 0.9099 | 1.0000 | -0.0240 | 1.0000 |
| C vs A | -0.0060 | -0.0380 | 0.0260 | 53.0000 | 56.0000 | 0.8482 | 1.0000 | -0.0400 | 0.7165 |
| D vs A | -0.0160 | -0.0500 | 0.0180 | 56.0000 | 64.0000 | 0.5230 | 1.0000 | -0.0320 | 1.0000 |
| D vs B | -0.0200 | -0.0500 | 0.0140 | 44.0000 | 54.0000 | 0.3634 | 1.0000 | -0.0080 | 1.0000 |
| D vs C | -0.0100 | -0.0380 | 0.0200 | 26.0000 | 31.0000 | 0.5966 | 1.0000 | 0.0080 | 1.0000 |

**controls**

| comparison | acc_diff | ci_low | ci_high | treatment_only_correct | reference_only_correct | p_mcnemar | p_mcnemar_holm | pc_diff | p_mcnemar_pair_correct_holm |
|---|---|---|---|---|---|---|---|---|---|
| B vs Bp | 0.0020 | -0.0200 | 0.0240 | 23.0000 | 22.0000 | 1.0000 | 1.0000 | 0.0000 | 1.0000 |
| C vs Cs | -0.0020 | -0.0260 | 0.0220 | 27.0000 | 28.0000 | 1.0000 | 1.0000 | -0.0200 | 0.7186 |

**Interaction (complementarity, RQ4)**

- (D − C) − (B − A) = -0.0140 [-0.0540, +0.0320], bootstrap p = 0.5650. (D - C) - (B - A) in accuracy: > 0 means context helps more when evidence is present (synergy); < 0 means the two overlap (redundancy).
- D − best single source = -0.0200 [-0.0520, +0.0100]

## Static analysers alone (same functions)

|  | accuracy | precision | recall | f1 | mcc | P-C | P-V | P-B |
|---|---|---|---|---|---|---|---|---|
| cppcheck (any finding) | 0.496 | 0.495 | 0.372 | 0.425 | -0.008 | 0.016 | 0.356 | 0.604 |
| flawfinder (any finding) | 0.506 | 0.514 | 0.216 | 0.304 | 0.015 | 0.012 | 0.204 | 0.784 |
| union (any finding) | 0.504 | 0.504 | 0.472 | 0.488 | 0.008 | 0.024 | 0.448 | 0.512 |
| union (medium+ severity) | 0.506 | 0.515 | 0.212 | 0.300 | 0.015 | 0.012 | 0.200 | 0.788 |
| majority of tools | 0.498 | 0.492 | 0.116 | 0.188 | -0.006 | 0.004 | 0.112 | 0.876 |

## CWE identification and line localisation

Shares are over all vulnerable functions with a known CWE / with deleted-or-modified fix lines; a missed detection counts as a miss. `_detected` columns are conditional on detection.

| condition | cwe_n | cwe_exact | cwe_family | cwe_exact_detected | lines_n | hit_top1 | hit_top3 | hit_any | line_recall | mean_distance_when_predicted |
|---|---|---|---|---|---|---|---|---|---|---|
| A code only | 250.000 | 0.072 | 0.200 | 0.154 | 155.000 | 0.142 | 0.200 | 0.219 | 0.164 | 16.735 |
| B +context | 250.000 | 0.072 | 0.172 | 0.189 | 155.000 | 0.116 | 0.168 | 0.200 | 0.152 | 15.761 |
| C +evidence | 250.000 | 0.040 | 0.120 | 0.135 | 155.000 | 0.084 | 0.142 | 0.155 | 0.126 | 12.328 |
| D +both | 250.000 | 0.032 | 0.100 | 0.121 | 155.000 | 0.077 | 0.116 | 0.129 | 0.101 | 16.553 |
| Bp placebo ctx | 250.000 | 0.044 | 0.108 | 0.138 | 155.000 | 0.103 | 0.168 | 0.174 | 0.135 | 19.306 |
| Cs shuffled ev. | 250.000 | 0.032 | 0.108 | 0.127 | 155.000 | 0.090 | 0.142 | 0.142 | 0.103 | 12.571 |

## Reliability and efficiency

| condition | consistency_label | consistency_cwe | consistency_lines | acc_run_mean | acc_run_sd | invalid_rate | api_error_rate |
|---|---|---|---|---|---|---|---|
| A code only | 1.000 | 1.000 | 1.000 | 0.530 | 0.000 | 0.000 | 0.000 |
| B +context | 1.000 | 1.000 | 1.000 | 0.534 | 0.000 | 0.000 | 0.000 |
| C +evidence | 1.000 | 1.000 | 1.000 | 0.524 | 0.000 | 0.000 | 0.000 |
| D +both | 1.000 | 1.000 | 1.000 | 0.514 | 0.000 | 0.000 | 0.000 |
| Bp placebo ctx | 1.000 | 1.000 | 1.000 | 0.532 | 0.000 | 0.000 | 0.000 |
| Cs shuffled ev. | 1.000 | 1.000 | 1.000 | 0.526 | 0.000 | 0.000 | 0.000 |

| condition | input_tokens_mean | output_tokens_mean | context_tokens_mean | evidence_items_mean | latency_s_mean | cost_usd_total | context_shrunk_rate |
|---|---|---|---|---|---|---|---|
| A code only | 1202.14 | 80.87 | 0.00 | 0.00 | 1.63 | 0.31 | 0.00 |
| B +context | 1732.85 | 81.22 | 408.13 | 0.00 | 1.72 | 0.41 | 0.00 |
| C +evidence | 1310.63 | 78.43 | 0.00 | 1.26 | 1.91 | 0.32 | 0.00 |
| D +both | 1841.34 | 78.95 | 408.13 | 1.26 | 1.75 | 0.43 | 0.00 |
| Bp placebo ctx | 1679.35 | 78.90 | 376.22 | 0.00 | 1.70 | 0.40 | 0.00 |
| Cs shuffled ev. | 1310.74 | 78.68 | 0.00 | 1.26 | 1.91 | 0.33 | 0.00 |

## Subgroups

See `subgroups.csv` (has_context, has_findings, CWE family).

Accuracy by whether the analysers reported anything for the function:

| has_findings | A | B | Bp | C | Cs | D |
|---|---|---|---|---|---|---|
| False | 0.541 | 0.541 | 0.541 | 0.523 | 0.526 | 0.515 |
| True | 0.517 | 0.526 | 0.521 | 0.526 | 0.526 | 0.513 |

## Figures

![classification.png](figures/classification.png)
![confusion_matrices.png](figures/confusion_matrices.png)
![consistency.png](figures/consistency.png)
![cwe_and_lines.png](figures/cwe_and_lines.png)
![cwe_family_pair_correct.png](figures/cwe_family_pair_correct.png)
![llm_vs_static_analysis.png](figures/llm_vs_static_analysis.png)
![roc.png](figures/roc.png)
![tokens_vs_f1.png](figures/tokens_vs_f1.png)
