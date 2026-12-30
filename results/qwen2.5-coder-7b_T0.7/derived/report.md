# Results (test split)

500 functions (250 vulnerable/patched pairs), conditions A, B, C, D, Bp, Cs, majority vote over runs. Invalid-answer policy: `negative`. CIs: 2000 pair-clustered bootstrap resamples.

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
| A code only | 0.510 | 0.526 | 0.200 | 0.290 | 0.025 | 0.180 | 0.800 | 0.504 |
| B +context | 0.488 | 0.476 | 0.236 | 0.316 | -0.028 | 0.260 | 0.764 | 0.475 |
| C +evidence | 0.510 | 0.523 | 0.224 | 0.314 | 0.024 | 0.204 | 0.776 | 0.511 |
| D +both | 0.510 | 0.523 | 0.232 | 0.321 | 0.024 | 0.212 | 0.768 | 0.507 |
| Bp placebo ctx | 0.476 | 0.412 | 0.112 | 0.176 | -0.070 | 0.160 | 0.888 | 0.485 |
| Cs shuffled ev. | 0.514 | 0.561 | 0.128 | 0.208 | 0.044 | 0.100 | 0.872 | 0.518 |

95% CIs (pair bootstrap):

| condition | accuracy_ci_low | accuracy_ci_high | f1_ci_low | f1_ci_high | mcc_ci_low | mcc_ci_high |
|---|---|---|---|---|---|---|
| A code only | 0.484 | 0.536 | 0.232 | 0.343 | -0.041 | 0.093 |
| B +context | 0.460 | 0.516 | 0.260 | 0.368 | -0.091 | 0.037 |
| C +evidence | 0.500 | 0.522 | 0.259 | 0.364 | 0.000 | 0.052 |
| D +both | 0.498 | 0.524 | 0.267 | 0.370 | -0.005 | 0.057 |
| Bp placebo ctx | 0.454 | 0.500 | 0.123 | 0.229 | -0.134 | 0.000 |
| Cs shuffled ev. | 0.490 | 0.536 | 0.147 | 0.269 | -0.031 | 0.116 |

## Pair-wise (PrimeVul) metrics

P-C: both versions right. P-V: both called vulnerable. P-B: both called benign. P-R: reversed.

| condition | P-C | P-V | P-B | P-R |
|---|---|---|---|---|
| A code only | 0.100 | 0.100 | 0.720 | 0.080 |
| B +context | 0.084 | 0.152 | 0.656 | 0.108 |
| C +evidence | 0.024 | 0.200 | 0.772 | 0.004 |
| D +both | 0.032 | 0.200 | 0.756 | 0.012 |
| Bp placebo ctx | 0.044 | 0.068 | 0.796 | 0.092 |
| Cs shuffled ev. | 0.084 | 0.044 | 0.816 | 0.056 |

## Statistical tests (accuracy on majority predictions)

McNemar exact test; Holm correction within each family of comparisons. `acc_diff` = treatment minus reference, with 95% pair-bootstrap CI.

**main**

| comparison | acc_diff | ci_low | ci_high | treatment_only_correct | reference_only_correct | p_mcnemar | p_mcnemar_holm | pc_diff | p_mcnemar_pair_correct_holm |
|---|---|---|---|---|---|---|---|---|---|
| B vs A | -0.0220 | -0.0600 | 0.0140 | 46.0000 | 57.0000 | 0.3245 | 1.0000 | -0.0160 | 1.0000 |
| C vs A | 0.0000 | -0.0280 | 0.0280 | 70.0000 | 70.0000 | 1.0000 | 1.0000 | -0.0760 | 0.0027 |
| D vs A | 0.0000 | -0.0300 | 0.0280 | 70.0000 | 70.0000 | 1.0000 | 1.0000 | -0.0680 | 0.0182 |
| D vs B | 0.0220 | -0.0100 | 0.0520 | 80.0000 | 69.0000 | 0.4127 | 1.0000 | -0.0520 | 0.0724 |
| D vs C | 0.0000 | -0.0100 | 0.0120 | 4.0000 | 4.0000 | 1.0000 | 1.0000 | 0.0080 | 1.0000 |

**controls**

| comparison | acc_diff | ci_low | ci_high | treatment_only_correct | reference_only_correct | p_mcnemar | p_mcnemar_holm | pc_diff | p_mcnemar_pair_correct_holm |
|---|---|---|---|---|---|---|---|---|---|
| B vs Bp | 0.0120 | -0.0120 | 0.0340 | 40.0000 | 34.0000 | 0.5614 | 1.0000 | 0.0400 | 0.0129 |
| C vs Cs | -0.0040 | -0.0261 | 0.0200 | 45.0000 | 47.0000 | 0.9170 | 1.0000 | -0.0600 | 0.0030 |

**Interaction (complementarity, RQ4)**

- (D − C) − (B − A) = +0.0220 [-0.0160, +0.0600], bootstrap p = 0.3000. (D - C) - (B - A) in accuracy: > 0 means context helps more when evidence is present (synergy); < 0 means the two overlap (redundancy).
- D − best single source = +0.0000 [-0.0120, +0.0120]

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
| A code only | 250.000 | 0.024 | 0.076 | 0.120 | 155.000 | 0.045 | 0.084 | 0.090 | 0.063 | 8.121 |
| B +context | 250.000 | 0.020 | 0.084 | 0.085 | 155.000 | 0.052 | 0.052 | 0.090 | 0.061 | 7.500 |
| C +evidence | 250.000 | 0.012 | 0.072 | 0.054 | 155.000 | 0.065 | 0.071 | 0.071 | 0.055 | 19.238 |
| D +both | 250.000 | 0.012 | 0.076 | 0.052 | 155.000 | 0.084 | 0.090 | 0.090 | 0.068 | 20.644 |
| Bp placebo ctx | 250.000 | 0.004 | 0.036 | 0.036 | 155.000 | 0.019 | 0.026 | 0.045 | 0.027 | 4.800 |
| Cs shuffled ev. | 250.000 | 0.012 | 0.052 | 0.094 | 155.000 | 0.000 | 0.000 | 0.000 | 0.000 | 53.762 |

## Reliability and efficiency

| condition | consistency_label | consistency_cwe | consistency_lines | acc_run_mean | acc_run_sd | invalid_rate | api_error_rate |
|---|---|---|---|---|---|---|---|
| A code only | 0.776 | 0.654 | 0.652 | 0.511 | 0.012 | 0.002 | 0.000 |
| B +context | 0.694 | 0.550 | 0.548 | 0.489 | 0.006 | 0.002 | 0.000 |
| C +evidence | 0.984 | 0.958 | 0.938 | 0.510 | 0.002 | 0.000 | 0.000 |
| D +both | 0.978 | 0.950 | 0.928 | 0.508 | 0.002 | 0.000 | 0.000 |
| Bp placebo ctx | 0.804 | 0.744 | 0.746 | 0.489 | 0.015 | 0.001 | 0.000 |
| Cs shuffled ev. | 0.956 | 0.946 | 0.922 | 0.515 | 0.003 | 0.001 | 0.000 |

| condition | input_tokens_mean | output_tokens_mean | context_tokens_mean | evidence_items_mean | latency_s_mean | cost_usd_total | context_shrunk_rate |
|---|---|---|---|---|---|---|---|
| A code only | 1322.26 | 63.57 | 0.00 | 0.00 | 2.93 | 0.00 | 0.00 |
| B +context | 1854.77 | 66.12 | 408.13 | 0.00 | 3.51 | 0.00 | 0.00 |
| C +evidence | 1436.22 | 57.61 | 0.00 | 1.26 | 2.76 | 0.00 | 0.00 |
| D +both | 1968.73 | 59.89 | 408.13 | 1.26 | 3.32 | 0.00 | 0.00 |
| Bp placebo ctx | 1800.49 | 58.37 | 376.22 | 0.00 | 2.54 | 0.00 | 0.00 |
| Cs shuffled ev. | 1435.73 | 55.55 | 0.00 | 1.26 | 2.17 | 0.00 | 0.00 |

## Subgroups

See `subgroups.csv` (has_context, has_findings, CWE family).

Accuracy by whether the analysers reported anything for the function:

| has_findings | A | B | Bp | C | Cs | D |
|---|---|---|---|---|---|---|
| False | 0.504 | 0.466 | 0.455 | 0.504 | 0.504 | 0.504 |
| True | 0.517 | 0.513 | 0.500 | 0.517 | 0.526 | 0.517 |

## Figures

![classification.png](figures/classification.png)
![confusion_matrices.png](figures/confusion_matrices.png)
![consistency.png](figures/consistency.png)
![cwe_and_lines.png](figures/cwe_and_lines.png)
![cwe_family_pair_correct.png](figures/cwe_family_pair_correct.png)
![llm_vs_static_analysis.png](figures/llm_vs_static_analysis.png)
![roc.png](figures/roc.png)
![tokens_vs_f1.png](figures/tokens_vs_f1.png)
