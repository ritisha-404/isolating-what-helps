# Run summary: gpt-4.1-mini

## What was run

- Functions: 500 (250 vulnerable/fixed pairs from PrimeVul)
- Conditions: A, B, C, D, Bp, Cs
- Runs per condition: 1 (temperature 0.7, seed 1234)
- Model calls completed: 3000 of 3000
- Unreadable answers: 0 (0.0%); failed calls: 0
- Tokens: 4,538,523 in, 238,523 out; cost $2.19

## Results

Chance level: accuracy 0.5, MCC 0. Pair-correct = both the vulnerable and the fixed version judged correctly (the strictest measure).

| Condition | Accuracy | MCC [95% CI] | Recall | False-pos. rate | Pair-correct |
|---|---|---|---|---|---|
| A  code only | 0.530 | 0.060 [0.004, 0.113] | 0.468 | 0.408 | 0.128 |
| B  + context | 0.534 | 0.071 [0.025, 0.118] | 0.380 | 0.312 | 0.104 |
| C  + analyser findings | 0.524 | 0.054 [0.005, 0.102] | 0.296 | 0.248 | 0.088 |
| D  + both | 0.514 | 0.032 [-0.025, 0.091] | 0.264 | 0.236 | 0.096 |
| Bp placebo context (control) | 0.532 | 0.071 [0.022, 0.123] | 0.320 | 0.256 | 0.104 |
| Cs shuffled findings (control) | 0.526 | 0.062 [0.000, 0.120] | 0.252 | 0.200 | 0.108 |

## Tests (McNemar, Holm-corrected)

| Comparison | Accuracy change [95% CI] | p | Pair-correct change | p |
|---|---|---|---|---|
| B vs A | +0.004 [-0.026, +0.034] | 1.000 | -0.024 | 1.000 |
| C vs A | -0.006 [-0.038, +0.026] | 1.000 | -0.040 | 0.717 |
| D vs A | -0.016 [-0.050, +0.018] | 1.000 | -0.032 | 1.000 |
| D vs B | -0.020 [-0.050, +0.014] | 1.000 | -0.008 | 1.000 |
| D vs C | -0.010 [-0.038, +0.020] | 1.000 | +0.008 | 1.000 |
| B vs Bp | +0.002 [-0.020, +0.024] | 1.000 | +0.000 | 1.000 |
| C vs Cs | -0.002 [-0.026, +0.022] | 1.000 | -0.020 | 0.719 |

Interaction (are context and findings complementary?): -0.014 [-0.054, +0.032], p = 0.565.

## Does the model follow the analysers? (condition C)

- No findings shown (266 functions): called vulnerable 0.22 of vulnerable and 0.18 of fixed functions.
- Findings shown (234 functions): called vulnerable 0.38 of vulnerable and 0.33 of fixed functions.
- Similar numbers for vulnerable and fixed mean the decision follows whether tools reported anything, not the code.

Full details: `results\report.md` in the run folder.
