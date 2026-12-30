# Pipeline guide

Pipeline for a controlled 2 × 2 experiment (code only, + program
context, + static analysis evidence, + both) on **PrimeVul** paired C/C++ functions,
with one LLM, one prompt protocol and one evaluation framework.

## 1. Install

```bash
python -m venv .venv && source .venv/bin/activate      # Windows: .venv\Scripts\activate
pip install -r requirements.txt
# cppcheck is not on pip: sudo apt install cppcheck  |  brew install cppcheck  |  choco install cppcheck
python -m pytest -q                                      # all tests must pass
```

With Tree-sitter installed, `test_tree_sitter_matches_regex_when_installed` stops being
skipped and checks the Tree-sitter backend against the fallback. **It was written without
Tree-sitter available, so run the tests before anything else** and fix that backend if
the test fails (or set `context.backend: regex`).

## 2. Smoke test (offline, 1 minute)

```bash
python -m vulnctx toy --out toy_run
```

Builds a small git repository with 36 vulnerable/fixed function pairs in PrimeVul format,
then runs every stage with a **fake LLM** and writes `toy_run/run/results/report.md`.
The numbers mean nothing; this only proves the plumbing works on your machine.

## 3. Get PrimeVul

```bash
python -m vulnctx download --config configs/mine.yaml
```

This fetches `primevul_test_paired.jsonl` (main experiment) and `primevul_valid_paired.jsonl`
(development) into the folder named in the config, from the `colin/PrimeVul` Hugging Face
mirror of the official release (Ding et al., ICSE 2025; Google Drive links on
github.com/DLVulDet/PrimeVul). It pins the mirror's commit and writes `data/SOURCE.json`
with the commit, record counts and SHA-256 of each file: cite that in the paper. You can
instead download the files from the official Google Drive and put them in `data/` yourself;
the command then only checks them. Each record needs `idx, project, commit_id,
project_url, file_name, func, target, cwe`. If a field name differs, adjust
`_record_fields` in `data.py`.

## 4. Run the experiment

```bash
cp configs/example.yaml configs/mine.yaml     # set the model, prices, n_pairs; export the API key
export GITHUB_TOKEN=...                 # raises GitHub API limit from 60 to 5000 requests/hour

python -m vulnctx sample   --config configs/mine.yaml   # fixes the sample: manifest.jsonl (+ manifest_dev.jsonl)
python -m vulnctx prepare  --config configs/mine.yaml   # fetch sources, context, analysers -> prepared.jsonl
python -m vulnctx estimate --config configs/mine.yaml   # tokens and cost per condition, no API calls
python -m vulnctx run      --config configs/mine.yaml --limit 25   # pilot on 25 pairs
python -m vulnctx evaluate --config configs/mine.yaml   # report for what has run so far
python -m vulnctx run      --config configs/mine.yaml   # full run; safe to stop and restart
python -m vulnctx evaluate --config configs/mine.yaml
```

Use `--split dev` with `prepare`, `run` and `evaluate` while tuning the prompt and parser.
Do the tuning on the dev split only; never look at test results until the protocol is frozen.

Everything is resumable. API responses are cached in `llm_cache.jsonl`, so re-running
never pays twice, and failed calls are retried on the next `run`.

## 4b. Running it for free

**Local model (recommended): Ollama on your GPU.** No limits, no cost, and the model
version can't change under you mid-experiment. `configs/qwen2.5-coder-7b_T0.7.yaml` is set up for a 6 GB
laptop GPU (e.g. RTX 4050) with `qwen2.5-coder:7b`.

```bash
ollama pull qwen2.5-coder:7b
python -m vulnctx check-llm --config configs/qwen2.5-coder-7b_T0.7.yaml   # 5 real calls: valid JSON? seconds per call? total hours?
```

`check-llm` prints the projected time for the full run. The run order is run 0 for every
sample and condition first, then run 1, then run 2. So if you stop after one night, you
already have a complete single-run result: set `evaluation.use_runs: 1` and evaluate.
Restarting `run` continues where it stopped.

Ollama is called through its native API so the context window (`num_ctx`) is set on every
request. Ollama's default window is small, and it cuts longer prompts without an error.
Any answer whose prompt filled the window is marked as an error and is not cached, so it
can't silently enter the results.

**Google Colab (free T4, 16 GB):** open `original_run_files/qwen_colab.ipynb` in Colab. The whole model fits on the
GPU there. Every output goes to Google Drive, so after a disconnect you rerun the setup cells
and the run continues.

## 5. What to check after `prepare` (before spending money)

Open `runs/main/coverage.json`:

- `fetch_status`: share of functions whose source file was found. `version-mismatch`
  means the fetched file did not contain this version of the function. Those samples
  get no context, so the fix cannot leak in.
- `with_context`: functions that actually received context. If this is low, Condition B
  is close to A for most samples; report it and analyse the `has_context` subgroup.
- `with_findings_vulnerable` vs `with_findings_patched`: if the analysers fire about
  equally often on both versions, their evidence cannot tell the versions apart.
- `tools`: all three analysers must show a version, not `MISSING`.

## 6. Outputs

`runs/main/results/`

- `report.md`: all tables and figures
- `summary_by_condition.csv`: every metric per condition, with 95% CIs
- `stats.json`: McNemar + Holm tests, bootstrap CIs, interaction estimate
- `baselines_static_analysis.csv`: the analysers alone on the same functions
- `subgroups.csv`: by has_context, has_findings, CWE family
- `predictions_majority.csv`: one row per function and condition
- `figures/`: classification with CIs, confusion matrices, CWE and lines, consistency,
  tokens against F1, per-CWE-family heatmap, LLM vs analysers, ROC

`runs/main/` also holds `raw_outputs.jsonl` (every response), `prompts.jsonl` (every prompt
sent), `sa_raw/` (raw analyser output) and `run_info_*.json` (config, package versions,
model settings). Together these give the reproducibility package in NFR-3.

## 7. Design decisions (put these in the paper's method section)

**Pairs.** Each PrimeVul pair is the vulnerable (pre-fix) and patched (post-fix) version of
the same function. Both are in the sample, so classes are balanced and the pair-wise
metrics apply: P-C (both right), P-V (both called vulnerable), P-B, P-R.

**Ground-truth lines** are the lines of the vulnerable function that the fix deleted or
modified (comments and whitespace ignored). Fixes that only add code (for example a missing
NULL check) have no such line; they are excluded from line metrics and counted
(`gt_insert-only` in `sampling_stats.json`).

**Context** is intra-file: macros, types, globals, callees and callers from the source file
containing the function, at the same version (parent of the fix commit for vulnerable
functions, the fix commit for patched ones). It has one extra hop (for example, the macro
that sizes a struct's array). It is limited to `context.max_tokens` and filled in the
`priority` order; callees and callers that do not fit are reduced to their signature.

**Evidence** comes from running the three analysers on the whole file at the same version,
keeping findings inside the function, renumbered to the function's own lines, de-duplicated
and capped. The prompt states that findings are evidence, not ground truth. When nothing is
reported the prompt says so, which is information too.

**Controls.**
- `Bp` replaces the real context with context from other functions of the same size. B > Bp
  shows that the content of the context helps, not just a longer prompt.
- `Cs` gives the same number of findings, taken from another function. C > Cs shows that the
  model reads the findings, rather than reacting to their presence.

**Leakage guards.** Comments are stripped (they can name the CVE or the fix). Commit
messages and CVE descriptions are never shown. The fetched function must match the
dataset's version better than the other version, otherwise its context is dropped.

**Aggregation.** Majority vote over the runs. Unparseable answers count as "not vulnerable"
(`invalid_policy`) and their rate is reported per condition.

**Statistics.**
- McNemar exact tests on paired correctness for A–B, A–C, A–D, B–D and C–D, with Holm
  correction. The controls B–Bp and C–Cs form a second family.
- Accuracy differences come with 95% bootstrap CIs that resample whole pairs, because the
  two versions of a function are not independent.
- RQ4 is tested by the interaction (D − C) − (B − A) and by D minus the better single source.

**Decoding.** Decide before the pilot and keep it fixed. At temperature 0 the three runs are
nearly identical, so the main result is stable but H5 (variability) has little to measure.
At a temperature above 0, consistency is meaningful and the majority vote smooths the noise.

**Sample size.** With about 20% discordant pairs, detecting a 5-point accuracy difference
needs roughly 600 functions at α = 0.05, more after Holm correction. 500 pairs (1000
functions) is the default. Check the discordant counts in the pilot and adjust.

## 8. Threats to validity to report

- The LLM may have seen these CVE fixes during training. Note the model's training cutoff,
  and if you can, report results on the commits dated after it.
- Context is intra-file only; functions whose callees live in other files get less context.
- Analyser coverage on C++ and on files that need project headers is partial (Cppcheck runs
  without include paths).
- One model and one prompt; results describe this setup, not LLMs in general.
- `approx_tokens` (about 4 characters per token) sets the budgets; real usage comes from the API.

## 9. Tests

`python -m pytest -q` covers:

- comment masking and line stability, function names, file structure
- ground-truth lines, pairing and deterministic sampling
- context categories, budget and self-exclusion
- the parsers for the real Cppcheck XML, Flawfinder CSV and Semgrep JSON formats
- prompts, response parsing, CWE policy, metrics against hand-computed values,
  McNemar, Holm and the bootstrap
- git and GitHub fetching, and the LLM clients (HTTP mocked)
- the full pipeline with resumption
- rejection of a wrong source version

`tests/fake_tools/` holds stand-ins for the three analysers that print their real output
formats; they are used only by the tests.
