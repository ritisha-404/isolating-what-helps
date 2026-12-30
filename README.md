# vulnctx

Code and results for the paper *Isolating What Helps: A Controlled Evaluation Framework for Program Context and Static Analysis Evidence in LLM-Based Vulnerability Detection*.

The experiment shows LLMs the same C/C++ functions under six conditions that differ only in the extra information supplied, and scores them on vulnerable/patched pairs from PrimeVul.

| Condition | Context | Findings |
|---|---|---|
| A | none | none |
| B | same-file context | none |
| C | none | static analysis findings |
| D | same-file context | static analysis findings |
| Bp | placebo context of the same size, from other pairs | none |
| Cs | none | the same number of findings, from other pairs |

## Check the paper's numbers

No API key, GPU or download is needed.

```bash
python -m venv .venv
source .venv/bin/activate          # Windows: .venv\Scripts\activate
pip install -r requirements.txt
python analysis/verify_paper.py
```

The script recomputes the sample counts, pair-correct rates, net scores, accuracy differences with confidence intervals, corrected p-values and the identical-prompt check, and reports any mismatch with the paper.

## Contents

| Path | Content |
|---|---|
| `vulnctx/` | the pipeline: sampling, source retrieval, context, analysers, prompts, models, evaluation |
| `tests/` | unit and end-to-end tests, run offline with a fake model |
| `configs/` | settings for each model configuration |
| `analysis/verify_paper.py` | recomputes the paper's numbers |
| `results/inputs/` | the 500 sampled functions, their context, findings and controls, and every distinct prompt |
| `results/<model>/raw_outputs.jsonl` | every GPT response, with the parsed answer, tokens and time |
| `results/<model>/derived/` | metrics, tests, majority votes and figures written by the pipeline |
| `results/*_all_runs.csv` | metrics and tests for all configurations in one table |
| `original_run_files/` | the notebooks and script used for the original runs |
| `docs/PIPELINE.md` | full guide to the pipeline |

## Runs

| Model | Temperature | Runs per condition | Raw responses here |
|---|---|---|---|
| qwen2.5-coder 7B (Ollama) | 0.7 | 3, majority vote | no, per-function votes only |
| gpt-4.1-mini | 0.7 | 1 | 3,000 |
| gpt-4.1-mini | 0 | 1 | 3,000 |
| gpt-4.1 | 0 | 1 | 3,000 |

## Run a model again

This reuses the paper's exact inputs. OpenAI models cost money: gpt-4.1 cost about $11 and gpt-4.1-mini about $2 for all six conditions in November 2026.

```bash
mkdir -p runs/gpt-4.1_T0
cp results/inputs/* runs/gpt-4.1_T0/
export OPENAI_API_KEY=...
python -m vulnctx run      --config configs/gpt-4.1_T0.yaml
python -m vulnctx evaluate --config configs/gpt-4.1_T0.yaml
```

Hosted models are not deterministic, so answers will differ slightly from those stored here, even at temperature 0.

## Known limits

- Each GPT configuration was run once per condition. On 431 pairs of identical prompts, the GPT models changed 3 to 5% of their answers.
- Context comes only from the file that contains the function.
- Source was retrieved for 398 of the 500 functions. The analysers saw the whole file for 225 functions and the function alone for the other 275.
- 119 of the 628 findings are one Cppcheck message about omitted return types that appears only for functions analysed alone. It is probably noise.
- Semgrep reported nothing inside any sampled function.
- `max_func_tokens` is 3000 in the GPT `run_info_*.json` files but 2500 in `configs/`. The sample was drawn with 2500; the GPT runs reused that sample, so their value was an unused default.
- Token counts in `results/inputs/` are estimates (four characters per token). Those in `raw_outputs.jsonl` were reported by the model.

## Data and licences

The functions come from [PrimeVul](https://github.com/DLVulDet/PrimeVul) and the open-source projects it covers. That code, including the extracts in `results/inputs/`, stays under the licences of the original projects.

Many of these functions contain real vulnerabilities. They are included for research and should not be reused in software.
