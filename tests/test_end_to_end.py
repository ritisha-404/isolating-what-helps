"""Full pipeline on the toy git-backed dataset, with test-double analysers on PATH and
the fake LLM. Checks the plumbing, resumability and the paired design, not the numbers."""
import json
import os

import pandas as pd

from vulnctx.cli import DEFAULTS, merge
from vulnctx.evaluate import Evaluator
from vulnctx.runner import ExperimentRunner
from vulnctx.toy import make_toy_dataset

FAKE_TOOLS = os.path.join(os.path.dirname(__file__), "fake_tools")


def test_pipeline(tmp_path, monkeypatch):
    monkeypatch.setenv("PATH", FAKE_TOOLS + os.pathsep + os.environ["PATH"])
    path = make_toy_dataset(str(tmp_path), variants=2)
    cfg = merge(DEFAULTS, {"run_dir": str(tmp_path / "run"), "data": {"primevul_file": path, "n_pairs": 10},
                           "source": {"method": "git", "cache_dir": str(tmp_path / "cache")},
                           "llm": {"provider": "fake", "temperature": 0.7},
                           "evaluation": {"bootstrap": 200}})
    r = ExperimentRunner(cfg)
    r.sample()
    r.prepare()
    cov = json.load(open(tmp_path / "run" / "coverage.json"))
    assert cov["fetch_status"] == {"ok": 20} and cov["with_context"] == 20 and cov["with_findings"] > 0

    r.run(limit=4)                                    # pilot on 4 pairs
    n_pilot = sum(1 for _ in open(tmp_path / "run" / "raw_outputs.jsonl"))
    assert n_pilot == 4 * 2 * 6 * 3
    r.run()                                           # resumes: only the remaining calls
    rows = [json.loads(l) for l in open(tmp_path / "run" / "raw_outputs.jsonl")]
    assert len(rows) == 10 * 2 * 6 * 3
    assert len({(x["sample_id"], x["condition"], x["run"]) for x in rows}) == len(rows)
    r.run()                                           # nothing left to do
    assert sum(1 for _ in open(tmp_path / "run" / "raw_outputs.jsonl")) == len(rows)

    # the target function block is identical across conditions
    prompts = [json.loads(l) for l in open(tmp_path / "run" / "prompts.jsonl")]
    by_cond = {}
    for p in prompts:
        by_cond.setdefault(p["condition"], []).append(p["user"].split("## Target function")[1].split("```")[1])
    assert set(by_cond["A"]) == set(by_cond["D"])

    rep = Evaluator(cfg).evaluate()
    out = tmp_path / "run" / "results"
    assert rep["n_samples"] == 20 and rep["n_pairs"] == 10
    assert len(rep["tests"]["main"]) == 5 and len(rep["tests"]["controls"]) == 2
    s = pd.read_csv(out / "summary_by_condition.csv", index_col=0)
    assert list(s.index) == ["A", "B", "C", "D", "Bp", "Cs"]
    assert (s["tp"] + s["fn"] == 10).all() and (s["tn"] + s["fp"] == 10).all()
    assert s.loc["B", "context_tokens_mean"] > 0 and s.loc["A", "context_tokens_mean"] == 0
    assert abs(s.loc["Bp", "context_tokens_mean"] - s.loc["B", "context_tokens_mean"]) / s.loc["B", "context_tokens_mean"] < 0.15
    assert (s.loc["C", "evidence_items_mean"] == s.loc["Cs", "evidence_items_mean"])
    assert (out / "report.md").exists() and len(os.listdir(out / "figures")) >= 7


def test_wrong_version_is_rejected(tmp_path, monkeypatch):
    """If the fetcher returned the other version of the file, the fix would leak into the
    context. The prepare stage must detect that and drop the source."""
    from vulnctx import repo
    monkeypatch.setenv("PATH", FAKE_TOOLS + os.pathsep + os.environ["PATH"])
    path = make_toy_dataset(str(tmp_path), variants=1)
    cfg = merge(DEFAULTS, {"run_dir": str(tmp_path / "run"), "data": {"primevul_file": path},
                           "source": {"method": "git", "cache_dir": str(tmp_path / "cache")}})
    orig = repo.SourceFetcher.fetch

    def swapped(self, s):
        return orig(self, type(s)(**{**s.to_dict(), "version": "patched" if s.version == "vuln" else "vuln"}))

    monkeypatch.setattr(repo.SourceFetcher, "fetch", swapped)
    r = ExperimentRunner(cfg)
    r.sample()
    r.prepare()
    cov = json.load(open(tmp_path / "run" / "coverage.json"))
    assert cov["fetch_status"] == {"version-mismatch": 12} and cov["with_context"] == 0


def test_resume_after_truncated_write(tmp_path):
    """Simulates a session killed mid-write: the run must resume and end with clean files."""
    path = make_toy_dataset(str(tmp_path), variants=1)
    cfg = merge(DEFAULTS, {"run_dir": str(tmp_path / "run"), "data": {"primevul_file": path},
                           "source": {"method": "git", "cache_dir": str(tmp_path / "cache")},
                           "static_analysis": {"tools": []},
                           "experiment": {"conditions": ["A", "B"], "runs": 1}})
    r = ExperimentRunner(cfg)
    r.sample(); r.prepare(); r.run()
    out = tmp_path / "run" / "raw_outputs.jsonl"
    lines = out.read_text().splitlines()
    out.write_text("\n".join(lines[:-1]) + "\n" + lines[-1][:40])       # cut the last record
    cache = tmp_path / "run" / "llm_cache.jsonl"
    cache.write_text(cache.read_text()[:-30])
    r.run()
    rows = [json.loads(l) for l in out.read_text().splitlines() if l.strip() and l.strip().endswith("}")]
    assert len({(x["sample_id"], x["condition"]) for x in rows}) == 12 * 2
    Evaluator(cfg).evaluate()


def test_cost_cap_stops_and_resumes(tmp_path):
    path = make_toy_dataset(str(tmp_path), variants=1)
    base = {"run_dir": str(tmp_path / "run"), "data": {"primevul_file": path},
            "source": {"method": "git", "cache_dir": str(tmp_path / "cache")}, "static_analysis": {"tools": []},
            "llm": {"provider": "fake", "temperature": 0.7, "price_per_mtok_input": 0.4, "price_per_mtok_output": 1.6},
            "experiment": {"runs": 1, "workers": 4, "max_cost_usd": 0.002}}
    r = ExperimentRunner(merge(DEFAULTS, base))
    r.sample(); r.prepare(); r.run()
    rows = [json.loads(l) for l in open(tmp_path / "run" / "raw_outputs.jsonl")]
    spent = sum(x["cost_usd"] for x in rows if not x["cached"])      # cached answers cost nothing
    assert 0 < len(rows) < 72 and spent <= 0.002                                     # never above the cap
    base["experiment"]["max_cost_usd"] = 1.0
    ExperimentRunner(merge(DEFAULTS, base)).run()
    rows = [json.loads(l) for l in open(tmp_path / "run" / "raw_outputs.jsonl")]
    assert len(rows) == 72 == len({(x["sample_id"], x["condition"]) for x in rows})
