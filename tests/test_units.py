import json
import os
import subprocess

import numpy as np
import pandas as pd
import pytest

from vulnctx import cparse, cwe
from vulnctx.context import ContextBuilder
from vulnctx.data import Sample, build_pairs, stratified_sample, vulnerable_lines
from vulnctx.evaluate import classification, pairwise
from vulnctx.parse import parse_response
from vulnctx.prompts import CONDITIONS, PromptComposer
from vulnctx.repo import SourceFetcher
from vulnctx.static_analysis import (Finding, RawFinding, parse_cppcheck_xml, parse_flawfinder_csv,
                                     parse_semgrep_json, to_function_findings)
from vulnctx.stats import ClusterBootstrap, holm, mcnemar_exact

FILE = """#include <string.h>
#define BUF_LEN 16 /* size */
#define MAXV(a,b) ((a)>(b)?(a):(b))
typedef struct item { char name[BUF_LEN]; int n; } item_t;
static int counter = 0;
const char *names[] = {"a", "b", "{"};
int helper(int x);
static int clamp(int v)
{
    return v > 10 ? 10 : v;
}
/* target */
int target(item_t *it, const char *s, int k)
{
    counter++;
    // copy } tricky brace in comment
    strcpy(it->name, s);
    return clamp(k) + helper(k);
}
int user(void)
{
    item_t t;
    return target(&t, "x", 3);
}
"""

TARGET = FILE[FILE.index("int target("):FILE.index("int user(")].rstrip()


# ------------------------------------------------------------------ cparse
def test_mask_keeps_lines_and_length():
    m = cparse.mask_code(FILE)
    assert len(m) == len(FILE) and m.count("\n") == FILE.count("\n")
    assert "tricky" not in m and "size" not in m
    s = cparse.strip_comments(FILE)
    assert s.count("\n") == FILE.count("\n") and '"{"' in s


@pytest.mark.parametrize("src,name", [
    ("int foo(int a) { return a; }", "foo"),
    ("static void PNGAPI png_do(png_structp p) { }", "png_do"),
    ("int __attribute__((unused)) bar(void) { }", "bar"),
    ("void Ns::Klass::method(int x) const { }", "method"),
    ("static int\nfoo2 (a, b)\n int a; int b;\n{ return a; }", "foo2"),
    ("char *(*getfn(void))(int) { return 0; }", "getfn"),
])
def test_function_name(src, name):
    assert cparse.function_name(src) == name


def test_regex_structure():
    st = cparse.parse_file_regex(FILE)
    kinds = {(d.kind, d.names[0]) for d in st.definitions}
    assert ("macro", "BUF_LEN") in kinds and ("macro", "MAXV") in kinds
    assert ("type", "item") in kinds or ("type", "item_t") in kinds
    assert ("global", "counter") in kinds and ("global", "names") in kinds
    assert ("prototype", "helper") in kinds
    assert {("function", n) for n in ("clamp", "target", "user")} <= kinds
    tgt = st.function("target")
    assert tgt.text.startswith("int target(") and tgt.text.rstrip().endswith("}")
    assert "clamp" in tgt.calls and "strcpy" in tgt.calls


def test_locate_function_line_numbers():
    d = cparse.locate_function(FILE, TARGET)
    lines = FILE.split("\n")
    assert lines[d.start_line - 1].startswith("int target(")
    assert d.end_line - d.start_line == TARGET.count("\n")


# ------------------------------------------------------------------ data
def test_vulnerable_lines_modified_and_insert_only():
    v = "int f(char *d, char *s)\n{\n    strcpy(d, s);\n    return 0;\n}"
    p = "int f(char *d, char *s)\n{\n    strncpy(d, s, 8);\n    return 0;\n}"
    assert vulnerable_lines(v, p) == ([3], "modified")
    v2 = "int g(int *p)\n{\n    return *p;\n}"
    p2 = "int g(int *p)\n{\n    if (!p) return -1;\n    return *p;\n}"
    assert vulnerable_lines(v2, p2) == ([], "insert-only")
    p3 = "int g(int *p)\n{\n    /* comment only */ return *p;\n}"
    assert vulnerable_lines(v2, p3)[1] == "identical"


def _rec(idx, func, target, commit="c1", cwes=("CWE-120",)):
    return {"idx": idx, "project": "proj", "commit_id": commit, "project_url": "https://github.com/o/r",
            "file_name": "a.c", "func": func, "target": target, "cwe": list(cwes)}


def test_build_pairs_and_sampling_deterministic():
    recs = []
    for i in range(20):
        recs.append(_rec(2 * i, f"int f{i}(char*d){{\n strcpy(d,\"x\");\n}}", 1, f"c{i}",
                         ("CWE-120",) if i % 2 else ("CWE-476",)))
        recs.append(_rec(2 * i + 1, f"int f{i}(char*d){{\n strncpy(d,\"x\",1);\n}}", 0, f"c{i}"))
    recs.append(_rec(99, "int lonely(void){ return 0; }", 1, "cz"))   # no partner
    pairs, stats = build_pairs(recs)
    assert stats["pairs"] == 20 and stats["dropped_unpairable"] == 1
    v, p = pairs[0]
    assert v.label and not p.label and v.pair_id == p.pair_id and v.gt_lines == [2] and p.cwes == []
    a = stratified_sample(pairs, 8, seed=1)
    b = stratified_sample(pairs, 8, seed=1)
    assert [x[0].id for x in a] == [x[0].id for x in b] and len(a) == 8
    fams = [cwe.family(x[0].cwe) for x in a]
    assert fams.count("memory-bounds") == 4 and fams.count("null-pointer") == 4


# ------------------------------------------------------------------ context
def test_context_builder_categories_budget_and_self_exclusion():
    s = Sample("s1", "p", "vuln", True, cparse.strip_comments(TARGET), ["CWE-120"], "proj", "", "", "a.c", "target")
    ctx = ContextBuilder(max_tokens=2000).extract(s, FILE)
    assert ctx.status == "ok"
    text = ctx.render()
    assert "static int clamp" in text and "int user(void)" in text and "static int counter" in text
    assert "typedef struct item" in text and "#define BUF_LEN" in text   # macro reached via the type
    assert "int helper(int x);" in text                                  # prototype for undefined callee
    assert "strcpy(it->name" not in text                                 # the target itself is not context
    assert "MAXV" not in text                                            # unused macro excluded
    small = ContextBuilder(max_tokens=40).extract(s, FILE)
    assert small.tokens <= 45 and sum(small.dropped.values()) + sum(small.truncated.values()) > 0
    assert ContextBuilder().extract(s, None).status == "no-source"


# ------------------------------------------------------------------ static analysis parsers
CPPCHECK_XML = """<?xml version="1.0" encoding="UTF-8"?>
<results version="2"><cppcheck version="2.13.0"/><errors>
<error id="missingIncludeSystem" severity="information" msg="x"/>
<error id="bufferAccessOutOfBounds" severity="error" msg="Buffer is accessed out of bounds: buf" verbose="v" cwe="788" file0="a.c">
  <location file="a.c" line="17" column="5"/></error>
<error id="variableScope" severity="style" msg="The scope can be reduced" verbose="v" cwe="398">
  <location file="a.c" line="3" column="9"/></error>
</errors></results>"""

FLAWFINDER_CSV = ("File,Line,Column,DefaultLevel,Level,Category,Name,Warning,Suggestion,Note,CWEs,Context,"
                  "Fingerprint,ToolVersion,RuleId,HelpUri\n"
                  'a.c,17,5,4,4,buffer,strcpy,"Does not check for buffer overflows when copying to destination '
                  '[MS-banned] (CWE-120)","Consider using snprintf, strcpy_s, or strlcpy (warning: strncpy easily '
                  'misused)",,CWE-120,"strcpy(it->name, s);",abc,2.0.19,FF1001,https://cwe.mitre.org\n')

SEMGREP_JSON = json.dumps({"results": [{"check_id": "c.lang.security.insecure-use-strcpy", "path": "a.c",
                                        "start": {"line": 17, "col": 5}, "end": {"line": 17, "col": 20},
                                        "extra": {"severity": "WARNING", "message": "strcpy is unsafe",
                                                  "metadata": {"cwe": ["CWE-676: Use of Potentially Dangerous Function"]}}}],
                           "errors": []})


def test_parsers():
    c = parse_cppcheck_xml(CPPCHECK_XML)
    assert [(r.rule, r.line, r.severity, r.cwe) for r in c] == [
        ("bufferAccessOutOfBounds", 17, "high", "CWE-788"), ("variableScope", 3, "low", "CWE-398")]
    f = parse_flawfinder_csv(FLAWFINDER_CSV)
    assert len(f) == 1 and f[0].line == 17 and f[0].severity == "high" and f[0].cwe == "CWE-120"
    s = parse_semgrep_json(SEMGREP_JSON)
    assert s[0].rule == "insecure-use-strcpy" and s[0].cwe == "CWE-676" and s[0].severity == "medium"
    assert parse_cppcheck_xml("") == [] and parse_semgrep_json("not json") == []


def test_findings_filtered_and_renumbered():
    raw = [RawFinding("cppcheck", "x", 17, "high", None, "in"), RawFinding("cppcheck", "y", 3, "low", None, "out"),
           RawFinding("cppcheck", "x", 17, "high", None, "dup")]
    out = to_function_findings(raw, func_start=13, func_end=19)
    assert len(out) == 1 and out[0].line == 5


# ------------------------------------------------------------------ prompts
def test_prompts_differ_only_in_information():
    comp = PromptComposer()
    code = "int f(void)\n{\n  return 0;\n}"
    fs = [Finding("cppcheck", "r", 2, "high", "CWE-787", "msg")]
    pa = comp.compose(code, CONDITIONS["A"])
    pd_ = comp.compose(code, CONDITIONS["D"], "#define X 1", fs)
    assert "Program context" not in pa.user and "Static analysis" not in pa.user
    assert "Program context" in pd_.user and "line 2, CWE-787" in pd_.user
    assert "1 | int f(void)" in pa.user and pa.system == pd_.system
    pc = comp.compose(code, CONDITIONS["C"], findings=[])
    assert "No findings were reported" in pc.user


# ------------------------------------------------------------------ response parsing
@pytest.mark.parametrize("text,label,cwe_id,lines,ok", [
    ('{"vulnerable": true, "cwe": "CWE 787: OOB write", "lines": [3, 99, "4"], "confidence": 0.9}', True, "CWE-787", [3, 4], True),
    ('```json\n{"vulnerable": false, "cwe": "CWE-20", "lines": [2], "confidence": 0.1,}\n```', False, None, [], True),
    ('Sure! {"vulnerable": "yes", "cwe": null, "lines": [], "confidence": "high"}', True, None, [], True),
    ("I think it is vulnerable", None, None, [], False),
    ('{"cwe": "CWE-1"}', None, None, [], False),
])
def test_parse_response(text, label, cwe_id, lines, ok):
    p = parse_response(text, n_lines=10)
    assert (p.label, p.cwe, p.lines, p.parse_ok) == (label, cwe_id, lines, ok)


# ------------------------------------------------------------------ CWE policy
def test_cwe_family():
    assert cwe.normalize_cwe(["NVD-CWE-Other", "CWE-0125"]) == "CWE-125"
    assert cwe.normalize_cwe("NVD-CWE-noinfo") is None
    assert cwe.family_match("CWE-787", ["CWE-125"]) and not cwe.exact_match("CWE-787", ["CWE-125"])
    assert not cwe.family_match("CWE-476", ["CWE-125"]) and not cwe.family_match("CWE-9999", ["CWE-9998"])


# ------------------------------------------------------------------ metrics and statistics
def test_classification_known_values():
    y = np.array([1, 1, 1, 1, 0, 0, 0, 0], bool)
    yhat = np.array([1, 1, 1, 0, 1, 0, 0, 0], bool)
    m = classification(y, yhat)
    assert (m["tp"], m["fn"], m["fp"], m["tn"]) == (3, 1, 1, 3)
    assert m["precision"] == pytest.approx(0.75) and m["recall"] == pytest.approx(0.75)
    assert m["mcc"] == pytest.approx(0.5) and m["fpr"] == pytest.approx(0.25)


def test_pairwise():
    df = pd.DataFrame({"vuln_pred": [1, 1, 0, 0], "pat_pred": [0, 1, 0, 1]})
    assert pairwise(df) == {"P-C": 0.25, "P-V": 0.25, "P-B": 0.25, "P-R": 0.25}


def test_mcnemar_and_holm():
    x = [True] * 10 + [False] * 0
    y = [False] * 10
    r = mcnemar_exact(x, y)
    assert r["x_only"] == 10 and r["p"] == pytest.approx(2 * 0.5 ** 10)
    assert mcnemar_exact([True, False], [True, False])["p"] == 1.0
    assert holm([0.01, 0.04, 0.03]) == pytest.approx([0.03, 0.06, 0.06])


def test_cluster_bootstrap_ci_contains_estimate():
    rng = np.random.default_rng(0)
    vals = rng.random(200) < 0.7
    cb = ClusterBootstrap(np.repeat(np.arange(100), 2), n_boot=300, seed=1)
    est, lo, hi, _ = cb.ci(lambda idx: np.mean(vals[idx]))
    assert lo < est < hi and 0.55 < est < 0.85


# ------------------------------------------------------------------ fetching
def _git(repo, *a):
    env = dict(os.environ, GIT_AUTHOR_NAME="t", GIT_AUTHOR_EMAIL="t@x.invalid", GIT_COMMITTER_NAME="t",
               GIT_COMMITTER_EMAIL="t@x.invalid")
    return subprocess.run(["git", "-C", repo, *a], check=True, capture_output=True, text=True, env=env).stdout


def test_git_fetcher_versions(tmp_path):
    repo = str(tmp_path / "r")
    os.makedirs(os.path.join(repo, "lib"))
    _git(repo, "init", "-q")
    path = os.path.join(repo, "lib", "a.c")
    open(path, "w").write("int f(void) { return 1; }\n")
    _git(repo, "add", "."); _git(repo, "commit", "-qm", "vuln")
    open(path, "w").write("int f(void) { return 2; }\n")
    _git(repo, "add", "."); _git(repo, "commit", "-qm", "fix")
    sha = _git(repo, "rev-parse", "HEAD").strip()
    fetcher = SourceFetcher(str(tmp_path / "cache"), method="git")
    common = dict(pair_id="p", label=True, code="", cwes=[], project="r", project_url="file://" + repo,
                  commit_id=sha, file_name="a.c", func_name="f")
    v = fetcher.fetch(Sample("v", version="vuln", **common))
    p = fetcher.fetch(Sample("p", version="patched", **common))
    assert v.status == "ok" and v.path == "lib/a.c" and "return 1" in v.text
    assert p.status == "ok" and "return 2" in p.text


def test_github_fetcher_mocked(tmp_path, monkeypatch):
    class R:
        def __init__(self, code, js=None, content=b""):
            self.status_code, self._js, self.content, self.text, self.headers = code, js, content, "", {}

        def json(self):
            return self._js

        def raise_for_status(self):
            assert self.status_code < 400

    calls = []

    def fake_get(url, headers=None, timeout=None):
        calls.append(url)
        if "api.github.com" in url:
            return R(200, {"parents": [{"sha": "PARENT"}], "files": [{"filename": "src/x/a.c"}, {"filename": "README"}]})
        return R(200, content=b"old" if "/PARENT/" in url else b"new")

    import requests
    monkeypatch.setattr(requests, "get", fake_get)
    f = SourceFetcher(str(tmp_path), method="github")
    common = dict(pair_id="p", label=True, code="", cwes=[], project="r", project_url="https://github.com/o/r",
                  commit_id="FIX", file_name="a.c", func_name="f")
    assert f.fetch(Sample("v", version="vuln", **common)).text == "old"
    assert f.fetch(Sample("p", version="patched", **common)).text == "new"
    assert sum("api.github.com" in c for c in calls) == 1        # commit metadata cached
    assert any("/o/r/PARENT/src/x/a.c" in c for c in calls)


def test_tree_sitter_matches_regex_when_installed():
    if not cparse.tree_sitter_available():
        pytest.skip("tree-sitter not installed")
    ts = cparse.parse_file_treesitter(FILE)
    rx = cparse.parse_file_regex(FILE)
    names = lambda st, k: {n for d in st.by_kind(k) for n in d.names}
    for kind in ("function", "macro", "global", "prototype"):
        assert names(ts, kind) == names(rx, kind), kind
    assert {"item", "item_t"} & names(ts, "type")


# ------------------------------------------------------------------ LLM clients (HTTP mocked)
def test_openai_and_anthropic_clients(monkeypatch, tmp_path):
    from vulnctx import llm
    sent = []

    class R:
        def __init__(self, code, js, headers=None):
            self.status_code, self._js, self.text = code, js, json.dumps(js)
            self.headers = headers or {}

        def json(self):
            return self._js

    replies = iter([R(429, {"error": "rate"}, {"retry-after": "2"}),
                    R(200, {"choices": [{"message": {"content": '{"vulnerable": true}'}}],
                            "usage": {"prompt_tokens": 120, "completion_tokens": 9}}),
                    R(200, {"content": [{"type": "text", "text": '{"vulnerable": false}'}],
                            "usage": {"input_tokens": 100, "output_tokens": 7}})])

    def fake_post(url, headers=None, json=None, timeout=None):
        sent.append((url, headers, json))
        return next(replies)

    import requests
    monkeypatch.setattr(requests, "post", fake_post)
    monkeypatch.setattr(llm.time, "sleep", lambda s: None)
    monkeypatch.setenv("OPENAI_API_KEY", "k1")
    monkeypatch.setenv("ANTHROPIC_API_KEY", "k2")
    msgs = [{"role": "system", "content": "sys"}, {"role": "user", "content": "u"}]
    c = llm.make_client({"provider": "openai", "model": "m", "base_url": "http://localhost:11434/v1", "seed": 5})
    r = c.query(msgs, run_idx=2)
    assert r.text == '{"vulnerable": true}' and (r.input_tokens, r.output_tokens) == (120, 9)
    url, headers, body = sent[-1]
    assert url == "http://localhost:11434/v1/chat/completions" and body["seed"] == 7
    assert body["temperature"] == 0.0 and headers["Authorization"] == "Bearer k1" and len(sent) == 2  # one retry
    a = llm.make_client({"provider": "anthropic", "model": "claude-x"})
    r = a.query(msgs)
    url, headers, body = sent[-1]
    assert url.endswith("/v1/messages") and body["system"] == "sys" and body["messages"] == [msgs[1]]
    assert headers["x-api-key"] == "k2" and r.output_tokens == 7
    cache = llm.ResponseCache(str(tmp_path / "c.jsonl"))
    k = llm.ResponseCache.key(a, "h", 0)
    cache.put(k, r)
    assert llm.ResponseCache(str(tmp_path / "c.jsonl")).get(k).text == r.text
    assert llm.ResponseCache.key(a, "h", 1) != k and llm.ResponseCache.key(c, "h", 0) != k


def test_ollama_client_and_quota(monkeypatch):
    from vulnctx import llm
    sent = []

    class R:
        def __init__(self, code, js, headers=None):
            self.status_code, self._js, self.text, self.headers = code, js, json.dumps(js), headers or {}

        def json(self):
            return self._js

    replies = iter([
        R(200, {"message": {"content": '{"vulnerable": true}'}, "prompt_eval_count": 900, "eval_count": 40}),
        R(200, {"message": {"content": "{}"}, "prompt_eval_count": 8100, "eval_count": 100}),
        R(429, {"error": "daily"}, {"retry-after": "36000"}),
    ])
    import requests
    monkeypatch.setattr(requests, "post", lambda url, headers=None, json=None, timeout=None:
                        (sent.append((url, json)), next(replies))[1])
    c = llm.make_client({"provider": "ollama", "model": "qwen2.5-coder:7b", "base_url": "http://localhost:11434/v1",
                         "num_ctx": 8192, "max_tokens": 300, "num_gpu": 99})
    msgs = [{"role": "system", "content": "s"}, {"role": "user", "content": "u"}]
    r = c.query(msgs, run_idx=1)
    url, body = sent[-1]
    assert url == "http://localhost:11434/api/chat" and body["format"] == "json" and body["stream"] is False
    assert body["options"] == {"temperature": 0.0, "num_ctx": 8192, "num_predict": 300, "seed": 1235, "num_gpu": 99}
    assert r.text == '{"vulnerable": true}' and r.error is None and (r.input_tokens, r.output_tokens) == (900, 40)
    assert "context window full" in c.query(msgs).error          # possible silent truncation is flagged
    with pytest.raises(llm.QuotaExhausted):                       # daily quota stops the run
        c.query(msgs)


def test_rpm_throttle(monkeypatch):
    from vulnctx import llm
    sleeps = []
    monkeypatch.setattr(llm.time, "sleep", lambda s: sleeps.append(s))
    c = llm.FakeLLM()
    c.rpm = 30
    c._next_slot = 0.0
    import threading
    c._slot_lock = threading.Lock()
    for _ in range(3):
        c.query([{"role": "system", "content": "s"}, {"role": "user", "content": "u"}])
    # sleep is mocked, so the clock does not move: the slots are 2 s apart -> waits of ~2 s and ~4 s
    assert len(sleeps) == 2 and 1.5 < sleeps[0] <= 2.0 and 3.5 < sleeps[1] <= 4.0


def test_read_jsonl_tolerates_truncated_last_line(tmp_path):
    from vulnctx.data import read_jsonl
    p = tmp_path / "x.jsonl"
    p.write_text('{"a": 1}\n{"a": 2}\n{"a": 3, "b"')
    assert read_jsonl(str(p)) == [{"a": 1}, {"a": 2}]
    p.write_text('{"a": 1}\n{"a": \n{"a": 3}\n')
    assert read_jsonl(str(p)) == [{"a": 1}, {"a": 3}]


def test_download_mocked(tmp_path, monkeypatch):
    from vulnctx import download as dl
    rec = lambda i, t: json.dumps({"idx": i, "project": "p", "commit_id": "c", "project_url": "u",
                                   "file_name": None, "func": "int f(){}", "target": t, "cwe": ["CWE-787"]})
    body = ("\n".join([rec(1, 1), rec(2, 0)]) + "\n").encode()
    urls = []

    class R:
        def __init__(self, url):
            self.url = url

        def __enter__(self):
            return self

        def __exit__(self, *a):
            return False

        def raise_for_status(self):
            pass

        def json(self):
            return {"sha": "abc123def456"}

        def iter_content(self, n):
            yield body

    import requests
    monkeypatch.setattr(requests, "get", lambda url, **kw: (urls.append(url), R(url))[1])
    src = dl.download(str(tmp_path), ["primevul_test_paired.jsonl"])
    assert urls[-1].endswith("/resolve/abc123def456/primevul_test_paired.jsonl")
    assert src["files"]["primevul_test_paired.jsonl"]["records"] == 2
    n = len(urls)
    dl.download(str(tmp_path), ["primevul_test_paired.jsonl"])        # present: no new download,
    assert len(urls) == n                                               # revision reused from SOURCE.json
    (tmp_path / "bad.jsonl").write_text('{"idx": 1}\n')
    with pytest.raises(ValueError):
        dl.check_file(str(tmp_path / "bad.jsonl"))
