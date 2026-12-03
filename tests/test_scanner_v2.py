"""Tests for the v2 passive scanner and assistant. Pure functions only, no network."""
import sys, os
sys.path.insert(0, os.path.join(os.path.dirname(__file__), "..", "deploy_site", "api"))
import os as _os
_os.environ.setdefault("COPILOT_COOKIE_KEY", "test-key")
from eip_core import scanner, assistant, kb

GOOD_HDR = [("strict-transport-security", "max-age=63072000; includeSubDomains"),
            ("content-security-policy", "default-src 'self'"), ("x-frame-options", "DENY"),
            ("x-content-type-options", "nosniff")]

def test_score_perfect():
    assert scanner.score([])["score"] == 100
    assert scanner.score([])["grade"] == "A"

def test_score_weights():
    f = [scanner.F("high", "x", "t", "w"), scanner.F("medium", "y", "t", "w"), scanner.F("low", "z", "t", "w")]
    assert scanner.score(f)["score"] == round(100 - 18 - 7 - 2.5)

def test_headers_missing_hsts_csp():
    f, *_ = scanner.analyze_headers([("x-content-type-options", "nosniff")], True)
    ids = [x["id"] for x in f]
    assert "hsts-missing" in ids and "csp-missing" in ids
    assert scanner.score(f)["score"] < 90

def test_headers_good():
    f, *_ = scanner.analyze_headers(GOOD_HDR, True)
    assert not [x for x in f if x["severity"] in ("high", "medium")]

def test_tls_old_negotiated_high():
    f, ok, info = scanner.analyze_tls({"version": "TLSv1"}, None, False, {"1.0": True, "1.1": None, "1.2": True, "1.3": False})
    assert any(x["severity"] == "high" for x in f)

def test_tls13_clean():
    f, ok, info = scanner.analyze_tls({"version": "TLSv1.3", "cipher": "TLS_AES_128_GCM_SHA256", "bits": 128}, None, False,
                                      {"1.0": False, "1.1": False, "1.2": True, "1.3": True})
    assert not f

def test_cors_reflection():
    f, *_ = scanner.analyze_cors("*", None, "https://evil.example")
    assert f and f[0]["id"].startswith("cors")

def test_outdated_jquery():
    body = '<html><script src="https://code.jquery.com/jquery-1.12.4.min.js"></script></html>'
    f, *_ = scanner.analyze_libraries(body, "example.com")
    assert f and any("jquery" in x["id"] or "jquery" in x["title"].lower() for x in f)

def test_builtin_priority_answer():
    ctx = {"scan": {"findings": [{"id": "hsts-missing", "severity": "medium", "title": "No HSTS header"}]}}
    text, src, det = assistant.builtin_answer("what should I fix first?", assistant.clean_context(ctx))
    assert "HSTS" in text

def test_builtin_hello_not_grounded():
    text, src, det = assistant.builtin_answer("hello", assistant.clean_context({"scan": {"findings": [{"id": "hsts-missing"}]}}))
    assert not src

def test_clean_context_strips_unknown_fields():
    out = assistant.clean_context({"scan": {"findings": [{"id": "x", "severity": "medium", "evil": "y" * 9000}]}, "pwn": 1})
    assert "pwn" not in str(out) and "evil" not in str(out)

def test_retrieve_csp():
    hits = kb.retrieve("how do I fix the csp finding", ())
    assert hits and hits[0]["id"] == "csp"

def test_answer_falls_back_without_key(monkeypatch):
    monkeypatch.delenv("GROQ_API_KEY", raising=False)
    monkeypatch.delenv("ASSISTANT_API_KEY", raising=False)
    r = assistant.answer("what is csp?", None, "en")
    assert r["backend"] == "builtin" and r["answer"]

def test_shipped_model_scores_samples():
    import json
    from eip_core.model import AnomalyModel
    m = AnomalyModel(os.path.join(os.path.dirname(__file__), "..", "deploy_site", "api", "model"))
    assert m.metrics["shipped_model"] == "hgb_calibrated"
    for s in m.samples:
        v = m.score(s["events"])
        want = s["label"] == "Anomaly"
        assert (v["verdict"] == "anomalous") == want, (s["block_id"], v["anomaly_probability"], s["label"])

def test_assistant_falls_back_on_groq_429(monkeypatch):
    """Groq free-tier limits tighten Dec 14 (429s likely). A 429 must yield the built-in answer."""
    import urllib.error, io
    monkeypatch.setenv("GROQ_API_KEY", "gsk_test_fake")
    def boom(req, timeout=0):
        raise urllib.error.HTTPError(req.full_url, 429, "Too Many Requests", {"Retry-After": "30"}, io.BytesIO(b'{"error":"rate limited"}'))
    monkeypatch.setattr(assistant.urllib.request, "urlopen", boom)
    r = assistant.answer("why does a csp matter?", None, "en")  # open question -> LLM path
    assert r["backend"] == "builtin" and r["answer"]
    r2 = assistant.answer("what should i fix first?", {"scan": {"findings": [{"id": "hsts-missing", "severity": "medium", "title": "No HSTS header"}]}}, "ta")
    assert r2["backend"] == "builtin" and r2["language"] == "en" and "not answering" in r2["note"]


def test_phish_signal_popular_vs_lookalike():
    from eip_core import phish
    safe = phish.score_url("https://www.google.com/")
    risky = phish.score_url("http://paypal.com.secure-check.tk/")
    assert 0 <= safe["probability"] <= 1 and 0 <= risky["probability"] <= 1
    assert safe["probability"] < 0.2, safe
    assert risky["probability"] > 0.5, risky
    assert safe["label"] == "looks typical"
    r = phish.score_url("https://example.com/")
    assert set(r) >= {"probability", "label", "model_views", "reasons", "what_it_is"}


def test_copilot_header_merge_never_overwrites():
    import json
    from eip_core import copilot
    cur = json.dumps({"rewrites": [1], "headers": [{"source": "/(.*)", "headers": [{"key": "X-Frame-Options", "value": "DENY"}]}]})
    new, added = copilot._vercel_edit(cur, copilot.wanted_headers(None))
    d = json.loads(new)
    keys = [h["key"] for h in d["headers"][0]["headers"]]
    assert "X-Frame-Options" not in added and keys.count("X-Frame-Options") == 1 and d["rewrites"] == [1]
    assert copilot.wanted_headers([{"id": "hsts-missing"}]) == {"Strict-Transport-Security": "max-age=63072000; includeSubDomains"}
    assert copilot.unseal(copilot.seal("x") + "0") is None


def test_copilot_pr_flow_never_writes_default_branch(monkeypatch):
    import base64, json
    from eip_core import copilot
    calls = []
    def fake(token, method, path, body=None):
        calls.append((method, path, body))
        if path == "/repos/o/r":
            return {"default_branch": "main", "permissions": {"push": True}}
        if path.startswith("/repos/o/r/contents/vercel.json"):
            if method == "PUT":
                return {}
            return {"type": "file", "sha": "abc", "encoding": "base64", "content": base64.b64encode(b'{"rewrites": []}').decode()}
        if path.startswith("/repos/o/r/contents/") and method == "GET":
            return None
        if path == "/repos/o/r/git/ref/heads/main":
            return {"object": {"sha": "deadbeef"}}
        if path == "/repos/o/r/pulls":
            return {"html_url": "https://github.com/o/r/pull/1", "number": 1}
        return {}
    monkeypatch.setattr(copilot, "gh", fake)
    p = copilot.plan("t", "o/r", [{"id": "hsts-missing"}, {"id": "csp-missing"}])
    assert [c["path"] for c in p["changes"]] == ["vercel.json"] and p["manual"]
    res = copilot.open_pr("t", "o/r", p, True)
    writes = [c for c in calls if c[0] in ("PUT", "POST")]
    assert all(c[2].get("branch", "x") != "main" and c[2].get("ref", "refs/heads/x") != "refs/heads/main" for c in writes)
    assert res["branch"].startswith("sentinel/") and json.loads(base64.b64decode([c for c in writes if c[0] == "PUT"][0][2]["content"]))["headers"]
