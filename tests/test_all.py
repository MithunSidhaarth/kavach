#!/usr/bin/env python3
"""Unit + policy tests. Run from the project root: python3 tests/test_all.py"""
import os
import sys

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))

from eip.advisory import AdvisoryDB
from eip.assets import load_registry
from eip.logs import RareEventBaseline, OccurrenceLogReg, tune_threshold, evaluate_at_threshold
from eip.scanner import guard_target, TargetError
from eip.triage import classify_asset, order_queue, reorder_sensitivity_test

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
DATA = os.path.join(ROOT, "data")
DEMO = os.path.join(ROOT, "demo")

passed = []


def check(name, cond, detail=""):
    assert cond, f"FAIL: {name} {detail}"
    passed.append(name)
    print(f"  ok  {name}")


# --- advisory matching -------------------------------------------------------
db = AdvisoryDB(DATA)
rep = db.component_report("jquery", "1.12.4")
cves = {c["cve"] for a in rep["advisories"] for c in a["cves"]}
check("jquery 1.12.4 matches known CVEs", "CVE-2020-11023" in cves, str(cves))
check("jquery 1.12.4 KEV hit is real (catalog)", any(
    c["kev_listed"] for a in rep["advisories"] for c in a["cves"]))
check("modern jquery 3.7.1 -> unknown, not clean", db.component_report("jquery", "3.7.1")["status"] == "unknown")
enriched = db.enrich_cve("CVE-2021-44228")
check("fixture CVE is KEV-listed in the real catalog", enriched["kev_listed"] is True)
check("EPSS enrichment present", isinstance(enriched["epss_score"], float))

# --- loopback guard -----------------------------------------------------------
try:
    guard_target("http://example.com/")
    raised = False
except TargetError:
    raised = True
check("scanner refuses non-loopback targets", raised)
guard_target("http://127.0.0.1:9001/")
guard_target("http://localhost:1/")
check("scanner accepts loopback", True)

# --- registry -----------------------------------------------------------------
reg = load_registry(os.path.join(DEMO, "assets.json"))
check("registry loads 5 assets", len(reg) == 5)

# --- log models ----------------------------------------------------------------
train = [["E1", "E2", "E3"], ["E1", "E2"], ["E1", "E2", "E3"], ["E4", "E5"]]
labels = [0, 0, 0, 1]
base = RareEventBaseline().fit(train)
check("baseline scores anomalous trace higher",
      base.score(["E4", "E5"]) > base.score(["E1", "E2"]))
check("baseline treats unseen template as maximally rare", base.score(["E9"]) == 1.0)
cand = OccurrenceLogReg().fit(train, labels)
check("logreg drops out-of-vocab events without crashing",
      0.0 <= cand.scores([["E9", "E1"]])[0] <= 1.0)
thr = tune_threshold(base.scores(train), labels, grid=5)
m = evaluate_at_threshold(base.scores(train), labels, thr)
check("metrics dict complete", all(k in m for k in
      ("precision", "recall", "f1", "pr_auc", "fp_per_10k")))

# --- triage: declared tiers, lexicographic order, reorder insensitivity --------
def adv(kev=False, epss=None):
    return [{"summary": "x", "cves": [{"kev_listed": kev, "epss_score": epss}]}]

def anom(active):
    return {"active": active, "score": 1.0, "window": "w"} if active else \
           {"active": False, "score": 0.0, "window": "w"}

entries = [
    classify_asset("a", adv(kev=True, epss=0.9), anom(True), []),     # T1
    classify_asset("c", adv(epss=0.9), anom(True), []),               # T2
    classify_asset("b", adv(kev=True, epss=0.9), anom(False), []),    # T3
    classify_asset("d", [], anom(True), []),                          # T4
    classify_asset("e", adv(epss=0.9), anom(False), []),              # T5
    classify_asset("f", adv(epss=0.1), anom(False), []),              # T6
    classify_asset("g", [], anom(False), [{"type": "missing_csp"}]),  # T7
    classify_asset("h", [], anom(False), []),                         # T8
]
tiers = {e["asset_id"]: e["tier"] for e in entries}
check("tiers resolve as declared", tiers == {"a": "T1", "c": "T2", "b": "T3",
      "d": "T4", "e": "T5", "f": "T6", "g": "T7", "h": "T8"}, str(tiers))
q = order_queue(entries)
check("queue order is lexicographic by tier",
      [e["tier"] for e in q] == ["T1", "T2", "T3", "T4", "T5", "T6", "T7", "T8"])
check("every queue entry carries rule_id + reasons",
      all(e["rule_id"] and e["reasons"] for e in q))
check("reorder sensitivity: shuffled inputs produce identical ranking",
      reorder_sensitivity_test(entries) is True)

print(f"\n{len(passed)} tests passed")
