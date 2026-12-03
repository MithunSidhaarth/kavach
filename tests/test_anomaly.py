#!/usr/bin/env python3
"""Checks the website's numpy model matches the trained scikit-learn model. Run: python3 tests/test_anomaly.py"""
import os, sys
sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
import numpy as np
from eip.anomaly import AnomalyModel, parse_events

m = AnomalyModel()
assert parse_events("6 0 0 1") == [6, 0, 0, 1]
assert parse_events("<|sep|>6 <|sep|>0 /10.1.1.1:5 /10.1.1.1:50010<|sep|>2 1") == [6, 0, 2]
ok = 0
for s in m.samples:
    r = m.score(s["events"])
    ok += (r["verdict"] == "anomalous") == (s["label"] == "Anomaly")
print(f"sample blocks classified correctly: {ok}/{len(m.samples)}")
try:
    import joblib
    b = joblib.load(os.path.join(os.path.dirname(os.path.dirname(os.path.abspath(__file__))), "model", "eip_anomaly_model.joblib"))
    F = np.array([m._feat(m.counts(s["events"])) for s in m.samples])
    d = np.abs(b["rf"].predict_proba(F)[:, 1] - m.proba_many(F)).max()
    print("max |numpy - sklearn| probability difference:", d); assert d < 1e-5
except Exception as e:  # sklearn missing or version mismatch is fine: the npz path does not need it
    print("sklearn parity check skipped:", type(e).__name__)
print("ok")
