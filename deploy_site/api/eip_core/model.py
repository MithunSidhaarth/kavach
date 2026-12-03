"""Log-anomaly model v2 for the investigation platform (HDFS block sequences).

Pure numpy inference, no scikit-learn at runtime. The shipped model is a
histogram gradient-boosting classifier (202 trees, 56 features) with isotonic
calibration, exported to model/eip_anomaly_model.npz and re-implemented here.
Training (train/stage1-4.py) verifies this numpy path against sklearn to <1e-8.

Features (v2): per-block event-template counts (48 buckets) + total length +
distinct templates + Markov-surprise (transitions never seen in training) +
first/last template + longest repeat run + repeats. All computed from the
block's event list alone, so runtime and training stay in sync.
"""
import json
import os
import re

import numpy as np

ROOT = os.path.dirname(os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
MODEL_DIR = os.path.join(ROOT, "api", "model") if os.path.isdir(os.path.join(ROOT, "api", "model")) else os.path.join(ROOT, "model")


class AnomalyModel:
    def __init__(self, model_dir=MODEL_DIR):
        z = np.load(os.path.join(model_dir, "eip_anomaly_model.npz"))
        self.off = z["offsets"] if "offsets" in z else z["off"]
        self.feature, self.threshold = z["feature"], z["threshold"]
        self.left, self.right = z["left"], z["right"]
        self.leaf_value = z["leaf_value"]
        self.baseline = float(z["baseline"][0])
        self.iso_x, self.iso_y = z["iso_x"], z["iso_y"]
        self.decision = float(z["decision_threshold"][0])
        self.trans = z["trans"]
        self.K = int(z["K"][0]) if z["K"].ndim else int(z["K"])
        self.rare_T = int(z["rare_T"][0]) if z["rare_T"].ndim else int(z["rare_T"])
        self.normal_mean, self.anomaly_mean = z["normal_mean"], z["anomaly_mean"]
        with open(os.path.join(model_dir, "metrics.json"), encoding="utf-8") as f:
            self.metrics = json.load(f)
        with open(os.path.join(model_dir, "samples.json"), encoding="utf-8") as f:
            self.samples = json.load(f)

    # ---- features (must match train/stage1.py feats2 exactly)
    def _feat(self, events):
        b = [min(int(e), self.K - 1) for e in events]
        c = np.zeros(self.K, dtype=np.float32)
        for e in b:
            c[e] += 1
        distinct = float((c > 0).sum())
        total = float(c.sum())
        unseen = sum(1 for a, cc in zip(b, b[1:]) if not self.trans[a, cc])
        run = mrun = 1
        for a, cc in zip(b, b[1:]):
            run = run + 1 if cc == a else 1
            mrun = max(mrun, run)
        return np.append(c, [total, distinct, float(unseen), unseen / max(1, len(b) - 1),
                             b[0] if b else 0, b[-1] if b else 0, mrun, total - distinct]).astype(np.float32)

    # ---- model: HGB raw score -> sigmoid -> isotonic calibration
    def proba_many(self, F):
        """F: (n, K+8) feature rows -> calibrated anomaly probability per row."""
        F = np.asarray(F, dtype=np.float32)
        raw = np.full(len(F), self.baseline, dtype=np.float64)
        n_trees = len(self.off) - 1
        for t in range(n_trees):
            a, b = self.off[t], self.off[t + 1]
            lf, rt = self.left[a:b], self.right[a:b]
            feat, thr, vv = self.feature[a:b], self.threshold[a:b], self.leaf_value[a:b]
            node = np.zeros(len(F), dtype=np.int64)
            for _ in range(64):
                isleaf = lf[node] == 0
                if isleaf.all():
                    break
                f = np.where(isleaf, 0, feat[node])
                go = F[np.arange(len(F)), f] <= thr[node]
                node = np.where(isleaf, node, np.where(go, lf[node], rt[node]))
            raw += vv[node]
        p = 1.0 / (1.0 + np.exp(-raw))
        return np.interp(p, self.iso_x, self.iso_y)

    def score(self, events):
        b = [min(int(e), self.K - 1) for e in events]
        c = np.zeros(self.K, dtype=np.float32)
        for e in b:
            c[e] += 1
        prob = float(self.proba_many(self._feat(events)[None, :])[0])
        # evidence: how much does the score drop if one event type is removed from the block?
        present = [i for i in range(self.K) if c[i] > 0]
        rows = [self._feat([e for e in b if e != i]) for i in present]
        drops = {}
        if rows:
            pr = self.proba_many(np.array(rows))
            drops = {i: float(prob - p) for i, p in zip(present, pr)}
        evidence = []
        for i in present:
            expected = float(self.normal_mean[i])
            evidence.append({
                "event": i if i < self.K - 1 else f"{i}+",
                "count": int(c[i]),
                "normal_avg": round(expected, 2),
                "score_drop_if_removed": round(drops.get(i, 0.0), 4),
                "rare_template": i >= self.rare_T,
            })
        evidence.sort(key=lambda e: (-e["score_drop_if_removed"], -e["count"]))
        rare_hit = bool((c[self.rare_T:] > 0).any())
        return {
            "n_events": int(c.sum()),
            "anomaly_probability": round(prob, 4),
            "verdict": "anomalous" if prob >= self.decision else "normal",
            "decision_threshold": round(self.decision, 3),
            "baseline_rare_event_rule": {"verdict": "anomalous" if rare_hit else "normal",
                                          "rule": f"contains an event template with id >= {self.rare_T}"},
            "evidence": evidence[:8],
            "counts": [int(x) for x in c],
        }


_NUM = re.compile(r"-?\d+")


def parse_events(payload):
    """Accept a list of ints, or text: '6 0 0 1 2 ...', '6,0,0,1', or the dataset's '<sep>6 <sep>0 /ip ...'."""
    if isinstance(payload, list):
        return [int(x) for x in payload]
    text = str(payload)
    if "<|sep|>" in text:
        out = []
        for seg in text.split("<|sep|>"):
            seg = seg.strip()
            if seg:
                m = _NUM.match(seg)
                if m:
                    out.append(int(m.group()))
        return out
    return [int(x) for x in _NUM.findall(text)]
