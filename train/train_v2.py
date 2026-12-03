"""Model v2: stronger supervised models on richer features, calibration, leakage audit.
Same data/splits as v1 (HF honicky/hdfs-logs-encoded-blocks). Runtime export stays pure numpy."""
import collections, json, os, time, glob
import numpy as np, pandas as pd
from sklearn.ensemble import RandomForestClassifier, HistGradientBoostingClassifier
from sklearn.isotonic import IsotonicRegression
from sklearn.metrics import precision_recall_fscore_support as prf, confusion_matrix, brier_score_loss

DATA = "/tmp/hdfs"
OUT = "/tmp/w/train/out_v2"
K = 48
os.makedirs(OUT, exist_ok=True)
rng = np.random.RandomState(0)

def parse(s):
    return [int(x.strip().split(" ", 1)[0]) for x in s.split("\xdf") if x.strip()]

def load(pattern):
    C, Y, S = [], [], []
    for f in sorted(glob.glob(os.path.join(DATA, pattern))):
        d = pd.read_parquet(f, columns=["event_encoded", "label"])
        seqs = [parse(s) for s in d.event_encoded.values]
        M = np.zeros((len(d), K), dtype=np.float32)
        for i, seq in enumerate(seqs):
            for e in seq: M[i, min(e, K-1)] += 1
        C.append(M); Y.append((d.label.values == "Anomaly").astype(int)); S += seqs
    return np.vstack(C), np.concatenate(Y), S

def prf3(y, p):
    a = prf(y, p, average="binary", zero_division=0)
    tn, fp, fn, tp = confusion_matrix(y, p, labels=[0, 1]).ravel()
    return dict(precision=round(float(a[0]),4), recall=round(float(a[1]),4), f1=round(float(a[2]),4),
                tp=int(tp), fp=int(fp), fn=int(fn), tn=int(tn))

t0 = time.time()
Ctr, ytr, Str = load("train-*.parquet")
Cva, yva, Sva = load("validation-*.parquet")
Cte, yte, Ste = load("test-*.parquet")
print(f"load {time.time()-t0:.0f}s  tr/val/te = {len(ytr)}/{len(yva)}/{len(yte)}")

# ---------- leakage / overlap audit (reported, not hidden)
seen = {}
for s, y in zip(Str, ytr): seen.setdefault(tuple(s), set()).add(int(y))
conf = sum(1 for v in seen.values() if len(v) > 1)
te_seen = sum(1 for s in Ste if tuple(s) in seen)
audit = dict(unique_train_sequences=len(seen), train_seqs_with_conflicting_labels=conf,
             test_blocks_with_sequence_seen_in_train=int(te_seen), test_blocks=len(yte),
             note="blocks are the split unit; identical sequences across splits are reported, and the unseen-sequence subset is scored separately")
print("audit:", audit)

# ---------- v2 features (must be reproducible at runtime from the event list alone)
# Markov transition table from ALL training blocks (unsupervised: labels not used for the table)
trans = np.zeros((K, K), dtype=np.uint8)
for s in Str:
    b = [min(e, K-1) for e in s]
    for a, c in zip(b, b[1:]): trans[a, c] = 1

def feats2(C, S):
    n = len(S); rows = np.zeros((n, K + 8), dtype=np.float32)
    for i, s in enumerate(S):
        c = C[i]; b = [min(e, K-1) for e in s]
        distinct = float((c > 0).sum()); total = c.sum()
        unseen_tr = sum(1 for a, cc in zip(b, b[1:]) if not trans[a, cc])
        run = mrun = 1
        for a, cc in zip(b, b[1:]):
            run = run + 1 if cc == a else 1; mrun = max(mrun, run)
        rows[i] = np.append(c, [total, distinct, unseen_tr, unseen_tr / max(1, len(b) - 1),
                                b[0] if b else 0, b[-1] if b else 0, mrun, len(b) - distinct])
    return rows

Ftr, Fva, Fte = feats2(Ctr, Str), feats2(Cva, Sva), feats2(Cte, Ste)
print("features v2:", Ftr.shape, f"{time.time()-t0:.0f}s")

metrics = dict(dataset=dict(source="honicky/hdfs-logs-encoded-blocks (Loghub HDFS_v1, Drain-parsed)",
    train_blocks=int(len(ytr)), val_blocks=int(len(yva)), test_blocks=int(len(yte)),
    test_anomalies=int(yte.sum()), train_anomaly_rate=round(float(ytr.mean()),4)), overlap_audit=audit, models={})

# ---- v1 reference: RF on counts+length (rerun for exact before/after on identical code)
def feats1(C): return np.hstack([C, C.sum(1, keepdims=True)])
rf1 = RandomForestClassifier(n_estimators=100, min_samples_leaf=3, n_jobs=-1, random_state=0).fit(feats1(Ctr), ytr)
pv = rf1.predict_proba(feats1(Cva))[:,1]
t1 = max(np.linspace(0.05, 0.95, 37), key=lambda t: prf3(yva, pv > t)["f1"])
pt = rf1.predict_proba(feats1(Cte))[:,1]
metrics["models"]["random_forest_v1_rerun"] = dict(desc="v1 model rerun: RF(100) on event counts + length, threshold tuned on validation",
    threshold=round(float(t1),3), **prf3(yte, pt > t1), val_f1=prf3(yva, pv > t1)["f1"], brier=round(float(brier_score_loss(yte, pt)),5))
print("v1 rerun done", f"{time.time()-t0:.0f}s")

# ---- RF v2 on the richer features
rf2 = RandomForestClassifier(n_estimators=200, min_samples_leaf=2, n_jobs=-1, random_state=0).fit(Ftr, ytr)
pv2 = rf2.predict_proba(Fva)[:,1]
t2 = max(np.linspace(0.05, 0.95, 73), key=lambda t: prf3(yva, pv2 > t)["f1"])
pt2 = rf2.predict_proba(Fte)[:,1]
metrics["models"]["random_forest_v2"] = dict(desc="RF(200) on counts + length + distinct + Markov-surprise + boundary/run features, threshold tuned on validation",
    threshold=round(float(t2),3), **prf3(yte, pt2 > t2), val_f1=prf3(yva, pv2 > t2)["f1"], brier=round(float(brier_score_loss(yte, pt2)),5))
print("rf2 done", f"{time.time()-t0:.0f}s")

# ---- HistGradientBoosting (strong tabular baseline)
hgb = HistGradientBoostingClassifier(max_iter=400, learning_rate=0.08, early_stopping=True, random_state=0).fit(Ftr, ytr)
pvh = hgb.predict_proba(Fva)[:,1]
th = max(np.linspace(0.05, 0.95, 73), key=lambda t: prf3(yva, pvh > t)["f1"])
pth = hgb.predict_proba(Fte)[:,1]
metrics["models"]["hist_gradient_boosting"] = dict(desc="HGB(400, early stop) on v2 features, threshold tuned on validation",
    threshold=round(float(th),3), **prf3(yte, pth > th), val_f1=prf3(yva, pvh > th)["f1"], brier=round(float(brier_score_loss(yte, pth)),5))
print("hgb done", f"{time.time()-t0:.0f}s")

# ---- Calibrated soft-vote ensemble (isotonic on validation), threshold tuned on validation
pe_va = (pv2 + pvh) / 2; pe_te = (pt2 + pth) / 2
iso = IsotonicRegression(out_of_bounds="clip").fit(pe_va, yva)
cv, ct = iso.predict(pe_va), iso.predict(pe_te)
te_thr = max(np.linspace(0.05, 0.95, 73), key=lambda t: prf3(yva, cv > t)["f1"])
metrics["models"]["ensemble_calibrated"] = dict(desc="soft vote RF v2 + HGB, isotonic-calibrated on validation, threshold tuned on validation",
    threshold=round(float(te_thr),3), **prf3(yte, ct > te_thr), val_f1=prf3(yva, cv > te_thr)["f1"], brier=round(float(brier_score_loss(yte, ct)),5))
print("ensemble done", f"{time.time()-t0:.0f}s")

# ---- honest harder slice: test blocks whose exact sequence was NOT in train
unseen = np.array([tuple(s) not in seen for s in Ste])
metrics["unseen_sequence_subset"] = dict(test_blocks=int(unseen.sum()), anomalies=int(yte[unseen].sum()),
    rf_v2=prf3(yte[unseen], pt2[unseen] > t2), ensemble_calibrated=prf3(yte[unseen], ct[unseen] > te_thr))
print("unseen subset:", metrics["unseen_sequence_subset"])

json.dump(metrics, open(os.path.join(OUT, "metrics_v2.json"), "w"), indent=1)
import joblib; joblib.dump(rf2, os.path.join(OUT, "rf2.joblib")); np.save(os.path.join(OUT, "trans.npy"), trans)
print("saved", f"{time.time()-t0:.0f}s total")
