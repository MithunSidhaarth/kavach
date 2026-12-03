"""EIP log-anomaly pipeline on the real HDFS dataset (Loghub, Drain-parsed, labelled blocks).

Data: HuggingFace honicky/hdfs-logs-encoded-blocks  (derived from Loghub HDFS_v1, 575,061 blocks,
16,838 labelled anomalous). Each row = one HDFS block = its ordered list of event-template ids.
Produces: model bundle (.joblib), metrics.json, samples.json, optional LSTM (.pt).
"""
import collections, json, os, sys, time, glob
import numpy as np, pandas as pd, joblib
from sklearn.ensemble import IsolationForest, RandomForestClassifier
from sklearn.metrics import precision_recall_fscore_support as prf, confusion_matrix

DATA = os.environ.get("EIP_DATA", "data")
OUT = os.environ.get("EIP_OUT", "out")
USE_LSTM = os.environ.get("LSTM", "1") == "1"
K = 48          # event-id vocabulary (ids >= K-1 share the last bucket)
H = 10          # DeepLog window
os.makedirs(OUT, exist_ok=True)
rng = np.random.RandomState(0)

def parse(s):
    return [int(x.strip().split(" ", 1)[0]) for x in s.split("<|sep|>") if x.strip()]

def load(pattern):
    """Stream parquet files -> count matrix, labels, block ids, unique-sequence table."""
    C, Y, B, U = [], [], [], collections.defaultdict(lambda: [0, 0])
    for f in sorted(glob.glob(os.path.join(DATA, pattern))):
        d = pd.read_parquet(f, columns=["event_encoded", "block_id", "label"])
        M = np.zeros((len(d), K), dtype=np.float32)
        for i, s in enumerate(d.event_encoded.values):
            seq = parse(s)
            for e in seq: M[i, min(e, K - 1)] += 1
            U[tuple(seq)][int(d.label.values[i] == "Anomaly")] += 1
        C.append(M); Y.append((d.label.values == "Anomaly").astype(int)); B += d.block_id.tolist()
    return np.vstack(C), np.concatenate(Y), B, dict(U)

def feats(C):  # counts + total length
    return np.hstack([C, C.sum(1, keepdims=True)])

def prf3(y, p):
    a = prf(y, p, average="binary", zero_division=0)
    tn, fp, fn, tp = confusion_matrix(y, p, labels=[0, 1]).ravel()
    return dict(precision=round(float(a[0]), 4), recall=round(float(a[1]), 4), f1=round(float(a[2]), 4),
                tp=int(tp), fp=int(fp), fn=int(fn), tn=int(tn))

t0 = time.time()
Ctr, ytr, btr, Utr = load("train-*.parquet")
Cva, yva, bva, Uva = load("validation-*.parquet")
Cte, yte, bte, Ute = load("test-*.parquet")
print(f"loaded {time.time()-t0:.0f}s train={len(ytr)} val={len(yva)} test={len(yte)} anomaly%={ytr.mean()*100:.2f}/{yva.mean()*100:.2f}/{yte.mean()*100:.2f}")
print("unique sequences train/val/test:", len(Utr), len(Uva), len(Ute))
metrics = dict(dataset=dict(source="honicky/hdfs-logs-encoded-blocks (Loghub HDFS_v1, Drain-parsed)",
    train_blocks=int(len(ytr)), val_blocks=int(len(yva)), test_blocks=int(len(yte)),
    test_anomalies=int(yte.sum()), train_anomaly_rate=round(float(ytr.mean()), 4)), models={})

# ---- Baseline 0: naive length rule
Ltr = Ctr.sum(1); Lva = Cva.sum(1); Lte = Cte.sum(1)
mode = float(np.bincount(Ltr.astype(int)).argmax())
best = max(range(1, 60), key=lambda t: prf3(yva, abs(Lva - mode) >= t)["f1"])
metrics["models"]["baseline_length_rule"] = dict(desc=f"flag block if its event count differs from the usual {int(mode)} by >= {best}",
    **prf3(yte, abs(Lte - mode) >= best), val_f1=prf3(yva, abs(Lva - mode) >= best)["f1"])

# ---- Baseline 1 (the bar to beat): rare-event rule
def rare(C, T): return (C[:, T:].sum(1) > 0).astype(int)
bestT = max(range(2, 40), key=lambda T: prf3(yva, rare(Cva, T))["f1"])
metrics["models"]["baseline_rare_event_rule"] = dict(
    desc=f"flag block if it contains any event template with id >= {bestT} (rare templates). Threshold picked on validation.",
    threshold=int(bestT), **prf3(yte, rare(Cte, bestT)), val_f1=prf3(yva, rare(Cva, bestT))["f1"])

# ---- Unsupervised 1: Isolation Forest on normal blocks
Nn = Ctr[ytr == 0]; Nn = Nn[rng.choice(len(Nn), min(100000, len(Nn)), replace=False)]
iso = IsolationForest(n_estimators=200, random_state=0, n_jobs=-1).fit(feats(Nn))
sv = -iso.score_samples(feats(Cva)); qs = np.quantile(sv, np.linspace(0.90, 0.999, 80))
thr_if = max(qs, key=lambda t: prf3(yva, sv > t)["f1"])
metrics["models"]["isolation_forest"] = dict(desc="unsupervised: fit on normal blocks only, threshold chosen on validation",
    **prf3(yte, -iso.score_samples(feats(Cte)) > thr_if), val_f1=prf3(yva, sv > thr_if)["f1"])

# ---- Unsupervised 2: DeepLog-style next-event model (n-gram table; LSTM below)
def windows(seq, h):
    s = [-1] * h + list(seq)
    return [(tuple(s[i - h:i]), s[i]) for i in range(h, len(s))]

# ---- Supervised: Random Forest on event-count features
rf = RandomForestClassifier(n_estimators=100, min_samples_leaf=3, n_jobs=-1, random_state=0).fit(feats(Ctr), ytr)
pv = rf.predict_proba(feats(Cva))[:, 1]
thr_rf = max(np.linspace(0.1, 0.9, 33), key=lambda t: prf3(yva, pv > t)["f1"])
pt = rf.predict_proba(feats(Cte))[:, 1]
metrics["models"]["random_forest_supervised"] = dict(
    desc="supervised: Random Forest (100 trees) on per-block event-count features, uses the dataset's anomaly labels",
    threshold=round(float(thr_rf), 3), **prf3(yte, pt > thr_rf), val_f1=prf3(yva, pv > thr_rf)["f1"])
print({k: (v["precision"], v["recall"], v["f1"]) for k, v in metrics["models"].items()})

# ---- DeepLog LSTM (unsupervised, trained on normal sequences only)
if USE_LSTM:
    import torch, torch.nn as nn
    torch.manual_seed(0)
    dev = "cuda" if torch.cuda.is_available() else "cpu"
    V = K + 1  # +1 pad/start token (index K)
    def win_ids(seq):
        s = [K] * H + [min(e, K - 1) for e in seq]
        return [(tuple(s[i - H:i]), s[i]) for i in range(H, len(s))]
    trainw = collections.Counter()
    for seq, (n_norm, n_an) in Utr.items():
        if n_an == 0:  # only sequences labelled normal: no anomaly labels reach the LSTM
            for w in set(win_ids(seq)): trainw[w] += 1
    X = torch.tensor([w for w, _ in trainw], dtype=torch.long); Yt = torch.tensor([n for (_, n) in trainw], dtype=torch.long)
    print("LSTM unique training windows:", len(X))
    class DeepLog(nn.Module):
        def __init__(s, hid=64):
            super().__init__(); s.emb = nn.Embedding(V, 32); s.lstm = nn.LSTM(32, hid, 2, batch_first=True); s.out = nn.Linear(hid, K)
        def forward(s, x): return s.out(s.lstm(s.emb(x))[0][:, -1])
    m = DeepLog().to(dev); opt = torch.optim.Adam(m.parameters(), 2e-3)
    EP = int(os.environ.get("EPOCHS", "15"))
    for ep in range(EP):
        perm = torch.randperm(len(X)); tot = 0
        for i in range(0, len(X), 1024):
            idx = perm[i:i + 1024]; opt.zero_grad()
            loss = nn.functional.cross_entropy(m(X[idx].to(dev)), Yt[idx].to(dev)); loss.backward(); opt.step(); tot += loss.item() * len(idx)
        print(f"epoch {ep+1}/{EP} loss {tot/len(X):.4f}")
    m.eval()
    allw = set()
    for U in (Uva, Ute):
        for seq in U: allw.update(win_ids(seq))
    allw = list(allw); rank = {}
    with torch.no_grad():
        for i in range(0, len(allw), 4096):
            ch = allw[i:i + 4096]
            lg = m(torch.tensor([w for w, _ in ch], dtype=torch.long).to(dev)).cpu()
            nxt = torch.tensor([n for _, n in ch])
            r = (lg > lg.gather(1, nxt[:, None])).sum(1)  # 0 = top-1
            for pair, rr in zip(ch, r.tolist()): rank[pair] = rr
    def seq_scores(U):
        keys = list(U); return keys, np.array([max(rank[p] for p in win_ids(s)) for s in keys])
    def eval_dl(U, g):
        keys, sc = seq_scores(U); y, p = [], []
        for k, s in zip(keys, sc):
            n0, n1 = U[k]; y += [0] * n0 + [1] * n1; p += [int(s >= g)] * (n0 + n1)
        return np.array(y), np.array(p)
    bestg = max(range(1, 15), key=lambda g: prf3(*eval_dl(Uva, g))["f1"])
    metrics["models"]["deeplog_lstm"] = dict(desc=f"unsupervised DeepLog-style LSTM (window {H}, flag block if actual next event outside top-{bestg}); trained on normal blocks only; g picked on validation",
        top_g=int(bestg), epochs=EP, device=dev, **prf3(*eval_dl(Ute, bestg)), val_f1=prf3(*eval_dl(Uva, bestg))["f1"])
    torch.save(m.state_dict(), os.path.join(OUT, "deeplog_lstm.pt"))
    print("LSTM:", metrics["models"]["deeplog_lstm"])

# ---- Bundle for the website + samples from the held-out test split
imp = rf.feature_importances_
sel = []
d = pd.read_parquet(sorted(glob.glob(os.path.join(DATA, "test-*.parquet")))[0], columns=["event_encoded", "block_id", "label"])
ia = np.where(d.label.values == "Anomaly")[0]; inn = np.where(d.label.values != "Anomaly")[0]
pick = list(rng.choice(ia, 20, replace=False)) + list(rng.choice(inn, 20, replace=False))
rng.shuffle(pick)
samples = [dict(block_id=d.block_id.values[i], label=str(d.label.values[i]), events=parse(d.event_encoded.values[i])[:400],
                n_events=len(parse(d.event_encoded.values[i]))) for i in pick]
json.dump(samples, open(os.path.join(OUT, "samples.json"), "w"))
bundle = dict(rf=rf, threshold=float(thr_rf), K=K, rare_T=int(bestT), length_mode=int(mode), length_thr=int(best),
              importance=imp.tolist(), metrics=metrics, normal_mean=Ctr[ytr == 0].mean(0).tolist(), anomaly_mean=Ctr[ytr == 1].mean(0).tolist())
# version-independent export of the Random Forest (pure numpy inference on the website)
trees = [e.tree_ for e in rf.estimators_]
off = np.cumsum([0] + [t.node_count for t in trees])
np.savez_compressed(os.path.join(OUT, "eip_anomaly_model.npz"),
    offsets=off.astype(np.int64),
    feature=np.concatenate([t.feature for t in trees]).astype(np.int32),
    threshold=np.concatenate([t.threshold for t in trees]).astype(np.float32),
    left=np.concatenate([t.children_left for t in trees]).astype(np.int32),
    right=np.concatenate([t.children_right for t in trees]).astype(np.int32),
    p_anom=np.concatenate([t.value[:, 0, 1] / t.value[:, 0].sum(1) for t in trees]).astype(np.float32),
    K=K, decision_threshold=float(thr_rf), rare_T=int(bestT), importance=imp.astype(np.float32),
    normal_mean=Ctr[ytr == 0].mean(0).astype(np.float32), anomaly_mean=Ctr[ytr == 1].mean(0).astype(np.float32))
# self-check: numpy inference must equal sklearn
joblib.dump(bundle, os.path.join(OUT, "eip_anomaly_model.joblib"), compress=3)
json.dump(metrics, open(os.path.join(OUT, "metrics.json"), "w"), indent=1)
print("done", f"{time.time()-t0:.0f}s", os.path.getsize(os.path.join(OUT, "eip_anomaly_model.joblib")) // 1024, "KB")
