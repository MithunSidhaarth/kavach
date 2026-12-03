import collections, json, os, time, glob
import numpy as np, pandas as pd
DATA="/tmp/hdfs"; OUT="/tmp/w/train/out_v2"; K=48
os.makedirs(OUT, exist_ok=True)
def parse(s): return [int(x.strip().split(" ",1)[0]) for x in s.split("<|sep|>") if x.strip()]
def load(pattern):
    C,Y,S=[],[],[]
    for f in sorted(glob.glob(os.path.join(DATA,pattern))):
        d=pd.read_parquet(f,columns=["event_encoded","label"])
        seqs=[parse(s) for s in d.event_encoded.values]
        M=np.zeros((len(d),K),dtype=np.float32)
        for i,seq in enumerate(seqs):
            for e in seq: M[i,min(e,K-1)]+=1
        C.append(M); Y.append((d.label.values=="Anomaly").astype(int)); S+=seqs
    return np.vstack(C),np.concatenate(Y),S
t0=time.time()
Ctr,ytr,Str=load("train-*.parquet"); Cva,yva,Sva=load("validation-*.parquet"); Cte,yte,Ste=load("test-*.parquet")
print(f"load {time.time()-t0:.0f}s {len(ytr)}/{len(yva)}/{len(yte)}",flush=True)
seen={}
for s,y in zip(Str,ytr): seen.setdefault(tuple(s),set()).add(int(y))
conf=sum(1 for v in seen.values() if len(v)>1)
te_seen=np.array([tuple(s) in seen for s in Ste])
audit=dict(unique_train_sequences=len(seen),train_seqs_with_conflicting_labels=conf,
 test_blocks_with_sequence_seen_in_train=int(te_seen.sum()),test_blocks=len(yte),
 note="blocks are the split unit; identical sequences across splits are reported, and the unseen-sequence subset is scored separately")
print("audit:",audit,flush=True)
trans=np.zeros((K,K),dtype=np.uint8)
for s in Str:
    b=[min(e,K-1) for e in s]
    for a,c in zip(b,b[1:]): trans[a,c]=1
def feats2(C,S):
    n=len(S); rows=np.zeros((n,K+8),dtype=np.float32)
    for i,s in enumerate(S):
        c=C[i]; b=[min(e,K-1) for e in s]
        distinct=float((c>0).sum()); total=c.sum()
        unseen_tr=sum(1 for a,cc in zip(b,b[1:]) if not trans[a,cc])
        run=mrun=1
        for a,cc in zip(b,b[1:]):
            run=run+1 if cc==a else 1; mrun=max(mrun,run)
        rows[i]=np.append(c,[total,distinct,unseen_tr,unseen_tr/max(1,len(b)-1),b[0] if b else 0,b[-1] if b else 0,mrun,len(b)-distinct])
    return rows
Ftr,Fva,Fte=feats2(Ctr,Str),feats2(Cva,Sva),feats2(Cte,Ste)
print("feats",Ftr.shape,f"{time.time()-t0:.0f}s",flush=True)
np.savez_compressed(os.path.join(OUT,"data.npz"),Ctr=Ctr,ytr=ytr,Cva=Cva,yva=yva,Cte=Cte,yte=yte,Ftr=Ftr,Fva=Fva,Fte=Fte,unseen=~te_seen,trans=trans)
json.dump(audit,open(os.path.join(OUT,"audit.json"),"w"))
print("stage1 done",f"{time.time()-t0:.0f}s",flush=True)
