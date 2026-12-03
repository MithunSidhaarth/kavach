import json, os, time, numpy as np
from sklearn.ensemble import RandomForestClassifier
from sklearn.metrics import precision_recall_fscore_support as prf, confusion_matrix, brier_score_loss
OUT="/tmp/w/train/out_v2"
d=np.load(os.path.join(OUT,"data.npz"))
Ctr,ytr,Cva,yva,Cte,yte,Ftr,Fva,Fte=d["Ctr"],d["ytr"],d["Cva"],d["yva"],d["Cte"],d["yte"],d["Ftr"],d["Fva"],d["Fte"]
def prf3(y,p):
    a=prf(y,p,average="binary",zero_division=0); tn,fp,fn,tp=confusion_matrix(y,p,labels=[0,1]).ravel()
    return dict(precision=round(float(a[0]),4),recall=round(float(a[1]),4),f1=round(float(a[2]),4),tp=int(tp),fp=int(fp),fn=int(fn),tn=int(tn))
def feats1(C): return np.hstack([C,C.sum(1,keepdims=True)])
t0=time.time(); M={}
rf1=RandomForestClassifier(n_estimators=100,min_samples_leaf=3,n_jobs=-1,random_state=0).fit(feats1(Ctr),ytr)
pv=rf1.predict_proba(feats1(Cva))[:,1]
t1=max(np.linspace(0.05,0.95,37),key=lambda t: prf3(yva,pv>t)["f1"])
pt=rf1.predict_proba(feats1(Cte))[:,1]
M["random_forest_v1_rerun"]=dict(desc="v1 model rerun: RF(100) on event counts + length, threshold tuned on validation",
 threshold=round(float(t1),3),**prf3(yte,pt>t1),val_f1=prf3(yva,pv>t1)["f1"],brier=round(float(brier_score_loss(yte,pt)),5))
print("v1 rerun",f"{time.time()-t0:.0f}s",flush=True)
rf2=RandomForestClassifier(n_estimators=200,min_samples_leaf=2,n_jobs=-1,random_state=0).fit(Ftr,ytr)
pv2=rf2.predict_proba(Fva)[:,1]
t2=max(np.linspace(0.05,0.95,73),key=lambda t: prf3(yva,pv2>t)["f1"])
pt2=rf2.predict_proba(Fte)[:,1]
M["random_forest_v2"]=dict(desc="RF(200) on counts + length + distinct + Markov-surprise + boundary/run features, threshold tuned on validation",
 threshold=round(float(t2),3),**prf3(yte,pt2>t2),val_f1=prf3(yva,pv2>t2)["f1"],brier=round(float(brier_score_loss(yte,pt2)),5))
print("rf2",f"{time.time()-t0:.0f}s",flush=True)
import joblib; joblib.dump(rf2,os.path.join(OUT,"rf2.joblib"))
np.save(os.path.join(OUT,"pv2.npy"),pv2); np.save(os.path.join(OUT,"pt2.npy"),pt2)
json.dump(M,open(os.path.join(OUT,"m_stage2.json"),"w"),indent=1)
print("stage2 done",f"{time.time()-t0:.0f}s",flush=True)
