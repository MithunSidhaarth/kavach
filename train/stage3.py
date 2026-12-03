import json, os, time, numpy as np
from sklearn.ensemble import HistGradientBoostingClassifier
from sklearn.isotonic import IsotonicRegression
from sklearn.metrics import precision_recall_fscore_support as prf, confusion_matrix, brier_score_loss
OUT="/tmp/w/train/out_v2"
d=np.load(os.path.join(OUT,"data.npz"))
yva,yte,Ftr,Fva,Fte,unseen=d["yva"],d["yte"],d["Ftr"],d["Fva"],d["Fte"],d["unseen"]
ytr=d["ytr"]
pv2,pt2=np.load(os.path.join(OUT,"pv2.npy")),np.load(os.path.join(OUT,"pt2.npy"))
M=json.load(open(os.path.join(OUT,"m_stage2.json")))
def prf3(y,p):
    a=prf(y,p,average="binary",zero_division=0); tn,fp,fn,tp=confusion_matrix(y,p,labels=[0,1]).ravel()
    return dict(precision=round(float(a[0]),4),recall=round(float(a[1]),4),f1=round(float(a[2]),4),tp=int(tp),fp=int(fp),fn=int(fn),tn=int(tn))
t0=time.time()
hgb=HistGradientBoostingClassifier(max_iter=400,learning_rate=0.08,early_stopping=True,random_state=0).fit(Ftr,ytr)
pvh=hgb.predict_proba(Fva)[:,1]
th=max(np.linspace(0.05,0.95,73),key=lambda t: prf3(yva,pvh>t)["f1"])
pth=hgb.predict_proba(Fte)[:,1]
M["hist_gradient_boosting"]=dict(desc="HGB(400, early stop) on v2 features, threshold tuned on validation",
 threshold=round(float(th),3),**prf3(yte,pth>th),val_f1=prf3(yva,pvh>th)["f1"],brier=round(float(brier_score_loss(yte,pth)),5))
print("hgb",f"{time.time()-t0:.0f}s",flush=True)
pe_va=(pv2+pvh)/2; pe_te=(pt2+pth)/2
iso=IsotonicRegression(out_of_bounds="clip").fit(pe_va,yva)
cv,ct=iso.predict(pe_va),iso.predict(pe_te)
t2=json.load(open(os.path.join(OUT,"m_stage2.json")))["random_forest_v2"]["threshold"]
te=max(np.linspace(0.05,0.95,73),key=lambda t: prf3(yva,cv>t)["f1"])
M["ensemble_calibrated"]=dict(desc="soft vote RF v2 + HGB, isotonic-calibrated on validation, threshold tuned on validation",
 threshold=round(float(te),3),**prf3(yte,ct>te),val_f1=prf3(yva,cv>te)["f1"],brier=round(float(brier_score_loss(yte,ct)),5))
M_unseen=dict(test_blocks=int(unseen.sum()),anomalies=int(yte[unseen].sum()),
 rf_v2=prf3(yte[unseen],pt2[unseen]>t2),ensemble_calibrated=prf3(yte[unseen],ct[unseen]>te))
json.dump(M,open(os.path.join(OUT,"m_final.json"),"w"),indent=1)
json.dump(M_unseen,open(os.path.join(OUT,"m_unseen.json"),"w"),indent=1)
print(json.dumps({k:(v["precision"],v["recall"],v["f1"]) for k,v in M.items()},indent=1))
print("unseen:",M_unseen)
print("stage3 done",f"{time.time()-t0:.0f}s",flush=True)
