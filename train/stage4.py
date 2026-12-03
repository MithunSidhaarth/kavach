import json, os, numpy as np, joblib
from sklearn.ensemble import HistGradientBoostingClassifier
from sklearn.isotonic import IsotonicRegression
from sklearn.metrics import precision_recall_fscore_support as prf, confusion_matrix, brier_score_loss
OUT="/tmp/w/train/out_v2"
d=np.load(os.path.join(OUT,"data.npz"))
yva,yte,Ftr,Fva,Fte,unseen,ytr=d["yva"],d["yte"],d["Ftr"],d["Fva"],d["Fte"],d["unseen"],d["ytr"]
def prf3(y,p):
    a=prf(y,p,average="binary",zero_division=0); tn,fp,fn,tp=confusion_matrix(y,p,labels=[0,1]).ravel()
    return dict(precision=round(float(a[0]),4),recall=round(float(a[1]),4),f1=round(float(a[2]),4),tp=int(tp),fp=int(fp),fn=int(fn),tn=int(tn))
hgb=HistGradientBoostingClassifier(max_iter=400,learning_rate=0.08,early_stopping=True,random_state=0).fit(Ftr,ytr)
pvh=hgb.predict_proba(Fva)[:,1]; pth=hgb.predict_proba(Fte)[:,1]
iso=IsotonicRegression(out_of_bounds="clip").fit(pvh,yva)
cv,ct=iso.predict(pvh),iso.predict(pth)
te=max(np.linspace(0.05,0.95,73),key=lambda t: prf3(yva,cv>t)["f1"])
res=dict(threshold=round(float(te),3),**prf3(yte,ct>te),val_f1=prf3(yva,cv>te)["f1"],brier=round(float(brier_score_loss(yte,ct)),5))
uns=prf3(yte[unseen],ct[unseen]>te)
print("hgb_calibrated:",res); print("unseen:",uns)
json.dump(dict(hgb_calibrated=res,unseen=uns),open(os.path.join(OUT,"m_hgbcal.json"),"w"),indent=1)
joblib.dump(hgb,os.path.join(OUT,"hgb.joblib")); joblib.dump(iso,os.path.join(OUT,"iso.joblib"))
print("n_iters:",hgb.n_iter_,"train:",hgb.train_score_ is not None)
