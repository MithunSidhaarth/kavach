"""Scam/phishing-site risk signal - pure numpy inference.

Two views of the URL, stacked and isotonic-calibrated:
  A) HGB (300 trees) on 36 validated URL-lexical features in the Hannousse &
     Yahiouche (2021) schema (dataset: pirocheto/phishing-url, CC-BY-4.0).
  B) char 3-5-gram (char_wb) logistic regression on the raw URL string.
Domain adaptation: Tranco popular domains were added as extra benign training
rows so well-known sites are not flagged. Popular-site false-positive rate is
published on the model page. This is a statistical signal: it can be wrong in
both directions and is shown separately from the rule-based score.
"""
import os

import numpy as np

from . import eip_phish_features as F

ROOT = os.path.dirname(os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
MODEL_DIR = os.path.join(ROOT, "api", "model") if os.path.isdir(os.path.join(ROOT, "api", "model")) else os.path.join(ROOT, "model")

# human-readable reason text per feature (only features with useful signal)
REASONS = {
    "length_url": "unusually long address",
    "length_hostname": "unusually long host name",
    "nb_hyphens": "many hyphens in the address",
    "nb_at": "contains '@', which can hide the real destination",
    "nb_percent": "heavy URL-encoding",
    "nb_slash": "very deep path",
    "nb_dots": "many dots (long subdomain chains)",
    "nb_dslash": "extra '//' inside the address",
    "http_in_path": "another URL embedded in the path",
    "ratio_digits_host": "digits inside the host name",
    "ratio_digits_url": "many digits in the address",
    "punycode": "punycode host (can imitate another name)",
    "port": "non-standard port",
    "tld_in_subdomain": "an extension like '.com' inside the subdomain",
    "suspecious_tld": "an often-abused domain extension",
    "longest_word_host": "very long word in the host name",
    "longest_word_path": "very long word in the path (often a tracking blob)",
    "longest_words_raw": "very long word in the address",
    "length_words_raw": "many words crammed into the address",
    "nb_eq": "many parameters",
    "avg_word_host": "long average host words",
}


class PhishModel:
    def __init__(self, model_dir=MODEL_DIR):
        z = np.load(os.path.join(model_dir, "eip_phish_model.npz"), allow_pickle=True)
        self.off = z["off"]
        self.feature, self.threshold = z["feature"], z["threshold"]
        self.left, self.right = z["left"], z["right"]
        self.leaf_value = z["leaf_value"]
        self.baseline = float(z["baseline"][0])
        self.vocab = {t: i for i, t in enumerate(z["ngram_vocab"].tolist())}
        self.coef = z["ngram_coef"]
        self.intercept = float(z["ngram_intercept"][0])
        self.stk_w = z["stk_w"]
        self.stk_b = float(z["stk_b"][0])
        self.iso_x, self.iso_y = z["iso_x"], z["iso_y"]
        self.feature_names = [str(x) for x in z["feature_names"].tolist()]
        self.importance = z["feat_importance"]
        self.phish_mean = z["feat_phish_mean"]
        self.legit_mean = z["feat_legit_mean"]

    def _hgb_proba(self, x):
        raw = self.baseline
        for t in range(len(self.off) - 1):
            a, b = self.off[t], self.off[t + 1]
            node = 0
            while True:
                lf = self.left[a + node]
                if lf == 0:
                    raw += self.leaf_value[a + node]
                    break
                f = self.feature[a + node]
                node = lf if x[f] <= self.threshold[a + node] else self.right[a + node]
        return 1.0 / (1.0 + np.exp(-raw))

    def _ngram_proba(self, url):
        s = self.intercept
        for w in url.lower().split():
            w2 = " " + w + " "
            for n in (3, 4, 5):
                for i in range(len(w2) - n + 1):
                    ix = self.vocab.get(w2[i:i + n])
                    if ix is not None:
                        s += self.coef[ix]
        return 1.0 / (1.0 + np.exp(-s))

    def score(self, url):
        vals = F.extract_features(url)  # F.FEATURES order (38 cols)
        x = [vals[F.FEATURES.index(c)] for c in self.feature_names]  # model's 36-col order
        p_hgb = float(self._hgb_proba(np.asarray(x, dtype=np.float32)))
        p_ng = float(self._ngram_proba(url))
        def _logit(p):
            p = min(max(p, 1e-6), 1 - 1e-6)
            return np.log(p / (1 - p))
        z = self.stk_w[0] * _logit(p_hgb) + self.stk_w[1] * _logit(p_ng) + self.stk_b
        p_stk = 1.0 / (1.0 + np.exp(-z))
        p = float(np.interp(p_stk, self.iso_x, self.iso_y))
        reasons = []
        for i, name in enumerate(self.feature_names):
            if name not in REASONS or self.importance[i] < 0.005:
                continue
            pm, lm = self.phish_mean[i], self.legit_mean[i]
            v = x[i]
            if pm > lm and v >= max(pm * 0.7, lm + 1):
                reasons.append((self.importance[i] * (v - lm), REASONS[name]))
        reasons = [r for _, r in sorted(set((round(a, 6), b) for a, b in reasons), reverse=True)[:3]]
        if p >= 0.8:
            label = "high risk"
        elif p >= 0.5:
            label = "suspicious"
        elif p >= 0.2:
            label = "slightly unusual"
        else:
            label = "looks typical"
        return {
            "probability": round(p, 4),
            "label": label,
            "model_views": {"url_lexical_hgb": round(p_hgb, 4), "url_char_ngram": round(p_ng, 4)},
            "reasons": reasons,
            "what_it_is": "Statistical signal from a model trained on 11,430 public labelled phishing/legitimate URLs "
                          "(Hannousse & Yahiouche 2021) plus popular-site adaptation. It reads only the address itself. "
                          "It can be wrong in both directions - treat it as a second opinion next to the checks above.",
        }


_model = None


def score_url(url):
    global _model
    if _model is None:
        _model = PhishModel()
    return _model.score(url)
