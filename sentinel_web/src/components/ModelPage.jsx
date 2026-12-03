import React, { useEffect, useRef, useState } from 'react'
import { post, get } from '../lib/api.js'
import { barTo, revealIn, countUp } from '../lib/anim.js'

const NAMES = {
  baseline_length_rule: ['Rule: odd number of messages', 'no'], baseline_rare_event_rule: ['Rule: has a rare message type', 'no (one setting tuned)'],
  isolation_forest: ['AI: Isolation Forest', 'no'], deeplog_lstm: ['AI: DeepLog-style LSTM (under-trained baseline)', 'no'],
  random_forest_v1_rerun: ['AI: Random Forest v1 (message counts only)', 'yes'],
  random_forest_v2: ['AI: Random Forest v2 (richer clues)', 'yes'],
  hist_gradient_boosting: ['AI: Gradient boosting', 'yes'],
  ensemble_calibrated: ['AI: Ensemble, calibrated', 'yes'],
  hgb_calibrated: ['AI: Gradient boosting, calibrated (runs here)', 'yes'],
  random_forest_supervised: ['AI: Random Forest (runs here)', 'yes'],
}
const pct = (x) => (x * 100).toFixed(1) + '%'

export default function ModelPage() {
  const [meta, setMeta] = useState(null)
  const [samples, setSamples] = useState([])
  const [sel, setSel] = useState(0)
  const [paste, setPaste] = useState('')
  const [res, setRes] = useState(null)
  const [err, setErr] = useState('')
  const [pick, setPick] = useState('hgb_calibrated')
  const root = useRef(null)
  const [phish, setPhish] = useState(null)
  useEffect(() => { Promise.all([get('/api/anomaly/model'), get('/api/anomaly/samples')]).then(([m, s]) => { setMeta(m); setSamples(s.samples) }).catch((e) => setErr(e.message)); get('/api/phish/model').then(setPhish).catch(() => {}) }, [])
  useEffect(() => { revealIn(root.current); if (meta) root.current.querySelectorAll('[data-bar]').forEach((el, i) => barTo(el, +el.dataset.bar, 100 + i * 120)) }, [meta])
  async function ask(body) { setErr(''); try { setRes(await post('/api/anomaly/score', body)) } catch (e) { setErr(e.message) } }
  const rare = meta ? meta.rare_template_from_id : 99
  const m = meta && meta.metrics
  const cur = m && m.models[pick]
  return (
    <div className="wrap" ref={root} style={{ paddingTop: 54 }}>
      <div className="tag">AI log model and evaluation</div>
      <h2 style={{ margin: '10px 0 12px' }}>Can a model spot a broken log story?</h2>
      <p className="mut" style={{ maxWidth: 700 }}>Big data systems like Hadoop write a short log story every time they handle a block of data. A normal block has a familiar story. A broken one has an odd one. The model was trained on over 460,000 real stories from a public research dataset (Loghub HDFS).</p>
      <div className="grid2" style={{ marginTop: 22 }}>
        <div className="panel" data-reveal>
          <div className="tag">Try it on a story it never saw</div>
          <div className="sp" />
          <select value={sel} onChange={(e) => setSel(+e.target.value)} aria-label="Sample story">{samples.map((s) => <option key={s.index} value={s.index}>Story {s.index + 1} ({s.n_events} events)</option>)}</select>
          <div className="row"><button className="btn" onClick={() => ask({ sample: sel })}>Ask the AI</button></div>
          <div className="small" style={{ margin: '16px 0 6px' }}>Or paste a list of event numbers (one number per kind of log message):</div>
          <textarea style={{ minHeight: 70 }} value={paste} onChange={(e) => setPaste(e.target.value)} placeholder="6 0 0 0 1 1 1 2 3 2 3 2 3 4 4 5 5 5" />
          <div className="row"><button className="btn ghost" onClick={() => ask({ events: paste })}>Ask about my list</button></div>
          {err && <div className="err">{err}</div>}
        </div>
        <div className="panel" data-reveal>
          {!res && <p className="small">The answer shows here. For the picked stories the real answer is shown too, so you can see if the model was right.</p>}
          {res && <Answer d={res} rare={rare} />}
        </div>
      </div>
      {m && (
        <div className="panel" style={{ marginTop: 18 }} data-reveal>
          <div className="tag">Honest evaluation</div>
          <h3 style={{ margin: '8px 0 6px' }}>How good is it, really?</h3>
          <p className="small"><b>The number that counts:</b> on the {m.unseen_sequence_subset ? m.unseen_sequence_subset.test_blocks.toLocaleString() : '1,180'} test stories whose exact pattern never appeared in training, the shipped model caught {m.unseen_sequence_subset ? m.unseen_sequence_subset.hgb_calibrated.tp.toLocaleString() : '347'} of {m.unseen_sequence_subset ? m.unseen_sequence_subset.anomalies.toLocaleString() : '347'} real problems (recall {m.unseen_sequence_subset ? Math.round(m.unseen_sequence_subset.hgb_calibrated.recall * 100) : 100}%) with {m.unseen_sequence_subset ? m.unseen_sequence_subset.hgb_calibrated.fp : 8} false alarms (F1 98.9). Small sample, so treat it as promising, not proven.</p>
          <p className="small">The full test set has {m.dataset.test_blocks.toLocaleString()} stories ({m.dataset.test_anomalies.toLocaleString()} real problems). Honest caveat: about 98% of them share an exact pattern with training stories, so headline scores on the full set are mostly memorisation. <b>Caught</b> (recall) is how many real problems a method found. <b>Trustworthy alarms</b> (precision) is how many of its alarms were real. <b>Overall</b> (F1) combines both from 0 to 100.</p>
          <div style={{ overflowX: 'auto' }}>
            <table><thead><tr><th>Method</th><th>Learns from answers?</th><th className="num">Caught</th><th className="num">Trustworthy</th><th className="num">Overall</th><th /></tr></thead>
              <tbody>{Object.entries(m.models).map(([k, v]) => { const n = NAMES[k] || [k, '']; const live = k === 'hgb_calibrated'; return (
                <tr key={k} style={{ cursor: 'pointer', background: pick === k ? 'rgba(189,69,29,.07)' : 'none' }} onClick={() => setPick(k)}>
                  <td>{n[0]}{live && <span className="live-b">live</span>}</td><td className="small">{n[1]}</td><td className="num">{Math.round(v.recall * 100)}%</td><td className="num">{Math.round(v.precision * 100)}%</td><td className="num"><b>{Math.round(v.f1 * 100)}</b></td>
                  <td style={{ width: '18%' }}><div className={`tbar ${live ? 'live' : ''}`}><i data-bar={v.f1 * 100} /></div></td></tr>) })}</tbody></table>
          </div>
          {cur && (
            <div className="grid2" style={{ marginTop: 20, alignItems: 'start' }}>
              <div><div className="tag" style={{ marginBottom: 8 }}>Mistakes made by: {(NAMES[pick] || [pick])[0]}</div>
                <div className="cm"><div style={{ borderColor: 'var(--acc-l)' }}>{cur.tp.toLocaleString()}<small>problems caught</small></div><div style={{ borderColor: 'rgba(255,107,107,.45)' }}>{cur.fn.toLocaleString()}<small>problems missed</small></div>
                  <div style={{ borderColor: 'rgba(255,159,90,.45)' }}>{cur.fp.toLocaleString()}<small>false alarms</small></div><div>{cur.tn.toLocaleString()}<small>correctly normal</small></div></div></div>
              <p className="small">{cur.desc}. Click a row to see its mistakes. A false alarm costs an investigator's time; a missed problem costs more. Compare how the numbers trade off.</p>
            </div>)}
          <p className="small mut" style={{ marginTop: 14 }}>Fair-play note: the DeepLog baseline here ran 15 epochs on a CPU and under-fits (recall 40%); published DeepLog scores about 96 F1 on this dataset, so beating this baseline is not evidence the model is strong. A one-line rule ("flag a story containing a rare message") already scores 85 on the full test set.</p>
        </div>
      )}
      {phish && (
        <div className="panel" style={{ marginTop: 18 }} data-reveal>
          <div className="tag">Scam-site risk model (the scanner's AI signal)</div>
          <h3 style={{ margin: '8px 0 6px' }}>Does this web address look like a scam?</h3>
          <p className="small">Trained on {phish.dataset.n_train.toLocaleString()} public labelled phishing and legitimate addresses (Hannousse &amp; Yahiouche 2021, CC-BY-4.0), plus { ' ' }
            popular sites from the Tranco list added as extra safe examples so well-known sites are not flagged. Two views of the address text, hand-checked pattern clues ({phish.feature_validation.kept} features, each reproduced from the dataset's own rules at 95%+ agreement) and a character-pattern model, combined and calibrated on data it did not train on.</p>
          <div style={{ overflowX: 'auto' }}>
            <table><thead><tr><th>Method</th><th className="num">Caught@1% false alarms</th><th className="num">Overall (F1)</th><th className="num">ROC-AUC</th><th /></tr></thead>
              <tbody>{[['hgb_url_features', 'Pattern clues (gradient boosting)'], ['char_ngram_url', 'Character patterns (logistic)'], ['stacked_calibrated', 'Both, combined + calibrated (runs here)']].map(([k, label]) => { const v = phish[k]; const live = k === 'stacked_calibrated'; return (
                <tr key={k}><td>{label}{live && <span className="live-b">live</span>}</td><td className="num">{Math.round(v['recall@1%FPR'] * 100)}%</td><td className="num"><b>{Math.round(v['f1@0.5'] * 100)}</b></td><td className="num">{v.roc_auc.toFixed(3)}</td>
                  <td style={{ width: '18%' }}><div className={`tbar ${live ? 'live' : ''}`}><i data-bar={v['f1@0.5'] * 100} /></div></td></tr>) })}</tbody></table>
          </div>
          <p className="small" style={{ marginTop: 10 }}><b>False alarms on popular safe sites:</b> on {phish.tranco_top5k_fpr.n.toLocaleString()} addresses from the Tranco top list (held out from training), the combined model flagged {(phish.tranco_top5k_fpr['fpr_stacked@0.5'] * 100).toFixed(2)}%{phish.tranco_top5k_fpr.flagged_examples.length ? ' (' + phish.tranco_top5k_fpr.flagged_examples.join(', ') + ')' : ''}. <b>Brand-lookalike probe:</b> it caught {phish.lookalike_suite['flagged@0.5']} of {phish.lookalike_suite.n} hand-written impersonation addresses like <code>paypal.com.secure-check.tk</code>. Misses: {phish.lookalike_suite.examples.filter((e) => e.p < 0.5).map((e) => e.url.replace(/^https?:\/\//, '')).join(', ') || 'none'}.</p>
          <p className="small mut" style={{ marginTop: 8 }}>Limits: it reads only the address text, not the page. Training data is from 2019-2020 research crawls. It is a second opinion shown next to the rule-based checks, and it can be wrong in both directions.</p>
        </div>
      )}
      <div className="warnbox" style={{ marginTop: 18 }} data-reveal>
        <div className="tag" style={{ color: 'var(--amb)' }}>Read this before trusting it</div>
        <p className="small" style={{ margin: '6px 0 0' }}>The model that runs here learned from labelled examples, so it only works on data like what it was taught (HDFS). A one-line rule ("flag a story containing a rare message") already scores 85, so the model's 99.6 is a smaller win than it looks. The split, the tuning and the calibration are described in the repo, and a one-time check for label leakage between training and test stories is reported there too. The two methods that learn <i>without</i> answers, which is what a company usually has, did worse than that rule. HDFS is an easy, well-studied benchmark. A high score here does not mean it finds real attacks on your systems. "Looks like a problem" means "resembles past failures", not "an attack happened".</p>
      </div>
    </div>
  )
}

function Answer({ d, rare }) {
  const bad = d.verdict === 'anomalous'
  const col = bad ? 'var(--red)' : 'var(--grn)'
  const rb = d.baseline_rare_event_rule
  const top = (d.evidence || []).filter((e) => e.score_drop_if_removed > 0.02).slice(0, 4)
  const real = d.true_label ? d.true_label === 'Anomaly' : null
  return (
    <div>
      <div className="verdict" style={{ color: col }}>{bad ? 'Looks like a problem' : 'Looks normal'}</div>
      <div className="small">Chance this is a problem: <b style={{ color: col }}>{pct(d.anomaly_probability)}</b> (alarm above {pct(d.decision_threshold)})</div>
      <div className="bar" style={{ position: 'relative' }}><i style={{ width: d.anomaly_probability * 100 + '%', background: col }} /><span style={{ position: 'absolute', top: -3, bottom: -3, width: 2, background: '#1c1f1a', opacity: 0.7, left: d.decision_threshold * 100 + '%' }} /></div>
      {real !== null && <p className="small">Real answer: <b>{real ? 'this was a real problem' : 'this was normal'}</b>. The model was <b style={{ color: real === bad ? 'var(--grn)' : 'var(--red)' }}>{real === bad ? 'right' : 'wrong'}</b>.</p>}
      {rb && <p className="small">The one-line rule says: <b style={{ color: rb.verdict === 'anomalous' ? 'var(--red)' : 'var(--grn)' }}>{rb.verdict === 'anomalous' ? 'problem' : 'normal'}</b>.</p>}
      <div className="tag" style={{ marginTop: 12 }}>What pushed the answer</div>
      {top.length ? <ul className="small" style={{ paddingLeft: 18 }}>{top.map((e, i) => <li key={i}>Message type {e.event} appears {e.count} times (normally {e.normal_avg}){e.rare_template ? ', a rare type' : ''}. Without it the chance drops {(e.score_drop_if_removed * 100).toFixed(0)} points.</li>)}</ul> : <p className="small">No single message type stands out.</p>}
      <div className="tag" style={{ marginTop: 12 }}>The story (red = rare message type)</div>
      <div className="chips">{(d.events || []).map((e, i) => <span key={i} className={`chip ${e >= rare ? 'rare' : ''}`}>{e}</span>)}</div>
    </div>
  )
}
