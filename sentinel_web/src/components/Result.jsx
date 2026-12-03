import React, { useEffect, useRef, useState } from 'react'
import { animate, stagger } from 'animejs'
import { countUp, ringTo, barTo, reduced } from '../lib/anim.js'
import { t } from '../lib/i18n.js'
import AttackMap from './AttackMap.jsx'

const SEV = { high: 'High', medium: 'Medium', low: 'Low', info: 'Note' }
const C = 2 * Math.PI * 80

export function verdictOf(d) {
  const c = d.counts
  const s = d.score.score
  const kind = c.high > 0 || s < 50 ? 'bad' : c.medium > 0 || s < 85 ? 'mid' : 'good'
  const sorted = [...d.findings].sort((a, b) => ({ high: 0, medium: 1, low: 2, info: 3 }[a.severity] - { high: 0, medium: 1, low: 2, info: 3 }[b.severity]))
  const reasons = sorted.slice(0, 3).map((f) => f.title)
  if (!reasons.length) reasons.push('No problems found by these checks')
  return { kind, reasons }
}

function Finding({ f, i }) {
  const [open, setOpen] = useState(false)
  return (
    <div className={`finding ${f.severity} ${open ? 'open' : ''}`} data-f>
      <button className="fh" onClick={() => setOpen(!open)} aria-expanded={open}>
        <span className={`pill s-${f.severity}`} style={{ padding: '2px 9px', fontSize: 11 }}>{SEV[f.severity]}</span>
        <span className="ft">{f.title}</span>
        <span className="chev">&gt;</span>
      </button>
      <div className="fbody">
        <div className="k">{'What it means'}</div>
        <div className="small" style={{ color: '#383c33' }}>{f.what}</div>
        {f.fix && (<><div className="k">{'How to fix'}</div><div className="small" style={{ color: '#383c33' }}>{f.fix}</div></>)}
        {f.evidence && <code>{f.evidence}</code>}
      </div>
    </div>
  )
}

export default function Result({ d, lang, onExplain }) {
  const root = useRef(null)
  const num = useRef(null)
  const ring = useRef(null)
  const v = verdictOf(d)
  const col = v.kind === 'good' ? 'var(--acc)' : v.kind === 'mid' ? 'var(--amb)' : 'var(--red)'
  useEffect(() => {
    countUp(num.current, d.score.score)
    ringTo(ring.current, d.score.score, C)
    root.current.querySelectorAll('[data-bar]').forEach((el, i) => barTo(el, +el.dataset.bar, 150 + i * 90))
    const fs = root.current.querySelectorAll('[data-f]')
    if (reduced()) fs.forEach((e) => (e.style.opacity = 1))
    else animate(fs, { opacity: [0, 1], translateY: [14, 0], duration: 600, delay: stagger(45, { start: 500 }), ease: 'outExpo' })
  }, [d])
  const c = d.counts
  return (
    <div className="result panel" ref={root} id="result">
      <div className="rhead">
        <div className="ring">
          <svg width="190" height="190" viewBox="0 0 190 190">
            <circle cx="95" cy="95" r="80" fill="none" stroke="var(--line)" strokeWidth="10" />
            <circle ref={ring} cx="95" cy="95" r="80" fill="none" stroke={col} strokeWidth="10" strokeLinecap="round" strokeDasharray={C} strokeDashoffset={C} />
          </svg>
          <div className="num"><div><b ref={num}>0</b><br /><span>/ 100 &middot; {d.score.grade}</span></div></div>
        </div>
        <div>
          <div className="tag">{t(lang, 'verdict')} &middot; {d.target}</div>
          <div className="verdict" style={{ color: col }}>{t(lang, 'v_' + v.kind)}</div>
          <ul className="reasons">{v.reasons.map((r, i) => (<li key={i}><b>0{i + 1}</b>{r}</li>))}</ul>
          <div className="pills">
            <span className="pill s-high">{c.high} high</span><span className="pill s-medium">{c.medium} medium</span>
            <span className="pill s-low">{c.low} low</span><span className="pill s-info">{c.info} notes</span>
          </div>
        </div>
      </div>
      <div className="cats">
        {Object.entries(d.score.categories).map(([k, cat]) => (
          <div className="cat" key={k}><div className="l"><span>{cat.label}</span><b>{cat.score}</b></div><div className="bar"><i data-bar={cat.score} style={{ background: cat.score >= 90 ? 'var(--acc)' : cat.score >= 70 ? 'var(--amb)' : 'var(--red)' }} /></div></div>
        ))}
      </div>
      <div className="facts">
        <div className="fact"><span className="tag">Checks run</span><b>{d.checks_run}</b></div>
        <div className="fact"><span className="tag">Total time</span><b>{d.timing ? d.timing.total_s : d.elapsed_s} s</b></div>
        <div className="fact"><span className="tag">TLS</span><b>{(d.tls && d.tls.version) || 'n/a'}</b></div>
        <div className="fact"><span className="tag">Cached</span><b>{d.cached ? 'yes (5 min)' : 'no'}</b></div>
      </div>
      <div className="row no-print">
        <button className="btn ghost" onClick={() => window.print()}>{t(lang, 'report')}</button>
        <button className="btn ghost" onClick={() => onExplain && onExplain()}>{t(lang, 'explain')}</button>
      </div>
      <AttackMap findings={d.findings} ml={d.ml} />
      {d.ml && (
        <div className="mlcard">
          <div className="tag">AI scam-risk signal &middot; separate from the score above</div>
          <div className="mlrow">
            <div className="mlprob" style={{ color: d.ml.probability >= 0.5 ? 'var(--red)' : d.ml.probability >= 0.2 ? 'var(--amb)' : 'var(--acc)' }}>{Math.round(d.ml.probability * 100)}%</div>
            <div style={{ flex: 1 }}>
              <b>{d.ml.label}</b>
              <div className="bar" style={{ marginTop: 6 }}><i style={{ width: Math.round(d.ml.probability * 100) + '%', background: d.ml.probability >= 0.5 ? 'var(--red)' : d.ml.probability >= 0.2 ? 'var(--amb)' : 'var(--acc)' }} /></div>
              <div className="small mut" style={{ marginTop: 6 }}>Two model views of the address text: pattern clues {(d.ml.model_views.url_lexical_hgb * 100).toFixed(0)}% &middot; character patterns {(d.ml.model_views.url_char_ngram * 100).toFixed(0)}%</div>
            </div>
          </div>
          {d.ml.reasons.length > 0 && <ul className="ok" style={{ marginTop: 8 }}>{d.ml.reasons.map((r, i) => <li key={i}>{r}</li>)}</ul>}
          <p className="small mut" style={{ marginTop: 8 }}>{d.ml.what_it_is}</p>
        </div>
      )}
      <div className="sp" />
      <h3>{t(lang, 'fix_first')}</h3>
      {d.findings.length ? d.findings.map((f, i) => <Finding key={f.id} f={f} i={i} />) : <p className="mut">Nothing to report from these checks.</p>}
      {d.passed.length > 0 && (<><div className="sp" /><h3>{t(lang, 'passed')}</h3><ul className="ok">{d.passed.map((p, i) => <li key={i}>{p}</li>)}</ul></>)}
      {(d.notes || []).map((n, i) => <p className="small" key={i} style={{ marginTop: 10 }}>{n}</p>)}
      <p className="small" style={{ marginTop: 14 }}>{t(lang, 'basic_note')} {d.score.method}</p>
      <p className="small print-only">Report generated {d.generated_at} by Kavach (team 68 student project).</p>
    </div>
  )
}
