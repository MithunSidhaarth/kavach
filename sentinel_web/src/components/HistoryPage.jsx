import React, { useEffect, useRef } from 'react'
import { revealIn } from '../lib/anim.js'
import { t } from '../lib/i18n.js'
import { animate } from 'animejs'
import { reduced } from '../lib/anim.js'

function Spark({ items }) {
  const ref = useRef(null)
  const pts = [...items].reverse().map((h) => h.score)
  useEffect(() => { if (ref.current && !reduced()) animate(ref.current, { strokeDashoffset: [1000, 0], duration: 1400, ease: 'outExpo' }) }, [items])
  if (pts.length < 2) return <p className="small">Run at least two checks to see a trend.</p>
  const W = 600, H = 110
  const xy = pts.map((s, i) => [10 + (i * (W - 20)) / (pts.length - 1), H - 10 - (s / 100) * (H - 20)])
  return (<svg className="spark" viewBox={`0 0 ${W} ${H}`} preserveAspectRatio="none" role="img" aria-label="Score trend">
    <polyline ref={ref} points={xy.map((p) => p.join(',')).join(' ')} fill="none" stroke="var(--acc)" strokeWidth="2.5" strokeDasharray="1000" strokeLinejoin="round" />
    {xy.map((p, i) => <circle key={i} cx={p[0]} cy={p[1]} r="4" fill="var(--bg)" stroke="var(--acc)" strokeWidth="2" />)}</svg>)
}

export default function HistoryPage({ lang, history, clear, open }) {
  const root = useRef(null)
  useEffect(() => { revealIn(root.current) }, [history])
  const avg = history.length ? Math.round(history.reduce((a, h) => a + h.score, 0) / history.length) : 0
  const worst = history.length ? history.reduce((a, h) => (h.score < a.score ? h : a), history[0]) : null
  return (
    <div className="wrap" ref={root} style={{ paddingTop: 54 }}>
      <div className="tag">History and dashboard</div>
      <h2 style={{ margin: '10px 0 12px' }}>{t(lang, 'history_title')}</h2>
      <p className="small">{t(lang, 'history_note')}</p>
      <div className="facts" style={{ gridTemplateColumns: 'repeat(3,1fr)' }}>
        <div className="fact" data-reveal><span className="tag">Checks saved</span><b>{history.length}</b></div>
        <div className="fact" data-reveal><span className="tag">Average score</span><b>{history.length ? avg : 'n/a'}</b></div>
        <div className="fact" data-reveal><span className="tag">Lowest</span><b>{worst ? `${worst.score} (${worst.target})` : 'n/a'}</b></div>
      </div>
      <div className="panel" style={{ marginTop: 16 }} data-reveal><div className="tag" style={{ marginBottom: 6 }}>Score over time (oldest to newest)</div><Spark items={history} /></div>
      <div className="panel" style={{ marginTop: 16 }} data-reveal>
        {history.length === 0 ? <p className="mut">Nothing yet. Run a website check and it shows up here.</p> : (
          <div style={{ overflowX: 'auto' }}><table><thead><tr><th>When</th><th>Site</th><th className="num">Score</th><th>High / Med / Low</th></tr></thead>
            <tbody>{history.map((h, i) => <tr key={i}><td className="small">{h.when}</td><td className="mono">{h.target}</td><td className="num"><b>{h.score}</b> {h.grade}</td><td className="mono small">{h.high} / {h.medium} / {h.low}</td></tr>)}</tbody></table></div>)}
        {history.length > 0 && <div className="row"><button className="btn ghost" onClick={clear}>{t(lang, 'clear')}</button></div>}
      </div>
    </div>
  )
}
