import React, { useEffect, useRef, useState } from 'react'
import { animate } from 'animejs'
import { post } from '../lib/api.js'
import { t } from '../lib/i18n.js'

const SUGG = ['What should I fix first?', 'Why is my score not 100?', 'How do I take this project to portfolio level?']

export default function Assistant({ open, setOpen, ctx, lang, seed, clearSeed }) {
  const [msgs, setMsgs] = useState([{ r: 'a', t: 'Hi. I answer questions about your scan and log results, and about how to improve this project. Run a check first for answers about your own site.', meta: 'built-in help' }])
  const [q, setQ] = useState('')
  const [busy, setBusy] = useState(false)
  const end = useRef(null)
  const panel = useRef(null)
  useEffect(() => { if (open && panel.current) animate(panel.current, { opacity: [0, 1], translateY: [24, 0], scale: [0.97, 1], duration: 380, ease: 'outExpo' }) }, [open])
  useEffect(() => { end.current && end.current.scrollIntoView({ behavior: 'smooth' }) }, [msgs, busy])
  async function ask(text) {
    const question = (text ?? q).trim()
    if (!question || busy) return
    setQ(''); setBusy(true)
    setMsgs((m) => [...m, { r: 'u', t: question }])
    try {
      const d = await post('/api/assistant', { question, context: ctx, lang })
      const meta = d.backend === 'llm' ? `AI answer (${d.model}), grounded in your results` : d.backend === 'builtin+llm-translation' ? `built-in answer, translated by AI (${d.model})` : 'built-in answer (no AI model used)'
      setMsgs((m) => [...m, { r: 'a', t: d.answer + (d.note ? '\n\n' + d.note : ''), meta }])
    } catch (e) {
      setMsgs((m) => [...m, { r: 'a', t: e.message, meta: 'error' }])
    }
    setBusy(false)
  }
  useEffect(() => { if (seed && open) { ask(seed); clearSeed() } }, [seed, open])
  return (
    <>
      {!open && <button className="fab no-print" onClick={() => setOpen(true)} aria-label="Open assistant">&#9670; {t(lang, 'ask')}</button>}
      <div className={`chat no-print ${open ? 'open' : ''}`} ref={panel} role="dialog" aria-label="Assistant">
        <header><span style={{ color: 'var(--acc)' }}>&#9670;</span><b>Kavach assistant</b><button className="x" onClick={() => setOpen(false)} aria-label="Close">&times;</button></header>
        <div className="msgs">
          {msgs.map((m, i) => (<div key={i} className={`msg ${m.r}`}>{m.t}{m.meta && <span className="meta">{m.meta}</span>}</div>))}
          {busy && <div className="msg a"><span className="meta">thinking...</span></div>}
          <div ref={end} />
        </div>
        <div className="sugs">{SUGG.map((s) => <button key={s} onClick={() => ask(s)}>{s}</button>)}</div>
        <div className="honest">{t(lang, 'honest_note')}</div>
        <form onSubmit={(e) => { e.preventDefault(); ask() }}>
          <input value={q} onChange={(e) => setQ(e.target.value)} placeholder={t(lang, 'ask_ph')} maxLength={400} aria-label="Question" />
          <button className="btn" disabled={busy}>{t(lang, 'send')}</button>
        </form>
      </div>
    </>
  )
}
