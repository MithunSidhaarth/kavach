import React, { useEffect, useRef, useState } from 'react'
import { animate, stagger } from 'animejs'
import { post } from '../lib/api.js'
import { reduced, revealIn } from '../lib/anim.js'
import { t } from '../lib/i18n.js'
import Result from './Result.jsx'

export default function ScanPage({ lang, scan, setScan, saveHistory, openAssistant }) {
  const [url, setUrl] = useState('')
  const [consent, setConsent] = useState(false)
  const [busy, setBusy] = useState(false)
  const [err, setErr] = useState('')
  const hero = useRef(null)
  const line = useRef(null)
  const loop = useRef(null)
  const feats = useRef(null)
  useEffect(() => {
    if (!hero.current) return
    const words = hero.current.querySelectorAll('.w')
    const blocks = hero.current.querySelectorAll('.eyebrow,.sub,.scanform,.trust')
    const show = () => { words.forEach((w) => { w.style.opacity = '1'; w.style.transform = '' }); blocks.forEach((b) => { b.style.opacity = '1'; b.style.transform = '' }) }
    if (reduced()) { show(); return }
    try {
      animate(words, { opacity: [0, 1], translateY: ['0.6em', 0], rotate: [3, 0], duration: 900, delay: stagger(90, { start: 150 }), ease: 'outExpo' })
      animate(blocks, { opacity: [0, 1], translateY: [16, 0], duration: 800, delay: stagger(110, { start: 650 }), ease: 'outExpo' })
      setTimeout(show, 650 + 800 + blocks.length * 110 + 300)
    } catch (err) { show() }
  }, [lang])
  useEffect(() => { revealIn(feats.current) }, [])
  useEffect(() => {
    if (busy && line.current && !reduced()) {
      line.current.style.opacity = 1
      loop.current = animate(line.current, { top: ['0%', '100%'], duration: 1100, loop: true, alternate: true, ease: 'inOutSine' })
    } else if (loop.current) { loop.current.pause(); loop.current = null; if (line.current) line.current.style.opacity = 0 }
  }, [busy])
  async function run(e) {
    e && e.preventDefault()
    setErr(''); setBusy(true)
    try {
      const d = await post('/api/check', { url, consent })
      setScan(d); saveHistory(d)
      setTimeout(() => document.getElementById('result') && document.getElementById('result').scrollIntoView({ behavior: 'smooth', block: 'start' }), 120)
    } catch (x) { setErr(x.message) }
    setBusy(false)
  }
  const words = (s) => s.split(' ').map((w, i) => <span key={i}><span className="w">{w}</span>{' '}</span>)
  return (
    <>
      <div className="wrap hero" ref={hero}>
        <span className="eyebrow" style={{ opacity: 0 }}><i />Passive checks only. No attacks, no port scans.</span>
        <h1>{words(t(lang, 'hero_a'))}<em>{words(t(lang, 'hero_b'))}</em></h1>
        <p className="sub" style={{ opacity: 0 }}>{t(lang, 'hero_sub')}</p>
        <form className="panel scanform" onSubmit={run} style={{ opacity: 0 }}>
          <span className="scanline" ref={line} />
          <div className="field">
            <input type="text" value={url} onChange={(e) => setUrl(e.target.value)} placeholder={t(lang, 'placeholder')} autoComplete="off" spellCheck="false" aria-label="Website address" />
            <button className="btn" disabled={busy}>{busy ? t(lang, 'running') + '...' : t(lang, 'run')}</button>
          </div>
          <label className="chk"><input type="checkbox" checked={consent} onChange={(e) => setConsent(e.target.checked)} /><span>{t(lang, 'consent')}</span></label>
          {err && <div className="err" role="alert">{err}</div>}
        </form>
        <div className="trust" style={{ opacity: 0 }}><span>HTTPS and certificate</span><span>Security headers</span><span>Cookies</span><span>CORS</span><span>Email SPF/DMARC</span><span>Exposed files</span><span>Old libraries</span></div>
      </div>
      {scan && <div className="wrap"><Result d={scan} lang={lang} onExplain={() => openAssistant('Explain these scan results in simple words, then tell me the top three fixes.')} /></div>}
      <div className="wrap">
        <section className="s noprint" ref={feats}>
          <div className="tag" data-reveal style={{ opacity: 0 }}>What you get</div>
          <h2 data-reveal style={{ marginTop: 10, opacity: 0 }}>Four tools, one honest page.</h2>
          <div className="grid2" style={{ marginTop: 26 }}>
            {[['01', 'A score you can explain', 'Starts at 100. Each problem takes points off, by a published formula. Every finding says what it means and how to fix it.'],
              ['02', 'Fast by design', 'All probes run at the same time: TLS versions, headers, exposed files, CORS and DNS. A typical check takes about a second.'],
              ['03', 'Logs and an AI model', 'Paste server logs to see password guessing and injection attempts. A trained model reads HDFS system logs, with honest test numbers next to simple baselines.'],
              ['04', 'An assistant that stays grounded', 'Ask why the score is what it is, what to fix first, or how to improve the project. It answers from your results, and tells you when it is the built-in helper and when it is an AI model.']
            ].map(([n, h, p]) => (<div className="panel feat" key={n} data-reveal style={{ opacity: 0 }}><span className="n">{n}</span><h3>{h}</h3><p className="mut" style={{ margin: 0 }}>{p}</p></div>))}
          </div>
          <div className="warnbox" style={{ marginTop: 18 }} data-reveal><div className="tag" style={{ color: 'var(--amb)' }}>Limits, plainly</div><p className="small" style={{ margin: '6px 0 0' }}>It cannot see behind a login, scan your code, or find bugs like SQL injection. It does not verify that you own the site, the tick box is a promise. A clean result is not proof of safety. Use it as a first pass before real testing.</p></div>
        </section>
      </div>
    </>
  )
}
