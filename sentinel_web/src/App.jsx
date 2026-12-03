import React, { useEffect, useState } from 'react'
import { t, LANGS } from './lib/i18n.js'
import ScanPage from './components/ScanPage.jsx'
import LogsPage from './components/LogsPage.jsx'
import ModelPage from './components/ModelPage.jsx'
import HistoryPage from './components/HistoryPage.jsx'
import ApiPage from './components/ApiPage.jsx'
import CopilotPage from './components/CopilotPage.jsx'
import AboutPage from './components/AboutPage.jsx'
import Assistant from './components/Assistant.jsx'

const ROUTES = [['scan', 'nav_scan'], ['logs', 'nav_logs'], ['model', 'nav_model'], ['copilot', 'nav_copilot'], ['history', 'nav_history'], ['api', 'nav_api'], ['about', 'nav_about']]
const route = () => { const h = (location.hash || '#/scan').replace('#/', ''); return ROUTES.some((r) => r[0] === h) ? h : 'scan' }
const load = (k, d) => { try { return JSON.parse(localStorage.getItem(k)) || d } catch (e) { return d } }

export default function App() {
  const [page, setPage] = useState(route())
  const [more, setMore] = useState(false)
  const [lang, setLang] = useState(load('eip-lang', 'en'))
  const [scan, setScan] = useState(null)
  const [logs, setLogs] = useState(null)
  const [history, setHistory] = useState(load('eip-history', []))
  const [chat, setChat] = useState(false)
  const [seed, setSeed] = useState(null)
  useEffect(() => { const f = () => { setPage(route()); window.scrollTo({ top: 0 }); setMore(false) }; window.addEventListener('hashchange', f); return () => window.removeEventListener('hashchange', f) }, [])
  useEffect(() => { localStorage.setItem('eip-lang', JSON.stringify(lang)); document.documentElement.lang = lang }, [lang])
  const saveHistory = (d) => {
    const h = [{ target: d.target, score: d.score.score, grade: d.score.grade, high: d.counts.high, medium: d.counts.medium, low: d.counts.low, when: new Date().toLocaleString() }, ...history].slice(0, 20)
    setHistory(h); localStorage.setItem('eip-history', JSON.stringify(h))
  }
  const clearHistory = () => { setHistory([]); localStorage.removeItem('eip-history') }
  const openAssistant = (q) => { setChat(true); setSeed(q) }
  const ctx = { scan, logs }
  return (
    <>
      <nav className="nav no-print"><div className="wrap">
        <a className="brand" href="#/scan"><svg viewBox="0 0 32 32" fill="none"><path d="M16 3l11 4.8v8.4c0 6.6-4.6 11.2-11 13.3C9.6 27.4 5 22.8 5 16.2V7.8z" stroke="var(--acc)" strokeWidth="2" /><path d="M11 16l3.6 3.6L21 12.5" stroke="var(--acc)" strokeWidth="2" strokeLinecap="round" strokeLinejoin="round" /></svg>Kavach</a>
        <div className="links">{ROUTES.map(([k, l]) => <a key={k} href={`#/${k}`} className={page === k ? 'on' : ''}>{t(lang, l)}</a>)}</div>
        <div className="lang" style={{ marginLeft: 'auto' }} role="group" aria-label="Language">{LANGS.map(([k, l]) => <button key={k} className={lang === k ? 'on' : ''} onClick={() => setLang(k)} aria-pressed={lang === k}>{l}</button>)}</div>
      </div></nav>
      <div className="tabbar no-print" role="navigation" aria-label="Sections">
        {ROUTES.slice(0, 4).map(([k, l]) => <a key={k} href={`#/${k}`} className={page === k ? 'on' : ''} aria-current={page === k ? 'page' : undefined}>{t(lang, l)}</a>)}
        <button className={ROUTES.slice(4).some((r) => r[0] === page) || more ? 'on' : ''} onClick={() => setMore(!more)} aria-expanded={more}>More</button>
        {more && <div className="tabmore">{ROUTES.slice(4).map(([k, l]) => <a key={k} href={`#/${k}`} className={page === k ? 'on' : ''}>{t(lang, l)}</a>)}</div>}
      </div>
      <main style={{ position: 'relative', zIndex: 1 }}>
        {page === 'scan' && <ScanPage lang={lang} scan={scan} setScan={setScan} saveHistory={saveHistory} openAssistant={openAssistant} />}
        {page === 'logs' && <LogsPage lang={lang} logs={logs} setLogs={setLogs} />}
        {page === 'model' && <ModelPage />}
        {page === 'copilot' && <CopilotPage />}
        {page === 'history' && <HistoryPage lang={lang} history={history} clear={clearHistory} />}
        {page === 'api' && <ApiPage />}
        {page === 'about' && <AboutPage />}
      </main>
      <footer><div className="wrap"><span>Kavach &middot; team 68 mini project, BMS College of Engineering &middot; a basic first look, not a penetration test.</span><span className="mono">v0.4</span></div></footer>
      <Assistant open={chat} setOpen={setChat} ctx={ctx} lang={lang} seed={seed} clearSeed={() => setSeed(null)} />
    </>
  )
}
