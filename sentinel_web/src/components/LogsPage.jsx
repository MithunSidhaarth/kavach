import React, { useEffect, useRef, useState } from 'react'
import { post } from '../lib/api.js'
import { revealIn } from '../lib/anim.js'
import { t } from '../lib/i18n.js'

const EX = ['203.0.113.9 - - [02/Dec/2026:03:10:01 +0000] "POST /wp-login.php HTTP/1.1" 403 120 "-" "Mozilla/5.0"']
for (let i = 2; i <= 14; i++) EX.push(`203.0.113.9 - - [02/Dec/2026:03:10:${String(i).padStart(2, '0')} +0000] "POST /wp-login.php HTTP/1.1" 403 120 "-" "Mozilla/5.0"`)
EX.push('198.51.100.7 - - [02/Dec/2026:03:11:01 +0000] "GET /products?id=1%27%20OR%201=1-- HTTP/1.1" 200 500 "-" "sqlmap/1.7"', '198.51.100.7 - - [02/Dec/2026:03:11:02 +0000] "GET /../../etc/passwd HTTP/1.1" 404 10 "-" "curl/8.0"', '192.0.2.1 - - [02/Dec/2026:03:12:02 +0000] "GET / HTTP/1.1" 200 5000 "-" "Mozilla/5.0"')
const SEV = { high: 'High', medium: 'Medium', low: 'Low', info: 'Note' }

export default function LogsPage({ lang, logs, setLogs }) {
  const [text, setText] = useState('')
  const [busy, setBusy] = useState(false)
  const [err, setErr] = useState('')
  const root = useRef(null)
  const file = useRef(null)
  useEffect(() => { revealIn(root.current) }, [logs])
  async function run() {
    setErr(''); setBusy(true)
    try { setLogs(await post('/api/logcheck', { text })) } catch (e) { setErr(e.message) }
    setBusy(false)
  }
  function load(e) {
    const f = e.target.files[0]
    if (!f) return
    if (f.size > 2000000) { setErr('File is over 2 MB. Paste the most recent part instead.'); return }
    const r = new FileReader(); r.onload = () => setText(r.result); r.readAsText(f)
  }
  return (
    <div className="wrap" ref={root} style={{ paddingTop: 54 }}>
      <div className="tag">Log check</div>
      <h2 style={{ margin: '10px 0 12px' }}>Do my logs show an attack?</h2>
      <p className="mut" style={{ maxWidth: 680 }}>Logs are the diary your server keeps: who asked for what. Paste lines from an nginx or Apache access log, or a login log. Kavach looks for known attack patterns: password guessing, tricks aimed at the database, hunting for hidden files.</p>
      <div className="panel" style={{ marginTop: 22 }}>
        <div className="tag" style={{ marginBottom: 8 }}>{t(lang, 'logs_title')}</div>
        <textarea value={text} onChange={(e) => setText(e.target.value)} placeholder={EX[0]} spellCheck="false" aria-label="Log lines" />
        <div className="row">
          <button className="btn" onClick={run} disabled={busy}>{busy ? '...' : t(lang, 'logs_run')}</button>
          <button className="btn ghost" onClick={() => setText(EX.join('\n'))}>{t(lang, 'example')}</button>
          <button className="btn ghost" onClick={() => file.current.click()}>Load a .log or .txt file</button>
          <input type="file" ref={file} accept=".log,.txt,text/plain" onChange={load} style={{ display: 'none' }} />
        </div>
        <p className="small" style={{ marginTop: 12 }}>Limits: 20,000 lines or 2 MB. Nothing is saved. This uses fixed rules for known attack patterns, not the AI model.</p>
        {err && <div className="err">{err}</div>}
      </div>
      {logs && (
        <div className="panel" style={{ marginTop: 18 }} data-reveal>
          <h3>Result</h3>
          <p className="small">{logs.lines} lines read, {logs.recognised_web_requests} recognised as web requests.</p>
          {logs.findings.length === 0 && <p>None of the known attack patterns were found. That does not prove nothing happened.</p>}
          {logs.findings.map((f, i) => (
            <div className={`finding ${f.severity} open`} key={i} style={{ opacity: 1 }}>
              <div className="fh" style={{ cursor: 'default' }}><span className={`pill s-${f.severity}`} style={{ padding: '2px 9px', fontSize: 11 }}>{SEV[f.severity]}</span><span className="ft">{f.title}</span></div>
              <div className="fbody"><div className="small" style={{ color: '#383c33' }}>{f.what}</div>
                {f.ips && f.ips.length > 0 && <div className="small mono" style={{ marginTop: 6 }}>Seen from: {f.ips.join(', ')}</div>}
                {(f.samples || []).map((s, j) => <code key={j}>{s}</code>)}</div>
            </div>
          ))}
          {logs.top_ips && logs.top_ips.length > 0 && (<><div className="sp" /><h3>Busiest visitors</h3><table><thead><tr><th>Address</th><th className="num">Requests</th></tr></thead><tbody>{logs.top_ips.map((x) => <tr key={x.ip}><td className="mono">{x.ip}</td><td className="num">{x.requests}</td></tr>)}</tbody></table></>)}
          {(logs.notes || []).map((n, i) => <p className="small" key={i}>{n}</p>)}
        </div>
      )}
    </div>
  )
}
