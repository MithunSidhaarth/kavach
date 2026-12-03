import React, { useEffect, useState } from 'react'
import { get, post } from '../lib/api.js'

export default function CopilotPage() {
  const [st, setSt] = useState(null)
  const [repos, setRepos] = useState(null)
  const [repo, setRepo] = useState('')
  const [url, setUrl] = useState('')
  const [consent, setConsent] = useState(false)
  const [plan, setPlan] = useState(null)
  const [pr, setPr] = useState(null)
  const [busy, setBusy] = useState(false)
  const [msg, setMsg] = useState('')
  const [tok, setTok] = useState('')
  async function useToken() { setBusy(true); setMsg(''); try { await post('/api/github/token', { token: tok }); setTok(''); setSt(await get('/api/github/status')) } catch (e) { setMsg(e.message) } setBusy(false) }
  useEffect(() => { get('/api/github/status').then(setSt).catch((e) => setMsg(e.message)) }, [])
  useEffect(() => { if (st && st.connected) get('/api/github/repos').then((d) => { setRepos(d.repos); if (d.repos[0]) setRepo(d.repos[0].full_name) }).catch((e) => setMsg(e.message)) }, [st])
  const payload = () => ({ repo, url: url.trim(), consent })
  async function doPlan() {
    setBusy(true); setMsg(''); setPlan(null); setPr(null)
    try { setPlan(await post('/api/github/plan', payload())) } catch (e) { setMsg(e.message) }
    setBusy(false)
  }
  async function doPr() {
    setBusy(true); setMsg('')
    try { setPr(await post('/api/github/pr', { ...payload(), approve: true })) } catch (e) { setMsg(e.message) }
    setBusy(false)
  }
  async function out() { await post('/api/github/logout', {}); location.reload() }
  return (
    <div className="wrap" style={{ padding: '40px 0' }}>
      <div className="tag">Fix-it copilot</div>
      <h2 style={{ fontSize: 'clamp(28px,5vw,46px)', margin: '10px 0' }}>Fix it for me, as a pull request.</h2>
      <p className="mut" style={{ maxWidth: 680 }}>Connect one GitHub repository. The copilot adds the missing security headers to your own config files and opens a pull request. You read the changes and press merge. It never writes to your main branch.</p>
      <div className="panel" style={{ marginTop: 22 }}>
        <div className="tag">What you are agreeing to</div>
        <ul className="ok" style={{ gridTemplateColumns: '1fr' }}>
          <li>Only the repositories you pick on GitHub. You can remove access at any time in GitHub settings.</li>
          <li>Permissions: read and write file contents, and pull requests. Nothing else. No access to other repositories, settings or secrets.</li>
          <li>Changes go on a new branch named sentinel/security-headers-... in a pull request. Your main branch is never touched.</li>
          <li>Your GitHub sign-in token stays in a secure cookie in your browser for one hour. We store nothing on a server.</li>
          <li>Scope today: security headers in vercel.json, a Netlify or Cloudflare _headers file, or a snippets file for nginx and Apache. Items that can break a site, like a Content-Security-Policy, are listed in the pull request for you to decide.</li>
        </ul>
      </div>
      {msg && <p className="small" style={{ color: 'var(--red)', marginTop: 12 }} role="alert">{msg}</p>}
      {st && !st.connected && st.token_mode && (
        <div className="panel" style={{ marginTop: 18 }}>
          <div className="tag">{st.configured ? 'Or use a token' : 'Connect with a token'}</div>
          <p className="small" style={{ marginTop: 8 }}>Make a fine-grained token on GitHub for one repository, with Contents and Pull requests set to read and write, and a short expiry. Paste it here. It is checked once, kept in a secure cookie for an hour, and never stored on a server.</p>
          <div className="row" style={{ marginTop: 10 }}><input type="password" value={tok} onChange={(e) => setTok(e.target.value)} placeholder="github_pat_..." autoComplete="off" style={{ flex: 1, minWidth: 200, padding: 10, borderRadius: 10, border: '1px solid var(--line2)', background: 'var(--bg)', font: 'inherit' }} /><button className="btn" disabled={busy || !tok} onClick={useToken}>Connect</button></div>
        </div>
      )}
      {st && !st.configured && !st.token_mode && <p className="small" style={{ marginTop: 14 }}>The GitHub connection is not switched on for this server yet.</p>}
      {st && st.configured && !st.connected && <div className="row" style={{ marginTop: 18 }}><a className="btn" href="/api/github/login">Connect GitHub</a></div>}
      {st && st.connected && (
        <div className="panel" style={{ marginTop: 18 }}>
          <div className="tag">Connected as {st.login}</div>
          {repos && repos.length === 0 && <p className="small" style={{ marginTop: 10 }}>No repositories yet. <a href={st.install_url} style={{ color: 'var(--acc)' }}>Choose a repository on GitHub</a>, then reload this page.</p>}
          {repos && repos.length > 0 && (
            <div style={{ marginTop: 12, display: 'grid', gap: 12 }}>
              <label className="small">Repository
                <select value={repo} onChange={(e) => { setRepo(e.target.value); setPlan(null); setPr(null) }} style={{ display: 'block', marginTop: 6, padding: 10, borderRadius: 10, border: '1px solid var(--line2)', background: 'var(--bg)', font: 'inherit', width: '100%' }}>
                  {repos.map((r) => <option key={r.full_name} value={r.full_name}>{r.full_name}{r.private ? ' (private)' : ''}</option>)}
                </select>
              </label>
              <label className="small">Your live site address (optional, so only real gaps are fixed)
                <input type="text" value={url} onChange={(e) => setUrl(e.target.value)} placeholder="yourwebsite.com" style={{ display: 'block', marginTop: 6, padding: 10, borderRadius: 10, border: '1px solid var(--line2)', background: 'var(--bg)', font: 'inherit', width: '100%' }} />
              </label>
              {url.trim() && <label className="small"><input type="checkbox" checked={consent} onChange={(e) => setConsent(e.target.checked)} /> I own this website, or I have permission to test it.</label>}
              <div className="row"><button className="btn" disabled={busy || !repo || (url.trim() && !consent)} onClick={doPlan}>{busy && !plan ? 'Working' : 'Preview the fixes'}</button><button className="btn ghost" onClick={out}>Disconnect</button></div>
            </div>
          )}
        </div>
      )}
      {plan && (
        <div className="panel" style={{ marginTop: 18 }}>
          <div className="tag">Preview, nothing written yet &middot; {plan.repo} &middot; base {plan.base}</div>
          {plan.changes.length === 0 && <p className="small" style={{ marginTop: 10 }}>{plan.note}</p>}
          {plan.changes.map((c) => (
            <div key={c.path} style={{ marginTop: 12 }}>
              <b>{c.kind === 'create' ? 'New file' : 'Edit'}: {c.path}</b> <span className="small mut">adds {c.headers_added.join(', ')}</span>
              <pre className="fbody" style={{ maxHeight: 240, overflow: 'auto', background: '#22261f', color: '#d3d8c3', padding: 12, borderRadius: 10, fontSize: 12, marginTop: 6 }}>{c.content}</pre>
            </div>
          ))}
          {plan.manual && plan.manual.length > 0 && <><div className="tag" style={{ marginTop: 14 }}>Left for you</div><ul className="ok" style={{ gridTemplateColumns: '1fr' }}>{plan.manual.map((m, i) => <li key={i}>{m}</li>)}</ul></>}
          <p className="small mut" style={{ marginTop: 10 }}>{plan.scanned ? 'Based on a basic scan of your site.' : 'No scan was run, so this is the default safe set.'}</p>
          {plan.changes.length > 0 && !pr && <div className="row" style={{ marginTop: 12 }}><button className="btn" disabled={busy} onClick={doPr}>{busy ? 'Opening' : 'Open the pull request'}</button></div>}
          {pr && <p style={{ marginTop: 12 }}>Pull request opened: <a href={pr.pr_url} style={{ color: 'var(--acc)' }} target="_blank" rel="noreferrer">{pr.pr_url}</a>. Review it, merge when happy, then re-run the website check to see the attack paths close.</p>}
        </div>
      )}
    </div>
  )
}
