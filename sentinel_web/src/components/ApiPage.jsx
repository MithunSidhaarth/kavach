import React, { useEffect, useRef } from 'react'
import { revealIn } from '../lib/anim.js'

const E = [
  ['POST', '/api/check', 'Passive website check. Body: {"url":"example.com","consent":true}. Returns score, grade, categories, findings, passed checks, TLS and email details. Limit: 3 per minute, 15 per hour per visitor.'],
  ['POST', '/api/logcheck', 'Attack patterns in log lines. Body: {"text":"...log lines..."}. Up to 20,000 lines or 2 MB. Limit: 10 per minute.'],
  ['POST', '/api/assistant', 'Ask about results. Body: {"question":"...","context":{"scan":{...},"logs":{...}},"lang":"en|hi|ta"}. 400 characters max. 4 per minute.'],
  ['POST', '/api/anomaly/score', 'AI log model. Body: {"sample":0} or {"events":"6 0 0 1 1 2 ..."}.'],
  ['GET', '/api/anomaly/model', 'Model metrics and decision threshold.'],
  ['GET', '/api/health', 'Status, version and which assistant backend is active.'],
]
export default function ApiPage() {
  const root = useRef(null)
  useEffect(() => { revealIn(root.current) }, [])
  return (
    <div className="wrap" ref={root} style={{ paddingTop: 54 }}>
      <div className="tag">Public API</div>
      <h2 style={{ margin: '10px 0 12px' }}>Use it from your own tools.</h2>
      <p className="mut" style={{ maxWidth: 680 }}>Everything on this site is a plain JSON API. No key, no account, and the same safety rules apply: the consent field is required, private and internal addresses are blocked, and limits are per visitor. This is a demo API, not a service with an uptime promise.</p>
      <div className="panel" style={{ marginTop: 22 }} data-reveal>
        {E.map(([m, p, d]) => (<div key={p} style={{ padding: '10px 0', borderBottom: '1px solid var(--line)' }}><div className="endp"><b>{m}</b><code>{p}</code></div><div className="small">{d}</div></div>))}
      </div>
      <div className="panel" style={{ marginTop: 16 }} data-reveal>
        <div className="tag">Example</div>
<pre className="code">{`curl -s https://eip-anomaly-demo.vercel.app/api/check \\
  -H 'Content-Type: application/json' \\
  -d '{"url":"your-own-site.com","consent":true}' | jq '.score, .counts'`}</pre>
        <p className="small">Only scan sites you own or have permission to test. Responses include a numeric score, a letter grade and per-category scores, so you can fail a CI job when the score drops.</p>
<pre className="code">{`# GitHub Actions step: fail the build if your site scores under 80
- run: |
    S=$(curl -s $API/api/check -H 'Content-Type: application/json' \\
        -d '{"url":"my-site.com","consent":true}' | jq .score.score)
    test "$S" -ge 80`}</pre>
      </div>
    </div>
  )
}
