import React, { useEffect, useRef } from 'react'
import { animate } from 'animejs'

// Attack paths drawn from the basic checks. Each path lists the finding ids that keep it open.
// When every check in a path passes, the path is shown closed. Honest framing: this is a picture
// of what the found gaps enable, not proof the site was or can be broken into.
const PATHS = [
  { id: 'intercept', name: 'Spy on the connection', impact: 'Read or change what visitors send, including passwords',
    steps: ['no-https', 'no-https-redirect', 'hsts-missing', 'hsts-short', 'tls-old-negotiated', 'tls-legacy-accepted', 'tls-weak-cipher', 'form-http', 'password-over-http', 'mixed-active', 'mixed-passive'] },
  { id: 'inject', name: 'Run code on your pages', impact: 'Steal visitor sessions or show them fake content',
    steps: ['csp-missing', 'csp-weak', 'nosniff-missing', 'no-sri'] },
  { id: 'clicks', name: 'Hijack visitor clicks', impact: 'Trick visitors into actions they never meant',
    steps: ['clickjacking', 'coop-missing'] },
  { id: 'recon', name: 'Look up known weaknesses', impact: 'Match your exact software versions to public bug lists',
    steps: ['server-version', 'x-powered-by', 'aspnet-version', 'generator', 'old-apache', 'old-nginx', 'old-php', 'dir-listing', 'robots-sensitive'] },
  { id: 'email', name: 'Send email as your domain', impact: 'Scam mail that looks like it came from you',
    steps: ['spf-open', 'spf-noend', 'spf-lookups', 'dmarc-none'] },
]

const SHORT = {
  'no-https': 'no HTTPS', 'no-https-redirect': 'http stays open', 'hsts-missing': 'no HSTS', 'hsts-short': 'short HSTS',
  'tls-old-negotiated': 'old TLS', 'tls-legacy-accepted': 'old TLS accepted', 'tls-weak-cipher': 'weak cipher',
  'form-http': 'form over http', 'password-over-http': 'password over http', 'mixed-active': 'mixed content', 'mixed-passive': 'mixed files',
  'csp-missing': 'no CSP', 'csp-weak': 'weak CSP', 'nosniff-missing': 'no nosniff', 'no-sri': 'no SRI',
  'clickjacking': 'framing allowed', 'coop-missing': 'no isolation',
  'server-version': 'server version', 'x-powered-by': 'x-powered-by', 'aspnet-version': 'asp.net version', 'generator': 'generator tag',
  'old-apache': 'old Apache', 'old-nginx': 'old nginx', 'old-php': 'old PHP', 'dir-listing': 'open folders', 'robots-sensitive': 'robots hints',
  'spf-open': 'open SPF', 'spf-noend': 'soft SPF', 'spf-lookups': 'SPF lookups', 'dmarc-none': 'no DMARC',
}

export default function AttackMap({ findings, ml }) {
  const ref = useRef(null)
  const open = {}
  ;(findings || []).forEach((f) => { if (f && f.id) open[f.id] = f.severity || 'low' })
  const rows = PATHS.map((p) => {
    const active = p.steps.filter((s) => open[s])
    return { ...p, active, closed: active.length === 0 }
  })
  const openCount = rows.filter((r) => !r.closed).length
  const scam = ml && typeof ml.probability === 'number' && ml.probability >= 0.5
  useEffect(() => {
    if (ref.current) animate(ref.current.querySelectorAll('.am-row'), { opacity: [0, 1], translateX: [-18, 0], delay: (el, i) => i * 90, duration: 520, ease: 'outExpo' })
  }, [JSON.stringify(Object.keys(open).sort())])
  return (
    <div className="amap" ref={ref}>
      <div className="am-head">
        <div className="tag">Attack paths</div>
        <p className="small mut">How an attacker could combine the gaps this check found, step by step. Drawn from these basic checks only, not from attacking the site. Fix a gap and re-run the check to watch its path close.</p>
      </div>
      <div className="am-grid">
        <div className="am-node am-src">Attacker</div>
        <div className="am-rows">
          {rows.map((r) => (
            <div key={r.id} className={`am-row ${r.closed ? 'closed' : 'open'}`}>
              <div className="am-path">
                <div className="am-pname">{r.name}<span className={`am-state ${r.closed ? 'ok' : 'bad'}`}>{r.closed ? 'path closed' : 'open'}</span></div>
                <div className="am-steps">
                  {r.steps.filter((s) => open[s]).map((s) => (
                    <span key={s} className={`am-chip sev-${open[s]}`} title={(findings.find((f) => f.id === s) || {}).title || s}>{SHORT[s] || s}</span>
                  ))}
                  {r.steps.filter((s) => !open[s] && SHORT[s]).slice(0, r.closed ? 3 : 2).map((s) => (
                    <span key={s} className="am-chip done">{SHORT[s]}</span>
                  ))}
                  {r.closed && <span className="am-chip done">all checks pass</span>}
                </div>
              </div>
              <div className="am-impact">{r.impact}</div>
            </div>
          ))}
          {scam && (
            <div className="am-row open am-scam">
              <div className="am-path">
                <div className="am-pname">Lure visitors to a lookalike<span className="am-state bad">AI signal</span></div>
                <div className="am-steps"><span className="am-chip sev-medium">address reads like a scam to the AI ({Math.round(ml.probability * 100)}%)</span></div>
              </div>
              <div className="am-impact">Visitors could trust a copy of this address elsewhere</div>
            </div>
          )}
        </div>
      </div>
      <p className="small mut am-foot">{openCount === 0 ? 'Every path we check is closed. A clean basic check is not proof a site is secure.' : `${openCount} of ${rows.length}${scam ? ' +1' : ''} paths open. Close the highest-severity gap in each first.`}</p>
    </div>
  )
}
