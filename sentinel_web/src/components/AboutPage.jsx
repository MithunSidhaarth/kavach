import React, { useEffect, useRef } from 'react'
import { revealIn } from '../lib/anim.js'

const BUILT = ['Stateless API: no database, no sessions. Any instance can answer any request.', 'Passive scanner v2: about 40 checks, all probes in parallel, typical run about a second, transparent score.',
  'SSRF guard: public sites only, ports 80 and 443 only, every redirect re-checked, connects to the address it validated.', 'Log rules for brute force, SQL injection, path traversal, scanner tools, SSH failures.',
  'AI log model (calibrated gradient boosting) loaded once per instance, with honest baselines and a confusion matrix.', 'Assistant with swappable backend: free Groq model when a server key is set, built-in answers otherwise.',
  'Scan history in your own browser, printable report, English, Hindi, Tamil and Kannada UI, public JSON API.', 'Tests and a CI workflow in the project zip.']
const PLAN = ['Wire the investigation queue to the model so findings and anomalies land in one ranked list.', 'Raw log parser (Drain3) so the model can read real nginx, Apache and app logs, not only HDFS event IDs.',
  'Proof of ownership (DNS TXT or a file on the site) instead of a tick box, and user accounts.', 'Shared rate limits (Redis) and a background queue for slow scans.',
  'Stored history on a server, CVE, EPSS and CISA KEV lookups for detected software.', 'Browser extension that warns about risky links (local rules only, it would not scan other people\'s sites).']
export default function AboutPage() {
  const root = useRef(null)
  useEffect(() => { revealIn(root.current) }, [])
  return (
    <div className="wrap" ref={root} style={{ paddingTop: 54 }}>
      <div className="tag">How it is built</div>
      <h2 style={{ margin: '10px 0 12px' }}>A working prototype, designed to grow.</h2>
      <div className="panel" style={{ marginTop: 20 }} data-reveal>
<pre className="code">{`Browser (React + Vite, anime.js)
   |  JSON over HTTPS
   v
API layer          api/index.py        validates input, applies limits, no business logic
   |-- netguard    decides which hosts may be contacted (blocks private addresses)
   |-- limits      per-visitor rate limits
   |-- scanner     passive website checks, parallel probes, score
   |-- loganalysis rule-based log checks with evidence lines
   |-- assistant   Groq (free tier) or built-in answers, grounded in your results
   '-- model       calibrated gradient boosting on HDFS block features, loaded once (numpy only)`}</pre>
      </div>
      <div className="grid2" style={{ marginTop: 16 }}>
        <div className="panel" data-reveal><h3>Built and working</h3><ul className="ok" style={{ gridTemplateColumns: '1fr' }}>{BUILT.map((b) => <li key={b}>{b}</li>)}</ul></div>
        <div className="panel" data-reveal><h3>Not built yet</h3><ul style={{ margin: '10px 0 0', paddingLeft: 18, color: '#383c33', fontSize: 14, lineHeight: 1.7 }}>{PLAN.map((b) => <li key={b}>{b}</li>)}</ul></div>
      </div>
      <div className="panel" style={{ marginTop: 16 }} data-reveal>
        <h3>How it would scale</h3>
        <p className="small" style={{ marginTop: 8 }}><b>Per-user limits</b> with sign-in and Redis counters at the edge. <b>Queue and workers</b>: the page submits a scan job, a worker pool runs it, the page polls. <b>Caching</b> per site for a few minutes (a small in-memory version runs today). <b>Model service</b> run separately so it scales and updates on its own. <b>Log pipeline</b>: collector, parser, model, then a database for trends and alerts.</p>
      </div>
    </div>
  )
}
