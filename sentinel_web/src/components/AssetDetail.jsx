import { useEffect, useState } from 'react'
import { AnimatePresence, motion } from 'framer-motion'
import { getAsset } from '../api.js'
import { Sparkline, TierBadge, STATIC } from './Shared.jsx'

const esc = (s) => String(s) // React escapes on render; keep one named choke point

function CveChip({ cve }) {
  const pct = Math.round((cve.epss_score ?? 0) * 100)
  const cvss = cve.cvss == null ? null
    : (typeof cve.cvss === 'object' ? cve.cvss.baseScore : cve.cvss)
  return (
    <div className={`border rounded-lg px-2.5 py-2 font-mono text-[11px] min-w-[190px]
      ${cve.kev_listed ? 'border-red-500/50 bg-red-500/10' : 'border-edge bg-ink/40'}`}>
      <div className="flex items-center gap-2 flex-wrap">
        <span className="text-slate-200">{esc(cve.cve)}</span>
        {cve.kev_listed && <span className="tag text-red-300">KEV {esc(cve.kev_date_added ?? '')}</span>}
        {cve.fixture && <span className="tag text-fuchsia-300">FIXTURE</span>}
      </div>
      <div className="mt-1.5 h-1 rounded bg-edge overflow-hidden">
        <motion.div className={`h-full ${pct >= 50 ? 'bg-red-400' : pct >= 20 ? 'bg-amber-300' : 'bg-sky-500'}`}
          initial={STATIC ? false : { width: 0 }} animate={{ width: `${pct}%` }}
          transition={{ duration: 0.9, ease: 'easeOut' }} />
      </div>
      <div className="mt-1 text-slate-500">EPSS {(cve.epss_score ?? 0).toFixed(3)} ({pct}%) {cvss != null ? `- CVSS ${cvss}` : ''}</div>
    </div>
  )
}

function ComponentCard({ c }) {
  const [open, setOpen] = useState(STATIC)
  const hasKev = (c.advisories ?? []).some(a => (a.cves ?? []).some(x => x.kev_listed))
  return (
    <div className={`hairline-card p-4 ${hasKev ? 'border-red-500/30' : ''}`}>
      <button onClick={() => setOpen(!open)} className="w-full text-left">
        <div className="flex items-center justify-between gap-3 flex-wrap">
          <div>
            <span className="font-mono text-slate-100">{esc(c.library)}</span>
            <span className="font-mono text-sky-300 ml-2">v{esc(c.version ?? 'unknown')}</span>
            {(c.fixture || c.source === 'fixture') && <span className="tag text-fuchsia-300 ml-2 border border-fuchsia-400/30 rounded px-1.5 py-0.5">FIXTURE - declared inventory</span>}
          </div>
          <div className="tag text-slate-500">{(c.advisories ?? []).length} advisories {open ? '[-]' : '[+]'}</div>
        </div>
        <div className="text-[12px] text-slate-500 mt-1">{esc(c.evidence ?? c.source ?? '')} {c.method ? `- detected via ${esc(c.method)}` : ''}</div>
      </button>
      <AnimatePresence>
        {open && (
          <motion.div initial={STATIC ? false : { height: 0, opacity: 0 }} animate={{ height: 'auto', opacity: 1 }}
            exit={{ height: 0, opacity: 0 }} transition={{ duration: 0.3 }} className="overflow-hidden">
            <div className="mt-3 space-y-3">
              {(c.advisories ?? []).map((a, i) => (
                <div key={i} className="border-t border-edge pt-3">
                  <div className="text-[12px] text-slate-400">{esc(a.summary ?? a.info ?? 'known vulnerabilities')}</div>
                  <div className="flex flex-wrap gap-2 mt-2">
                    {(a.cves ?? []).map((x) => <CveChip key={x.cve} cve={{ ...x, fixture: x.fixture || c.fixture || c.source === 'fixture' }} />)}
                  </div>
                </div>
              ))}
              {(c.advisories ?? []).length === 0 && (
                <div className="text-[12px] text-slate-500 border-t border-edge pt-3">
                  No advisory match in the pinned Retire.js snapshot. Absence of evidence is not evidence of absence.
                </div>
              )}
            </div>
          </motion.div>
        )}
      </AnimatePresence>
    </div>
  )
}

export default function AssetDetail({ assetId, onClose }) {
  const [d, setD] = useState(null)
  useEffect(() => {
    setD(null)
    if (assetId) getAsset(assetId).then(setD).catch(() => setD({ error: true }))
  }, [assetId])

  return (
    <AnimatePresence>
      {assetId && (
        <motion.section
          key={assetId}
          initial={STATIC ? false : { opacity: 0, y: 24 }} animate={{ opacity: 1, y: 0 }} exit={{ opacity: 0, y: 12 }}
          transition={{ duration: 0.4, ease: [0.22, 1, 0.36, 1] }}
          className="max-w-6xl mx-auto px-6 pb-12"
        >
          <div className="hairline-card p-5 md:p-7 relative">
            <button onClick={onClose}
              className="absolute top-4 right-4 tag text-slate-500 hover:text-slate-200 border border-edge rounded-md px-2 py-1 transition-colors">
              close x
            </button>
            {!d && <div className="text-slate-500 font-mono text-sm py-10 text-center">loading asset evidence...</div>}
            {d?.error && <div className="text-red-300 font-mono text-sm py-10 text-center">failed to load asset</div>}
            {d && !d.error && (
              <div>
                <div className="flex flex-wrap items-center gap-3">
                  {d.queue_entry && <TierBadge tier={d.queue_entry.tier} rule={d.queue_entry.rule_id} />}
                  <h3 className="text-2xl font-bold text-slate-100 font-mono">{esc(d.asset.asset_id)}</h3>
                  <span className="tag text-slate-500">{esc(d.asset.name)} / {esc(d.asset.environment)}</span>
                </div>

                <div className="grid md:grid-cols-2 gap-5 mt-6">
                  <div>
                    <h4 className="tag text-slate-400 mb-3">Component inventory + advisories</h4>
                    <div className="space-y-3">
                      {(d.components ?? []).map((c, i) => <ComponentCard key={i} c={c} />)}
                      {(d.components ?? []).length === 0 &&
                        <div className="text-[13px] text-slate-500">No components detected. Unknown is not safe - it is unknown.</div>}
                    </div>
                  </div>
                  <div className="space-y-5">
                    <div>
                      <h4 className="tag text-slate-400 mb-3">Log anomaly evidence</h4>
                      {d.anomaly ? (
                        <div className="hairline-card p-4">
                          <div className="flex items-center gap-3 flex-wrap">
                            <span className={`tag ${d.anomaly.active ? 'text-red-300' : 'text-emerald-300'}`}>
                              {d.anomaly.active ? 'active in recent window' : 'quiet'}
                            </span>
                            <span className="font-mono text-[12px] text-slate-400">
                              score {d.anomaly.score} vs threshold {d.anomaly.threshold} - {esc(d.anomaly.window)}
                            </span>
                          </div>
                          <div className="mt-2">
                            <Sparkline scores={d.anomaly.detail?.recent_scores} threshold={d.anomaly.threshold} />
                          </div>
                          {d.anomaly.evidence_lines?.length > 0 && (
                            <pre className="mt-3 bg-ink/70 border border-edge rounded-lg p-3 text-[11px] font-mono text-slate-400 overflow-x-auto scroll-thin max-h-40">{d.anomaly.evidence_lines.map(esc).join('\n')}</pre>
                          )}
                          <p className="mt-3 text-[11px] text-amber-200/70 leading-relaxed">{esc(d.anomaly.model_disclosure)}</p>
                        </div>
                      ) : <div className="text-[13px] text-slate-500">No log source mapped to this asset.</div>}
                    </div>
                    <div>
                      <h4 className="tag text-slate-400 mb-3">Config findings (passive)</h4>
                      <div className="space-y-2">
                        {(d.config_findings ?? []).map((f, i) => (
                          <div key={i} className="flex items-start gap-3 text-[12px] hairline-card px-3 py-2">
                            <span className={`tag shrink-0 ${f.rule_severity === 'Medium' ? 'text-amber-300' : 'text-slate-400'}`}>{esc(f.rule_severity)}</span>
                            <div>
                              <div className="font-mono text-slate-300">{esc(f.type)}</div>
                              <div className="text-slate-500">{esc(f.evidence)}</div>
                              <div className="text-slate-600 italic mt-0.5">{esc(f.remediation)}</div>
                            </div>
                          </div>
                        ))}
                        {(d.config_findings ?? []).length === 0 &&
                          <div className="text-[13px] text-slate-500">No passive config findings.</div>}
                      </div>
                    </div>
                  </div>
                </div>
              </div>
            )}
          </div>
        </motion.section>
      )}
    </AnimatePresence>
  )
}
