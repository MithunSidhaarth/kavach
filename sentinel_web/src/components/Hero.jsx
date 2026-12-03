import { motion } from 'framer-motion'
import { fadeUp, STATIC } from './Shared.jsx'

function MetaChip({ label, value, mono = true }) {
  return (
    <div className="hairline-card px-3.5 py-2.5 min-w-0">
      <div className="tag text-slate-500">{label}</div>
      <div className={`${mono ? 'font-mono' : ''} text-[13px] text-slate-200 mt-1 truncate`}>{value}</div>
    </div>
  )
}

export default function Hero({ summary }) {
  const sm = summary?.snapshot_meta ?? {}
  const kev = sm['kev.json'] ?? {}
  const epss = sm['epss_cache.json'] ?? {}
  return (
    <header className="relative overflow-hidden">
      <motion.div
        className="absolute -top-32 right-[-10%] w-[520px] h-[520px] rounded-full pointer-events-none"
        style={{ background: 'radial-gradient(circle, rgba(189,69,29,0.09), transparent 65%)' }}
        animate={{ scale: [1, 1.12, 1], opacity: [0.7, 1, 0.7] }}
        transition={{ duration: 9, repeat: Infinity, ease: 'easeInOut' }}
      />
      <div className="max-w-6xl mx-auto px-6 pt-16 pb-10 relative">
        <motion.p variants={fadeUp} initial={STATIC ? false : "hidden"} animate="show" custom={0}
          className="tag text-sky-400 mb-4">BMSCE / AIML - Team 68 - mini-project prototype</motion.p>
        <motion.h1 variants={fadeUp} initial={STATIC ? false : "hidden"} animate="show" custom={1}
          className="text-5xl md:text-6xl font-bold leading-[1.02] tracking-tight text-slate-100">
          Evidence Investigation<br />
          <span className="text-transparent bg-clip-text bg-gradient-to-r from-sky-400 via-cyan-300 to-emerald-300">Platform</span>
        </motion.h1>
        <motion.p variants={fadeUp} initial={STATIC ? false : "hidden"} animate="show" custom={2}
          className="mt-5 max-w-2xl text-slate-400 text-[15px] leading-relaxed">
          One ML core - log anomaly detection - fused with pinned vulnerability intelligence
          (Retire.js / NVD / EPSS / CISA KEV) into a deterministic, fully-auditable
          investigation queue. Every ranked item carries the rules and evidence that put it there.
        </motion.p>
        <motion.div variants={fadeUp} initial={STATIC ? false : "hidden"} animate="show" custom={3}
          className="mt-8 grid grid-cols-2 md:grid-cols-4 gap-3">
          <MetaChip label="Run" value={summary ? summary.run_id : 'loading'} />
          <MetaChip label="Generated" value={summary ? new Date(summary.generated_at).toLocaleString() : '-'} />
          <MetaChip label="KEV catalog" value={kev.catalog_version ? `v${kev.catalog_version}` : '-'} />
          <MetaChip label="EPSS snapshot" value={epss.as_of ?? '-'} />
        </motion.div>
        <motion.div variants={fadeUp} initial={STATIC ? false : "hidden"} animate="show" custom={4}
          className="mt-3 flex flex-wrap items-center gap-2 text-[11px] font-mono text-slate-500">
          <span className="hairline-card px-2.5 py-1">policy: lexicographic tiers, no learned score</span>
          <span className="hairline-card px-2.5 py-1">HIGH_EPSS = {summary?.policy?.HIGH_EPSS ?? '-'}</span>
          <span className="hairline-card px-2.5 py-1">stale log &gt; {summary?.policy?.STALE_LOG_HOURS ?? '-'}h</span>
          <span className="hairline-card px-2.5 py-1">loopback only - no external scanning</span>
        </motion.div>
      </div>
    </header>
  )
}
