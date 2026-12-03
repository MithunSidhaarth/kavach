import { motion } from 'framer-motion'
import { TierBadge, fadeUp, STATIC } from './Shared.jsx'

function QueueRow({ entry, rank, selected, onSelect, i }) {
  return (
    <motion.button
      variants={fadeUp} initial={STATIC ? false : "hidden"} animate="show" custom={i}
      onClick={() => onSelect(entry.asset_id)}
      className={`w-full text-left hairline-card p-4 md:p-5 transition-colors group
        ${selected ? 'ring-1 ring-sky-500/60 border-sky-500/40' : 'hover:border-hairline'}`}
    >
      <div className="flex flex-wrap items-start gap-4">
        <div className="font-mono text-slate-600 text-xl w-8 pt-0.5 shrink-0 group-hover:text-sky-400 transition-colors">
          {String(rank + 1).padStart(2, '0')}
        </div>
        <div className="flex-1 min-w-0">
          <div className="flex flex-wrap items-center gap-2.5">
            <TierBadge tier={entry.tier} rule={entry.rule_id} />
            <span className="font-mono text-[15px] text-slate-100">{entry.asset_id}</span>
            {entry.fixture && <span className="tag text-fuchsia-300 border border-fuchsia-400/40 bg-fuchsia-400/10 rounded px-1.5 py-0.5">fixture</span>}
            {entry.stale?.log && <span className="tag text-amber-300/80 border border-amber-400/30 bg-amber-400/5 rounded px-1.5 py-0.5">stale log</span>}
            {entry.stale?.scan && <span className="tag text-amber-300/80 border border-amber-400/30 bg-amber-400/5 rounded px-1.5 py-0.5">stale scan</span>}
          </div>
          <p className="text-slate-400 text-[13px] mt-1.5">{entry.tier_label}</p>
          <ul className="mt-2.5 space-y-1">
            {entry.reasons.map((r, k) => (
              <li key={k} className="flex gap-2 text-[12px] text-slate-500 leading-relaxed">
                <span className="text-sky-500/70 font-mono shrink-0">R{k + 1}</span>
                <span className="min-w-0">{r}</span>
              </li>
            ))}
          </ul>
        </div>
        <div className="hidden md:flex flex-col items-end gap-1.5 shrink-0 font-mono text-[11px]">
          {entry.max_epss != null && (
            <div className="text-right">
              <div className="tag text-slate-500">max EPSS</div>
              <div className={`text-lg ${entry.max_epss >= 0.5 ? 'text-red-300' : 'text-slate-300'}`}>
                {entry.max_epss.toFixed(3)}
              </div>
            </div>
          )}
          <div className={`tag ${entry.anomaly_active ? 'text-sky-300' : 'text-slate-600'}`}>
            {entry.anomaly_active ? 'anomaly active' : 'logs quiet'}
          </div>
        </div>
      </div>
    </motion.button>
  )
}

export default function QueueBoard({ queue, unmapped, selected, onSelect }) {
  return (
    <section id="queue" className="max-w-6xl mx-auto px-6 py-12">
      <motion.div variants={fadeUp} initial={STATIC ? false : "hidden"} animate="show" custom={0}>
        <h2 className="text-2xl font-bold text-slate-100">Investigation queue</h2>
        <p className="text-slate-500 text-[13px] mt-1 max-w-2xl">
          Deterministic lexicographic tiers (T1-T8). Position is decided by declared rules only,
          never by a weighted or learned score - reordering the inputs cannot change the ranking logic.
        </p>
      </motion.div>
      <div className="mt-6 space-y-3">
        {queue.map((q, i) => (
          <QueueRow key={q.asset_id} entry={q} rank={i} i={i}
            selected={selected === q.asset_id} onSelect={onSelect} />
        ))}
      </div>
      {unmapped?.length > 0 && (
        <motion.div variants={fadeUp} initial={STATIC ? false : "hidden"} animate="show" custom={1}
          className="mt-6 hairline-card border-dashed p-4">
          <div className="tag text-slate-500 mb-2">unmapped evidence bucket</div>
          {unmapped.map((u, i) => (
            <div key={i} className="text-[12px] text-slate-400 font-mono leading-relaxed">
              {u.log_path} <span className="text-slate-600">({u.lines} lines)</span>
              <div className="text-slate-500 font-sans">{u.note}</div>
            </div>
          ))}
        </motion.div>
      )}
    </section>
  )
}
