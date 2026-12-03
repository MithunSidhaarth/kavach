import { motion } from 'framer-motion'
import { fadeUp, STATIC } from './Shared.jsx'

const LIMITS = [
  ['Demo detector', 'scores synthetic scenario logs - it proves the pipeline works, not that it catches real attacks'],
  ['Benchmark labels', 'handcrafted system-fault rules on 26 minutes of HDFS, not attack ground truth'],
  ['Advisories', 'pinned snapshots stamped as-of their dates - they age, and unknown never means safe'],
  ['Queue order', 'declared rules, not a risk score - read the reasons, not just the rank'],
]

export default function LimitsStrip() {
  return (
    <section className="max-w-6xl mx-auto px-6 py-10">
      <motion.div variants={fadeUp} initial={STATIC ? false : "hidden"} animate="show"
        className="hairline-card border-dashed p-5">
        <div className="tag text-slate-500 mb-3">what this prototype does not claim</div>
        <div className="grid sm:grid-cols-2 lg:grid-cols-4 gap-4">
          {LIMITS.map(([k, v], i) => (
            <motion.div key={k} variants={fadeUp} initial={STATIC ? false : "hidden"} animate="show"
              custom={i}>
              <div className="text-[13px] font-medium text-slate-300">{k}</div>
              <div className="text-[12px] text-slate-500 mt-1 leading-relaxed">{v}</div>
            </motion.div>
          ))}
        </div>
      </motion.div>
    </section>
  )
}
