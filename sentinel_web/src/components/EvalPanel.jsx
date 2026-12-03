import { motion } from 'framer-motion'
import { CountUp, fadeUp, STATIC } from './Shared.jsx'

function ModelRow({ name, r, highlight }) {
  return (
    <tr className={highlight ? 'bg-sky-500/5' : ''}>
      <td className="py-2.5 pr-4 font-mono text-[12px] text-slate-300">{name}</td>
      {['precision', 'recall', 'f1'].map(k => (
        <td key={k} className="py-2.5 px-3 text-center font-mono text-[13px] text-slate-100">
          <CountUp value={r[k]} decimals={3} />
        </td>
      ))}
      <td className="py-2.5 px-3 text-center font-mono text-[13px] text-slate-400">
        <CountUp value={r.pr_auc} decimals={3} />
      </td>
      <td className="py-2.5 pl-3 text-center font-mono text-[13px] text-slate-400">
        <CountUp value={r.fp_per_10k} decimals={1} />
      </td>
    </tr>
  )
}

export default function EvalPanel({ evalData }) {
  if (!evalData) return null
  const d = evalData
  const res = d.results ?? {}
  const ov = d.overlap ?? {}
  return (
    <section id="benchmark" className="max-w-6xl mx-auto px-6 py-12">
      <motion.div variants={fadeUp} initial={STATIC ? false : "hidden"} animate="show">
        <h2 className="text-2xl font-bold text-slate-100">Reproducible benchmark</h2>
        <p className="text-slate-500 text-[13px] mt-1 max-w-3xl">
          {d.dataset?.lines?.toLocaleString()} lines of the public HDFS log benchmark
          ({d.dataset?.blocks?.toLocaleString()} block traces, a ~26-minute slice),
          split 60/20/20 by first-seen time, using the benchmark's shipped pre-parsed
          event IDs. Threshold tuned on validation only; the test split was scored exactly
          once. Labels are handcrafted system-fault rules, not attacks - treat this as a
          small within-burst smoke evaluation, not evidence about real detection.
        </p>
      </motion.div>

      <div className="grid md:grid-cols-5 gap-5 mt-7">
        <motion.div variants={fadeUp} initial={STATIC ? false : "hidden"} animate="show" custom={0}
          className="md:col-span-3 hairline-card p-5">
          <div className="tag text-slate-500 mb-3">test-split results (scored once)</div>
          <div className="overflow-x-auto scroll-thin -mx-1 px-1">
          <table className="w-full min-w-[430px]">
            <thead>
              <tr className="tag text-slate-500 text-left border-b border-edge">
                <th className="pb-2 pr-4">model</th>
                <th className="pb-2 px-3 text-center">P</th>
                <th className="pb-2 px-3 text-center">R</th>
                <th className="pb-2 px-3 text-center">F1</th>
                <th className="pb-2 px-3 text-center">PR-AUC</th>
                <th className="pb-2 pl-3 text-center">FP/10k</th>
              </tr>
            </thead>
            <tbody className="divide-y divide-edge/60">
              {Object.entries(res).map(([name, r]) => (
                <ModelRow key={name} name={name.replace(/_/g, ' ')} r={r} highlight={name.startsWith('baseline')} />
              ))}
            </tbody>
          </table>
          </div>
          <p className="mt-4 text-[12px] text-slate-400 leading-relaxed">
            On this slice ({d.split?.test?.anomalies} test positives), the candidate did not
            beat the baseline. We report that as-is - a null result is a valid result, and this
            sample says nothing about drift or generalization. Scores are model outputs, not
            calibrated probabilities or confidence.
          </p>
        </motion.div>

        <motion.div variants={fadeUp} initial={STATIC ? false : "hidden"} animate="show" custom={1}
          className="md:col-span-2 space-y-4">
          <div className="hairline-card p-5">
            <div className="tag text-slate-500 mb-3">split integrity</div>
            <div className="flex flex-col sm:flex-row sm:items-center gap-1.5 font-mono text-[10px]">
              {['train', 'val', 'test'].map((k, i) => (
                <div key={k} className={`rounded-md px-2 py-2 text-center border border-edge
                  ${i === 0 ? 'sm:flex-[6] bg-sky-500/10 text-sky-300' : i === 1 ? 'sm:flex-[2] bg-amber-400/10 text-amber-300' : 'sm:flex-[2] bg-red-500/10 text-red-300'}`}>
                  {k}<br />{d.split?.[k]?.n} blocks / {d.split?.[k]?.anomalies} anom
                </div>
              ))}
            </div>
            <ul className="mt-3 text-[11.5px] text-slate-500 space-y-1.5 leading-relaxed">
              <li>whole block traces only - no trace appears in two splits</li>
              <li>unseen templates: baseline treats them as maximally rare, the
                regression ignores them - an asymmetry we disclose, not resolve</li>
              <li>{ov.signatures?.test_blocks_seen_signature}/{d.split?.test?.n} test blocks reuse a training
                signature (set of templates; ignores count and order)</li>
              <li>grouped by first-seen start time, so long blocks can overlap
                split boundaries - not a strict forward holdout</li>
              <li>traces cut at the file boundary may be partial and are disclosed</li>
            </ul>
          </div>
          <div className="hairline-card p-5">
            <div className="tag text-slate-500 mb-2">ingest measurement</div>
            <div className="font-mono text-lg text-slate-200">
              <CountUp value={d.throughput?.lines_per_sec} decimals={0} />
              <span className="text-[12px] text-slate-500"> lines/sec</span>
            </div>
            <div className="font-mono text-[12px] text-slate-500 mt-1">
              peak RSS {d.throughput?.peak_rss_mb} MB
            </div>
            <p className="text-[11px] text-slate-600 mt-2 leading-relaxed">
              Structured-CSV ingest only - not raw parsing, features, model, or end-to-end.
              One-run whole-process peak memory.
            </p>
          </div>
        </motion.div>
      </div>

      <motion.p variants={fadeUp} initial={STATIC ? false : "hidden"} animate="show" custom={2}
        className="mt-4 font-mono text-[10.5px] text-slate-600 break-all leading-relaxed">
        data sha256 {d.dataset?.file_hashes?.['HDFS_100k.log_structured.csv']?.sha256?.slice(0, 32)}...
        / labels sha256 {d.dataset?.file_hashes?.['anomaly_label.csv']?.sha256?.slice(0, 32)}...
        / rerun: python3 eval/eval_logs.py
      </motion.p>
    </section>
  )
}
