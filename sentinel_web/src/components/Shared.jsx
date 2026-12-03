import { useEffect, useRef, useState } from 'react'
import { motion, useInView } from 'framer-motion'

// Headless capture renders final states immediately so screenshots show the
// settled page; real browsers get the full motion design.
export const STATIC = typeof navigator !== 'undefined'
  && /HeadlessChrome/.test(navigator.userAgent)

export function CountUp({ value, decimals = 0, duration = 1.1, className = '' }) {
  const ref = useRef(null)
  const inView = useInView(ref, { once: true, margin: '-40px' })
  const [v, setV] = useState(STATIC ? value ?? 0 : 0)
  useEffect(() => {
    if (STATIC) { setV(value ?? 0); return }
    if (!inView || value == null) return
    const t0 = performance.now()
    let raf
    const step = (t) => {
      const p = Math.min((t - t0) / (duration * 1000), 1)
      const eased = 1 - Math.pow(1 - p, 3)
      setV(value * eased)
      if (p < 1) raf = requestAnimationFrame(step)
    }
    raf = requestAnimationFrame(step)
    return () => cancelAnimationFrame(raf)
  }, [inView, value, duration])
  return <span ref={ref} className={className}>{v.toFixed(decimals)}</span>
}

export function Sparkline({ scores, threshold, width = 260, height = 56 }) {
  if (!scores || scores.length === 0) return null
  const max = Math.max(...scores, threshold ?? 0, 1e-6) * 1.08
  const px = (i) => (i / Math.max(scores.length - 1, 1)) * (width - 8) + 4
  const py = (v) => height - 6 - (v / max) * (height - 12)
  const pts = scores.map((s, i) => `${px(i)},${py(s)}`).join(' ')
  const path = `M ${pts.replaceAll(' ', ' L ')}`
  return (
    <svg width={width} height={height} className="block">
      {threshold != null && (
        <line x1="0" x2={width} y1={py(threshold)} y2={py(threshold)}
          stroke="#a33226" strokeDasharray="4 3" strokeWidth="1" opacity="0.7" />
      )}
      <motion.polyline
        points={pts} fill="none" stroke="#38657f" strokeWidth="2"
        strokeLinejoin="round" strokeLinecap="round"
        initial={STATIC ? false : { pathLength: 0, opacity: 0 }}
        animate={{ pathLength: 1, opacity: 1 }}
        transition={{ duration: 1.1, ease: 'easeOut' }}
      />
      {scores.map((s, i) => (
        <motion.circle key={i} cx={px(i)} cy={py(s)} r={threshold != null && s >= threshold ? 4 : 2.5}
          fill={threshold != null && s >= threshold ? '#a33226' : '#38657f'}
          initial={STATIC ? false : { scale: 0 }} animate={{ scale: 1 }}
          transition={{ delay: 0.5 + i * 0.12, type: 'spring', stiffness: 300, damping: 15 }} />
      ))}
      <text x="4" y="10" className="fill-slate-500" fontSize="9" fontFamily="JetBrains Mono">window anomaly scores</text>
    </svg>
  )
}

export function TierBadge({ tier, rule }) {
  return (
    <span className={`tier-${tier} tag inline-flex items-center gap-1.5 border rounded-md px-2 py-1`}>
      {tier === 'T1' && <span className="relative flex h-1.5 w-1.5">
        <span className="animate-ping absolute inline-flex h-full w-full rounded-full bg-red-400 opacity-60" />
        <span className="relative inline-flex rounded-full h-1.5 w-1.5 bg-red-400" />
      </span>}
      {tier} {rule ? `/ ${rule}` : ''}
    </span>
  )
}

export const fadeUp = {
  hidden: { opacity: 0, y: 18 },
  show: (i = 0) => ({
    opacity: 1, y: 0,
    transition: { delay: i * 0.07, duration: 0.55, ease: [0.22, 1, 0.36, 1] },
  }),
}
