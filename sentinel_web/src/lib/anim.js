import { animate, stagger } from 'animejs'
export const reduced = () => typeof window !== 'undefined' && window.matchMedia('(prefers-reduced-motion: reduce)').matches

export function revealIn(root, selector = '[data-reveal]', delay = 0) {
  if (!root) return
  const els = root.querySelectorAll(selector)
  if (!els.length) return
  const show = () => els.forEach((e) => { e.style.opacity = '1'; e.style.transform = '' })
  if (reduced()) { show(); return }
  try {
    animate(els, { opacity: [0, 1], translateY: [18, 0], duration: 700, delay: stagger(70, { start: delay }), ease: 'outExpo' })
    setTimeout(show, delay + 700 + els.length * 70 + 250)
  } catch (err) { show() }
}

export function countUp(el, to, duration = 1200) {
  if (!el) return
  if (reduced()) { el.textContent = Math.round(to); return }
  const o = { v: 0 }
  animate(o, { v: to, duration, ease: 'outExpo', onUpdate: () => { el.textContent = Math.round(o.v) } })
}

export function ringTo(circle, pct, circumference, duration = 1400) {
  if (!circle) return
  const off = circumference * (1 - pct / 100)
  if (reduced()) { circle.style.strokeDashoffset = off; return }
  animate(circle, { strokeDashoffset: [circumference, off], duration, ease: 'outExpo' })
}

export function barTo(el, pct, delay = 0) {
  if (!el) return
  if (reduced()) { el.style.width = pct + '%'; return }
  animate(el, { width: ['0%', pct + '%'], duration: 1000, delay, ease: 'outExpo' })
}
