export async function post(url, body) {
  const r = await fetch(url, { method: 'POST', headers: { 'Content-Type': 'application/json' }, body: JSON.stringify(body) })
  let d = {}
  try { d = await r.json() } catch (e) { /* non-json */ }
  if (!r.ok) throw new Error(d.error || 'Server error ' + r.status)
  return d
}
export async function get(url) {
  const r = await fetch(url)
  if (!r.ok) throw new Error('Server error ' + r.status)
  return r.json()
}
