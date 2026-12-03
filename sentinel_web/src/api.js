const j = async (url) => {
  const r = await fetch(url)
  if (!r.ok) throw new Error(`${url} -> ${r.status}`)
  return r.json()
}
export const getSummary = () => j('/api/summary')
export const getQueue = () => j('/api/queue')
export const getAssets = () => j('/api/assets')
export const getAsset = (id) => j(`/api/assets/${id}`)
export const getEval = () => j('/api/eval')
