// Shared fetch helper for the differential (pt_authz) and bypass (pt_bypass) engines.
// Mirrors the probe engine's request shape so the three tools behave identically
// with respect to redirects, timeouts and response capture.

export async function sendHttp({ method = 'GET', url = '', headers = {}, body = undefined, timeoutMs = 9000 } = {}) {
  const started = performance.now()
  const init = {
    method: String(method).toUpperCase(),
    headers: { 'user-agent': 'artex-ops-probe/1.0', ...headers },
    redirect: 'manual',
    signal: AbortSignal.timeout(timeoutMs),
  }
  let payload = body
  if (payload !== undefined && payload !== null && typeof payload === 'object') {
    const hasType = Object.keys(init.headers).some((key) => key.toLowerCase() === 'content-type')
    if (!hasType) init.headers['content-type'] = 'application/json'
    payload = JSON.stringify(payload)
  }
  if (init.method === 'GET' || init.method === 'HEAD') payload = undefined
  if (payload !== undefined && payload !== null) init.body = payload
  try {
    const response = await fetch(url, init)
    const text = await response.text()
    const headersOut = {}
    for (const [key, value] of response.headers.entries()) headersOut[key.toLowerCase()] = value
    return {
      status: response.status,
      ms: Math.round(performance.now() - started),
      headers: headersOut,
      body: text.length > 60000 ? `${text.slice(0, 60000)}…` : text,
      bytes: text.length,
      error: '',
    }
  } catch (error) {
    return {
      status: 0,
      ms: Math.round(performance.now() - started),
      headers: {},
      body: '',
      bytes: 0,
      error: String(error?.message ?? error),
    }
  }
}

/** 文本相似度（0..1）：数字归一 + 词集合 Jaccard。用来判断"两个身份拿到的是不是同一份数据"。 */
export function textSimilarity(a, b) {
  const norm = (text) => String(text ?? '').replace(/\d+/g, '#').replace(/\s+/g, ' ').trim()
  const x = norm(a)
  const y = norm(b)
  if (x === y) return 1
  if (x === '' || y === '') return 0
  const xs = new Set(x.split(' '))
  const ys = new Set(y.split(' '))
  let inter = 0
  for (const token of xs) if (ys.has(token)) inter += 1
  return inter / (xs.size + ys.size - inter)
}

export function snippet(text, max = 400) {
  return String(text ?? '').replace(/\s+/g, ' ').slice(0, max)
}
