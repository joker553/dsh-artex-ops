// Identity differential matrix (pt_authz).
//
// IDOR/BFLA/tenant-isolation are not "payload" bugs: they are "the wrong identity
// got the right data" bugs. So instead of a payload list, this runs the SAME
// request under several identities (owner first, then attacker identities) and
// compares what came back. A flag needs both sides to be 2xx/3xx AND the response
// bodies to be substantially the same — the owner sees a resource and another
// identity sees that same resource.
//
// Caller contract: identities[0] is the owner / baseline (the identity that is
// supposed to see the resource). Every other identity is expected to be denied.
import { sendHttp, textSimilarity, snippet } from './http.js'

export const AUTHZ_CLASSES = ['idor-bola', 'bfla', 'tenant-isolation', 'forced-browsing', 'auth-bypass']

function ok(status) {
  return status >= 200 && status < 400
}

/**
 * @param {object} opts
 * @param {Array<{label:string,method?:string,url:string,body?:any}>} opts.requests
 * @param {Array<{name:string,headers?:object}>} opts.identities  identities[0] = baseline / owner
 * @param {object} [opts.commonHeaders]
 * @param {number} [opts.timeoutMs]
 */
export async function runAuthzMatrix({ requests = [], identities = [], commonHeaders = {}, timeoutMs = 9000 } = {}) {
  if (requests.length === 0) throw new Error('pt_authz: 没有请求（url 必填）')
  if (identities.length < 2) throw new Error('pt_authz: 至少需要 2 个身份：identities[0]=owner/基线，其余=应被拒绝的身份')
  const rows = []
  for (const request of requests) {
    const method = String(request.method ?? 'GET').toUpperCase()
    const cells = []
    for (const identity of identities) {
      const headers = { ...commonHeaders, ...(identity.headers ?? {}) }
      const result = await sendHttp({ method, url: request.url, headers, body: request.body, timeoutMs })
      cells.push({
        identity: identity.name,
        status: result.status,
        ms: result.ms,
        bytes: result.bytes,
        error: result.error,
        body: result.body,
        headers: result.headers,
      })
    }
    rows.push({ request: { label: request.label, method, url: request.url }, cells })
  }

  const flags = []
  for (const row of rows) {
    const baseline = row.cells[0]
    if (!ok(baseline.status)) continue
    for (let i = 1; i < row.cells.length; i++) {
      const cell = row.cells[i]
      if (!ok(cell.status)) continue
      const similarity = textSimilarity(baseline.body, cell.body)
      const bothEmpty = baseline.bytes === 0 && cell.bytes === 0
      if (similarity >= 0.6 || (bothEmpty && baseline.status === cell.status)) {
        flags.push({
          request: row.request,
          identity: cell.identity,
          baselineIdentity: baseline.identity,
          baselineStatus: baseline.status,
          baselineBytes: baseline.bytes,
          status: cell.status,
          bytes: cell.bytes,
          similarity: Math.round(similarity * 100) / 100,
          kind: 'cross-identity',
          detail: `${cell.identity}(${cell.status}, ${cell.bytes}B, sim ${Math.round(similarity * 100) / 100}) 能读到 ${baseline.identity}(${baseline.status}, ${baseline.bytes}B) 的资源`,
          requestLine: `${row.request.method} ${row.request.url}`,
          evidenceSnippet: snippet(cell.body, 300),
        })
      }
    }
  }

  return {
    rows: rows.map((row) => ({
      request: row.request,
      cells: row.cells.map((cell) => ({
        identity: cell.identity,
        status: cell.status,
        ms: cell.ms,
        bytes: cell.bytes,
        error: cell.error,
        snippet: snippet(cell.body, 160),
      })),
    })),
    flags,
  }
}
