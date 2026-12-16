// Recording traffic proxy (pt_record).
//
// Two capture modes, same recorder:
//   • forward proxy  — browser/curl points its HTTP proxy at 127.0.0.1:<port>;
//                      absolute-URI requests are forwarded and recorded.
//   • reverse proxy  — start with `upstream=http://target`; relative requests
//                      (e.g. GET /api/login) are forwarded to the upstream and
//                      recorded. Good for curl or a test harness that cannot set a
//                      system proxy.
//
// HTTPS in forward-proxy mode arrives as CONNECT: without a generated CA we do not
// decrypt it, we only record the CONNECT host:port and tunnel the bytes. For TLS
// bodies use the browser's HAR export instead (pt_recon action=import), which is
// also how the DSH browser's authenticated traffic gets in.
//
// Recorded exchanges stay on local disk only: <dataDir>/traffic.ndjson (dataDir is
// never committed). Each record carries the request/response headers and bodies
// (bodies truncated at 64 KiB) so pt_record import can turn them into assets.
import http from 'node:http'
import net from 'node:net'
import fs from 'node:fs'
import path from 'node:path'

const MAX_BODY = 64 * 1024

function clip(text) {
  const value = String(text ?? '')
  return value.length > MAX_BODY ? `${value.slice(0, MAX_BODY)}…(truncated)` : value
}

function headerPairs(headers = {}) {
  return Object.entries(headers).map(([name, value]) => ({
    name,
    value: Array.isArray(value) ? value.join(', ') : String(value ?? ''),
  }))
}

export class TrafficRecorder {
  constructor({ root, log = () => {} } = {}) {
    this.root = root
    this.log = log
    this.server = null
    this.sockets = new Set()
    this.entries = []
    this.seq = 0
    this.port = 0
    this.upstream = ''
    this.file = root ? path.join(root, 'traffic.ndjson') : ''
  }

  info() {
    return {
      running: this.server !== null,
      port: this.port,
      url: this.server ? `http://127.0.0.1:${this.port}` : '',
      upstream: this.upstream,
      recorded: this.entries.length,
      file: this.file,
    }
  }

  record(entry) {
    this.seq += 1
    const row = { id: `rec-${this.seq}`, ts: Date.now(), ...entry }
    this.entries.push(row)
    if (this.entries.length > 3000) this.entries.splice(0, this.entries.length - 3000)
    if (this.file) {
      try {
        fs.appendFileSync(this.file, `${JSON.stringify(row)}\n`, 'utf8')
      } catch {}
    }
    return row
  }

  list({ limit = 20 } = {}) {
    return this.entries.slice(-Math.max(1, Math.min(100, Number(limit) || 20))).reverse()
  }

  async start({ port = 18090, upstream = '' } = {}) {
    if (this.server) return this.info()
    this.upstream = String(upstream ?? '').replace(/\/+$/, '')
    const server = http.createServer((req, res) => {
      this.handle(req, res).catch((error) => {
        try {
          res.writeHead(502, { 'content-type': 'text/plain' })
          res.end(`recorder error: ${error?.message ?? error}`)
        } catch {}
      })
    })
    server.on('connect', (req, clientSocket, head) => {
      const hostPort = String(req.url ?? '')
      const [host, portText] = hostPort.split(':')
      const targetPort = Number(portText) || 443
      this.record({
        method: 'CONNECT',
        url: `https://${hostPort}`,
        tunnel: true,
        status: 200,
        note: 'HTTPS 隧道：未解密（无 CA），只记录目标；抓 TLS 内容请用浏览器导出 HAR → pt_recon action=import',
      })
      const upstreamSocket = net.connect(targetPort, host, () => {
        clientSocket.write('HTTP/1.1 200 Connection Established\r\n\r\n')
        if (head && head.length > 0) upstreamSocket.write(head)
        upstreamSocket.pipe(clientSocket)
        clientSocket.pipe(upstreamSocket)
      })
      upstreamSocket.on('error', () => clientSocket.destroy())
      clientSocket.on('error', () => upstreamSocket.destroy())
    })
    this.server = server
    await new Promise((resolve, reject) => {
      const onError = (error) => reject(error)
      server.once('error', onError)
      const listenPort = Number.isFinite(Number(port)) && Number(port) >= 0 ? Number(port) : 18090
      server.listen(listenPort, '127.0.0.1', () => {
        server.removeListener('error', onError)
        this.port = server.address().port
        resolve()
      })
    })
    server.on('connection', (socket) => {
      this.sockets.add(socket)
      socket.on('close', () => this.sockets.delete(socket))
    })
    this.log(`recorder listening on 127.0.0.1:${this.port}`)
    return this.info()
  }

  async stop() {
    const server = this.server
    this.server = null
    if (!server) return this.info()
    for (const socket of this.sockets) {
      try {
        socket.destroy()
      } catch {}
    }
    this.sockets.clear()
    await new Promise((resolve) => server.close(resolve))
    return this.info()
  }

  clear() {
    this.entries = []
    this.seq = 0
    if (this.file) {
      try {
        fs.writeFileSync(this.file, '', 'utf8')
      } catch {}
    }
    return this.info()
  }

  async handle(req, res) {
    const started = Date.now()
    const rawUrl = String(req.url ?? '')
    let targetUrl = ''
    if (/^https?:\/\//i.test(rawUrl)) targetUrl = rawUrl
    else if (this.upstream !== '') targetUrl = new URL(rawUrl, `${this.upstream}/`).toString()
    if (targetUrl === '') {
      res.writeHead(400, { 'content-type': 'text/plain' })
      res.end('artex recorder: 需要绝对 URI（代理模式）或 start 时给 upstream（反代模式）')
      return
    }
    const chunks = []
    let size = 0
    for await (const chunk of req) {
      chunks.push(chunk)
      size += chunk.length
      if (size > 2 * 1024 * 1024) break
    }
    const requestBody = Buffer.concat(chunks).toString('utf8')
    const headers = {}
    for (const [key, value] of Object.entries(req.headers)) {
      if (key === 'proxy-connection' || key === 'host' || key === 'content-length') continue
      headers[key] = Array.isArray(value) ? value.join(', ') : value
    }
    const parsed = new URL(targetUrl)
    headers.host = parsed.host
    const method = String(req.method ?? 'GET').toUpperCase()
    let response
    try {
      response = await fetch(targetUrl, {
        method,
        headers,
        body: method === 'GET' || method === 'HEAD' ? undefined : requestBody,
        redirect: 'manual',
        signal: AbortSignal.timeout(30000),
      })
      const buffer = Buffer.from(await response.arrayBuffer())
      const responseText = buffer.toString('utf8')
      const responseHeaders = {}
      for (const [key, value] of response.headers.entries()) {
        if (key === 'content-encoding' || key === 'transfer-encoding' || key === 'content-length') continue
        responseHeaders[key] = value
      }
      this.record({
        method,
        url: targetUrl,
        requestHeaders: headers,
        requestBody: clip(requestBody),
        status: response.status,
        responseHeaders,
        responseBody: clip(responseText),
        contentType: response.headers.get('content-type') ?? '',
        durationMs: Date.now() - started,
      })
      res.writeHead(response.status, responseHeaders)
      res.end(buffer)
    } catch (error) {
      this.record({
        method,
        url: targetUrl,
        requestHeaders: headers,
        requestBody: clip(requestBody),
        status: 0,
        error: String(error?.message ?? error),
        durationMs: Date.now() - started,
      })
      res.writeHead(502, { 'content-type': 'text/plain' })
      res.end(`recorder upstream error: ${error?.message ?? error}`)
    }
  }

  /** Convert recorded HTTP exchanges into a minimal HAR that discover.importHar accepts. */
  har() {
    const entries = []
    for (const entry of this.entries) {
      if (entry.tunnel || entry.method === 'CONNECT') continue
      let parsed
      try {
        parsed = new URL(entry.url)
      } catch {
        continue
      }
      entries.push({
        startedDateTime: new Date(entry.ts).toISOString(),
        time: entry.durationMs ?? 0,
        request: {
          method: entry.method,
          url: entry.url,
          httpVersion: 'HTTP/1.1',
          headers: headerPairs(entry.requestHeaders),
          queryString: [...parsed.searchParams.entries()].map(([name, value]) => ({ name, value })),
          cookies: [],
          headersSize: -1,
          bodySize: Buffer.byteLength(entry.requestBody ?? ''),
          postData: entry.requestBody
            ? { mimeType: String(entry.requestHeaders?.['content-type'] ?? ''), text: entry.requestBody }
            : undefined,
        },
        response: {
          status: entry.status ?? 0,
          statusText: '',
          httpVersion: 'HTTP/1.1',
          headers: headerPairs(entry.responseHeaders),
          cookies: [],
          content: {
            size: Buffer.byteLength(entry.responseBody ?? ''),
            mimeType: entry.contentType ?? '',
            text: entry.responseBody ?? '',
          },
          redirectURL: String(entry.responseHeaders?.location ?? ''),
        },
        cache: {},
        timings: { send: 0, wait: entry.durationMs ?? 0, receive: 0 },
      })
    }
    return { log: { version: '1.2', creator: { name: 'artex-ops recorder', version: '1' }, entries } }
  }
}
