// Tool surface for dsh-artex-ops.
//
// Definitions are plain objects (raw JSON Schema parameters + output) so the
// package needs no import from the harness's own packages: any Cordis host with
// `ctx.tools` can register them, and the file resolves from a symlinked profile
// directory without walking into the runtime's node_modules.
import fs from 'node:fs'
import { newToken } from './store.js'
import { oobPayloads, bypassVariants, PAYLOAD_FAMILIES, MATRIX_FAMILIES } from './payloads.js'
import { nextActions } from './next.js'
import { discover, importHar } from './discover.js'
import { classForTemplate, parseNuclei, readNucleiFile, hostOf, urlOf, aggregateNuclei } from './nuclei.js'
import { PLAYBOOKS, mutateRequest } from './playbooks.js'
import { runClassProbe, listProbeClasses, PROBE_CLASS_IDS, probeSpec, describeHit } from './probe.js'
import { runAuthzMatrix, AUTHZ_CLASSES } from './authz.js'
import { runBypass, BYPASS_GROUPS } from './bypass.js'

const ANY_OBJECT = { type: 'object', additionalProperties: true }

const str = (description) => ({ type: 'string', description })
const int = (description) => ({ type: 'integer', description })
const bool = (description) => ({ type: 'boolean', description })
const arr = (description, items = { type: 'string' }) => ({ type: 'array', items, description })
const obj = (description) => ({ type: 'object', description })
const strList = (description) => ({ type: 'array', items: { type: 'string' }, description })

function jsonRender(headline) {
  return (_args, value) => [{ type: 'text', text: `${headline}\n${JSON.stringify(value, null, 2)}` }]
}

/**
 * Tool results are validated as lossless JSON by the harness, so `undefined`
 * (an absent optional field) must never reach it. A JSON round-trip drops absent
 * keys and leaves everything else byte-identical.
 */
function lossless(value) {
  if (value === undefined) return null
  return JSON.parse(JSON.stringify(value))
}

/**
 * Append one process step for a write a worker just made.
 *
 * Only runs when the caller identifies itself (`worker`): attribution is what makes
 * the trail useful to someone else, and an unattributed step is noise. The step
 * carries the intent, so `pt_trace search --exclude-intent` can hide a worker's own
 * trail while still surfacing everyone else's.
 */
function processLog(store, args, kind, summary, detail = '') {
  const worker = typeof args?.worker === 'string' ? args.worker.trim() : ''
  if (worker === '') return null
  const intentId = String(args?.intentId ?? store.runningIntentOf(worker)?.id ?? '')
  try {
    return store.logActivity({ worker, intentId, kind, summary, detail: detail || String(args?.detail ?? '') })
  } catch {
    return null
  }
}

function sleep(ms, signal) {
  return new Promise((resolve) => {
    if (signal?.aborted) return resolve()
    const timer = setTimeout(resolve, ms)
    signal?.addEventListener?.('abort', () => {
      clearTimeout(timer)
      resolve()
    }, { once: true })
  })
}

/**
 * Build every tool definition.
 * @param {{store: import('./store.js').Store, oob: import('./oob.js').OobServer, config: object}} deps
 */
/**
 * 每个阶段给 worker 的「合同」：准入条件、方法、产出、退出。
 * 没有合同，worker 会漂成"逛一圈、写两条 fact、done"。
 */
function workerContract(phase, cat, worker) {
  const p = String(phase ?? 'recon').trim()
  if (p === 'recon') {
    return [
      '## 本阶段合同：recon（挖面，不打洞）',
      '1. `pt_recon action=save url=<入口>` —— 静态抓 HTML/JS bundle，接口/参数/功能点进资产图；跨域 bundle 用 `js=[...]`',
      '2. 浏览器驱动页面（登录、点菜单、翻页），从 network 里把观测到的 XHR 用 `pt_asset action=add` 登记',
      '3. 目录/子域探测（ffuf / subfinder 等）结果同样 `pt_asset action=add`',
      '4. `pt_coverage action=mark assetId=<app资产> cat=recon state=tested note="采集 N 接口 / M 参数 / K 功能点"`',
      '5. **不要判漏洞、不要试 payload**；看到可疑点写 `pt_trace kind=probe`，交给下一阶段',
      `退出：\`pt_intent done ... output="新增 X 端点 / Y 参数 / Z 功能点"\``,
    ].join('\n')
  }
  if (p === 'sweep') {
    return [
      `## 本阶段合同：sweep / ${cat || '<cat>'}（按类目横扫，逐格定论）`,
      `1. \`pt_coverage action=next cat=${cat || '<cat>'} limit=40\` —— 拿到格子清单（资产 × 类型）`,
      '2. 逐格测：该类目最小判据写在 taxonomy 的 hint 里（`pt_coverage action=taxonomy` 可查）',
      '3. 每格 `pt_coverage action=mark assetId=… classId=… state=tested|na note=<依据>`；**na 必须写"为什么不存在该面"**',
      '4. 有洞 → `pt_candidate action=add`（**不要 finding**，确认由调度者复验后做），原始请求/响应用 `pt_evidence_save` 落盘',
      '5. 先用 1 个代表端点确认该类目是否适用；整类不适用就批量 na（带同一理由），别逐格重复劳动',
      `退出：\`pt_intent done ... output="${cat || '<cat>'}: tested X / na Y / candidate Z"\``,
    ].join('\n')
  }
  if (p === 'deepdive') {
    return [
      '## 本阶段合同：deepdive（串行利用链，一步一证）',
      '1. `pt_chain_plan` 把链记成步骤（每步 pre/post 断言），**不要**一次并行前置展开',
      '2. 只做 ready 的那一步；盲漏洞先 `pt_oob_new` → `pt_oob_payload` → 触发 → `pt_oob_poll`',
      '3. 每步完成 `pt_chain_advance`；post 断言不成立就补证据，别用 force 假装通过',
      '4. 拿到凭据 `pt_cred action=add`；确认漏洞 `pt_candidate`（finding 由调度者复验后登记）',
      `退出：\`pt_intent done ... output="链 <id> 推进到第 N 步 / 卡在 <missing>"\``,
    ].join('\n')
  }
  if (p === 'verify') {
    return [
      '## 本阶段合同：verify（独立复验，不改结论级别以外的东西）',
      '1. `pt_candidate action=list state=verifying`（没有就看 state=candidate）挑一条',
      '2. 用与候选描述**不同**的路径/命令重新触发（换方法、换编码、换参数位置、换身份）',
      '3. 写回：`pt_candidate action=verdict id=… verdict=confirmed|refuted evidence=<命令+回显>`',
      `退出：\`pt_intent done ... output="cand-<id> → confirmed|refuted"\``,
    ].join('\n')
  }
  return `## 本阶段合同：${p}（自定义阶段，按 pt_next 的 actions 执行）`
}

export function buildTools({ store, oob, config, recorder }) {
  const dnsDomain = typeof config?.oob?.dnsDomain === 'string' ? config.oob.dnsDomain.trim().replace(/^\.+|\.+$/g, '') : ''

  const ptState = {
    name: 'pt_state',
    description:
      '读取本机 ARTEX ops 层的全局态势（唯一入口）：攻击链与其 ready 步骤、事实板、带外探测点与回连数、凭据、防护画像、候选漏洞队列、监听状态。每轮规划或长任务恢复后先调它，不要凭记忆推断链路进度。',
    parameters: {
      type: 'object',
      properties: {
        factsLimit: int('事实板返回条数，默认 10'),
      },
      additionalProperties: false,
    },
    output: { schema: ANY_OBJECT, render: jsonRender('ARTEX ops 态势：') },
    async execute(args = {}) {
      const summary = store.summary()
      if (args.factsLimit !== undefined) {
        summary.facts = store.listFacts({ limit: Number(args.factsLimit) || 10 })
      }
      return { ...summary, business: store.businessSummary(), oob: oob.info(), families: { payloads: PAYLOAD_FAMILIES, matrix: MATRIX_FAMILIES } }
    },
  }

  const ptChainPlan = {
    name: 'pt_chain_plan',
    description:
      '建立/重写一条「结构化攻击链」：steps 是有序步骤，每步可带前置 pre 与后置 post 断言。断言语法：fact:<label>、oob:<id>、cred:<host>、defense:<host>、candidate:<id>:confirmed，前缀 ! 表示要求不存在。链一旦建立，只有 pre 全部成立的步骤才是 ready——串行利用链（注入点→取凭据→横向→提权）请逐步推进，不要一次并行前置展开。同名步骤重规划时保留已完成状态。',
    parameters: {
      type: 'object',
      properties: {
        title: str('链标题，如「example.com 从上传到 RCE」'),
        chainId: str('可选：重写已有链时传其 id（保留已完成步骤）'),
        host: str('可选：该链的主目标（域名/IP）'),
        steps: {
          type: 'array',
          description: '有序步骤，最多 24 条',
          items: {
            type: 'object',
            properties: {
              title: str('步骤标题（一句话，动词开头）'),
              pre: strList('前置断言：全部成立该步才 ready'),
              post: strList('后置断言：pt_chain_advance 校验它，不成立不会推进'),
            },
            required: ['title'],
            additionalProperties: false,
          },
        },
      },
      required: ['title', 'steps'],
      additionalProperties: false,
    },
    output: { schema: ANY_OBJECT, render: jsonRender('攻击链已保存：') },
    async execute(args = {}) {
      return store.planChain(args)
    },
  }

  const ptChainAdvance = {
    name: 'pt_chain_advance',
    description:
      '推进攻击链的下一步：只对 ready 的步骤（或显式 ord）生效。它会重新校验该步的 post 断言——事实没登记、探测点没有回连、凭据没落库时返回 ok=false 与 missing 列表，并把该步标为 running（不推进）。真的走不通要跳过时显式传 force=true，该步记为 unverified（不伪装成已证实）。',
    parameters: {
      type: 'object',
      properties: {
        chainId: str('链 id'),
        ord: int('可选：步骤序号（1 起）；省略则取第一个 ready 步骤'),
        evidence: str('本次推进的证据摘要（命令/请求 + 关键回显）'),
        force: bool('无证据跳过（记为 unverified），默认 false'),
        worker: str('可选：worker 标识；给了就会记一条过程 step'),
        intentId: str('可选：归属意图 id'),
      },
      required: ['chainId'],
      additionalProperties: false,
    },
    output: { schema: ANY_OBJECT, render: jsonRender('推进结果：') },
    async execute(args = {}) {
      const result = store.advanceChain(args)
      const chain = store.chain(args.chainId)
      processLog(
        store,
        args,
        result.ok ? 'note' : 'dead-end',
        `chain ${args.chainId}#${result.ord}: ${result.ok ? result.status : `blocked, missing=${(result.missing ?? []).join(',')}`}`,
        String(args.evidence ?? ''),
      )
      return { ...result, chain: chain ? store.chainView(chain) : undefined }
    },
  }

  const ptFactAdd = {
    name: 'pt_fact_add',
    description:
      '把一条真实观察登记进事实板（链断言与后续判断都以此为准）。只写增量、只写看到的：evidence 写「命令/请求 + 最能证明的一两行输出」，confidence 用 observed（直接看到）或 inferred（据现象推断）。同一 label 重复登记会合并为一行。',
    parameters: {
      type: 'object',
      properties: {
        label: str('稳定短标签，如 upload-endpoint-reachable、waf-cloudflare-on-h1'),
        summary: str('一句话结论'),
        host: str('可选：所属主机（域名/IP）'),
        confidence: { type: 'string', enum: ['observed', 'inferred'], description: 'observed=直接看到 / inferred=推断' },
        evidence: str('证据：命令或请求 + 关键输出行'),
        worker: str('可选：写这条事实的 worker 标识；给了就会自动记一条过程 step'),
        intentId: str('可选：归属意图 id（省略时取该 worker 当前 running 的意图）'),
      },
      required: ['label', 'summary'],
      additionalProperties: false,
    },
    output: { schema: ANY_OBJECT, render: jsonRender('事实已登记：') },
    async execute(args = {}) {
      const row = store.addFact(args)
      const step = processLog(store, args, 'fact', `fact: ${row.label} — ${row.summary}`, args.evidence ?? '')
      return step ? { ...row, stepId: step.id } : row
    },
  }

  const ptFactList = {
    name: 'pt_fact_list',
    description: '按关键字/主机检索事实板（最新在前），用于回看已确认的观察，避免重复登记。',
    parameters: {
      type: 'object',
      properties: {
        q: str('可选：关键字（匹配 label/summary/evidence）'),
        host: str('可选：限定主机'),
        limit: int('返回条数，默认 20'),
      },
      additionalProperties: false,
    },
    output: { schema: ANY_OBJECT, render: jsonRender('事实列表：') },
    async execute(args = {}) {
      return { facts: store.listFacts(args) }
    },
  }

  const ptOobNew = {
    name: 'pt_oob_new',
    description:
      '申请一个带外（OAST）探测点并启动本地监听：返回唯一 token、HTTP 探测 URL 与 DNS 名。盲 SSRF/盲 RCE/XXE/盲 SQLi/JNDI 这类「没回显」的漏洞必须先拿到探测点再发 payload，回连才是 observed 级证据。注意：URL 中的 host 是本机/公网地址，目标必须能回连到它；公网不可达时先在配置里设 oob.publicHost（或端口映射/隧道）。',
    parameters: {
      type: 'object',
      properties: {
        kind: { type: 'string', enum: ['http', 'dns'], description: '探测类型：http=HTTP 回连，dns=仅 DNS 解析回连' },
        note: str('可选：这条探测点的用途备注（便于回连时辨认）'),
      },
      additionalProperties: false,
    },
    output: { schema: ANY_OBJECT, render: jsonRender('带外探测点：') },
    async execute(args = {}) {
      const info = await oob.ensure()
      const token = newToken()
      const kind = args.kind === 'dns' ? 'dns' : 'http'
      const baseUrl = info.baseUrl
      if (baseUrl === '') throw new Error('pt_oob_new: 监听未就绪，无法生成探测点')
      const url = `${baseUrl}/${token}`
      const dnsName = dnsDomain !== '' ? `${token}.${dnsDomain}` : `${token}.oob.local`
      const row = store.addOob({ token, kind, note: args.note ?? '', url, dnsName })
      return {
        id: row.id,
        token,
        kind,
        url,
        dnsName,
        listener: info,
        hint:
          kind === 'dns'
            ? 'dns 类型只认 DNS 解析回连：需要 oob.dns.enabled 或公网 DNS 指向本机，否则用 http 类型'
            : '发送 payload 后用 pt_oob_poll 拉回连；命中会自动给该探测点 +1 并可作为链断言 oob:<id>',
      }
    },
  }

  const ptOobPoll = {
    name: 'pt_oob_poll',
    description:
      '拉取带外回连记录（可按探测点 id/token 过滤，可短等）。返回每次回连的协议、路径、来源地址、头部与正文片段——这就是盲漏洞的真实证据，命中后可 pt_fact_add 登记并以 oob:<id> 作为链断言。',
    parameters: {
      type: 'object',
      properties: {
        id: str('可选：探测点 id 或 token；省略则返回全局最近回连'),
        since: int('可选：只返回该毫秒时间戳之后的回连'),
        waitMs: int('可选：等待回连的毫秒数（上限 10000），用于触发后立即确认'),
        limit: int('返回条数，默认 20'),
      },
      additionalProperties: false,
    },
    output: { schema: ANY_OBJECT, render: jsonRender('带外回连：') },
    async execute(args = {}, exec) {
      const wait = Math.max(0, Math.min(10000, Number(args.waitMs) || 0))
      if (wait > 0) await sleep(wait, exec?.signal)
      const info = oob.info()
      const hits = oob.poll({ id: args.id ?? '', since: Number(args.since) || 0, limit: args.limit })
      const shot = args.id !== undefined && args.id !== '' ? store.oobShot(args.id) : undefined
      return {
        listener: info,
        probe: shot ? { id: shot.id, token: shot.token, hits: shot.hits, url: shot.url, dnsName: shot.dnsName, note: shot.note } : undefined,
        count: hits.length,
        hits,
      }
    },
  }

  const ptOobPayload = {
    name: 'pt_oob_payload',
    description:
      `按探测点生成即用 payload（family：${PAYLOAD_FAMILIES.join('/')}）。返回的每条 payload 已把该探测点的 URL/DNS 名填好，直接放进参数/命令即可。listener 字段说明本机实际能观测什么（http/dns）；ldap/smtp 相关条目只是形态参考，未被监听时不要据此判死。`,
    parameters: {
      type: 'object',
      properties: {
        id: str('探测点 id 或 token（pt_oob_new 的返回）'),
        family: { type: 'string', enum: PAYLOAD_FAMILIES, description: '漏洞族' },
        target: str('可选：目标地址，仅回填到结果里便于拼请求'),
      },
      required: ['id', 'family'],
      additionalProperties: false,
    },
    output: { schema: ANY_OBJECT, render: jsonRender('带外 payload：') },
    async execute(args = {}) {
      const shot = store.oobShot(args.id)
      if (!shot) throw new Error(`pt_oob_payload: 未知探测点 ${JSON.stringify(args.id)}；先 pt_oob_new`)
      const info = oob.info()
      return oobPayloads({
        family: args.family,
        baseUrl: info.baseUrl,
        dnsName: shot.dnsName,
        token: shot.token,
        target: args.target ?? '',
      })
    },
  }

  const ptCred = {
    name: 'pt_cred',
    description:
      '凭据与会话库：action=add 落库（明文写本地文件，回显只给掩码）、action=list 查看、action=show 取明文用于构造命令。拿到口令/cookie/JWT/SSH key/hash 后立刻 add——「取凭据→横向」这条链不能靠上下文记忆维持，压缩或长任务会丢。',
    parameters: {
      type: 'object',
      properties: {
        action: { type: 'string', enum: ['add', 'list', 'show'], description: 'add 新增 / list 列表 / show 取明文' },
        id: str('show 时的凭据 id'),
        host: str('add/list：所属主机（域名/IP）'),
        kind: {
          type: 'string',
          enum: ['password', 'cookie', 'jwt', 'sshkey', 'hash', 'token', 'session'],
          description: 'add 时的凭据类型',
        },
        username: str('add：用户名'),
        secret: str('add：凭据原文（cookie 整串、私钥全文、hash 值等）'),
        note: str('add：来源与适用范围备注'),
        worker: str('add：可选 worker 标识；给了就会自动记一条过程 step'),
      },
      required: ['action'],
      additionalProperties: false,
    },
    output: { schema: ANY_OBJECT, render: jsonRender('凭据库：') },
    async execute(args = {}) {
      switch (args.action) {
        case 'add': {
          const row = store.addCred(args)
          processLog(store, args, 'bypass', `cred ${row.kind}@${row.host} (${row.username || 'n/a'}) 已落库 ${row.masked}`)
          return { credential: row }
        }
        case 'list':
          return { credentials: store.listCreds({ host: args.host ?? '' }) }
        case 'show': {
          if (!args.id) throw new Error('pt_cred: show 需要 id')
          const { row, secret } = store.credSecret(args.id)
          return {
            id: row.id,
            host: row.host,
            kind: row.kind,
            username: row.username,
            note: row.note,
            secret,
            usage:
              row.kind === 'cookie'
                ? `curl -H 'Cookie: ${secret}' http://${row.host}/`
                : row.kind === 'sshkey'
                  ? `把私钥写入临时文件并 chmod 600 后 ssh -i <file> ${row.username || 'user'}@${row.host}`
                  : `按 ${row.kind} 类型直接用于目标鉴权；不要把明文写进会入库的 artifact`,
          }
        }
        default:
          throw new Error('pt_cred: action must be add, list or show')
      }
    },
  }

  const ptDefense = {
    name: 'pt_defense',
    description:
      `防护画像与绕过矩阵：action=note 记录某主机命中的 WAF/拦截特征/已用族/有效绕过；action=list 查看；action=matrix 按族（${MATRIX_FAMILIES.join('/')}）生成下一批变体 payload（可传 waf 排序）。被 403/429/验证码拦住时先 note，再 matrix 换变体——不要对同一 payload 反复重试。`,
    parameters: {
      type: 'object',
      properties: {
        action: { type: 'string', enum: ['note', 'list', 'matrix'], description: 'note 记录 / list 查看 / matrix 生成变体' },
        host: str('note/list：主机'),
        waf: str('note：识别到的防护（cloudflare/akamai/safedog/360waf/modsecurity/unknown）；matrix 时用于排序'),
        blockedSignature: str('note：拦截特征（状态码、页面关键字、拦截页标题等）'),
        blockedFamilies: strList('note：已被拦的 payload 族'),
        workingBypass: str('note：已验证有效的绕过方式'),
        family: { type: 'string', enum: MATRIX_FAMILIES, description: 'matrix：payload 族' },
        base: str('matrix：可选，把变体套用到这个基准 payload 上'),
      },
      required: ['action'],
      additionalProperties: false,
    },
    output: { schema: ANY_OBJECT, render: jsonRender('防护画像：') },
    async execute(args = {}) {
      switch (args.action) {
        case 'note':
          return { defense: store.noteDefense(args) }
        case 'list':
          return { defense: store.listDefense({ host: args.host ?? '' }) }
        case 'matrix': {
          if (!args.family) throw new Error('pt_defense: matrix 需要 family')
          const profile = args.host ? store.listDefense({ host: args.host })[0] : undefined
          return bypassVariants({ family: args.family, base: args.base ?? '', waf: args.waf ?? profile?.waf ?? '' })
        }
        default:
          throw new Error('pt_defense: action must be note, list or matrix')
      }
    },
  }

  const ptCandidate = {
    name: 'pt_candidate',
    description:
      '候选漏洞队列：action=add 登记一条待验证线索（模板命中/CVE/模型猜测）、action=list 查看、action=verdict 给结论。硬约束：confirmed 必须给出真实证据（evidence 至少「命令/payload + 关键回显」，或用 oobId 指向已有回连的探测点）——仅凭版本号/CVE/模板匹配不能确认；refuted 要写否定依据。确认后仍应把可复现请求/输出用 pt_evidence_save 固化。',
    parameters: {
      type: 'object',
      properties: {
        action: { type: 'string', enum: ['add', 'list', 'verdict'], description: 'add 登记 / list 查看 / verdict 定论' },
        id: str('verdict：候选 id'),
        host: str('add/list：目标主机'),
        title: str('add：一句话描述（如 Apache 2.4.49 路径穿越）'),
        source: { type: 'string', enum: ['template', 'cve', 'model', 'guess'], description: 'add：来源' },
        ref: str('add：模板 id / 扫描器输出 / 参考链接'),
        cve: str('add：CVE 编号'),
        state: str('list：按状态过滤（candidate/verifying/confirmed/refuted）'),
        verdict: { type: 'string', enum: ['confirmed', 'refuted', 'inconclusive', 'verifying'], description: 'verdict：结论' },
        evidence: str('verdict：证据摘要（命令/payload + 关键回显）'),
        oobId: str('verdict：带外探测点 id（该探测点必须已有回连）'),
        note: str('verdict：补充说明/修复建议线索'),
        worker: str('add/verdict：可选 worker 标识；给了就会自动记一条过程 step'),
      },
      required: ['action'],
      additionalProperties: false,
    },
    output: { schema: ANY_OBJECT, render: jsonRender('候选漏洞：') },
    async execute(args = {}) {
      switch (args.action) {
        case 'add': {
          const row = store.addCandidate(args)
          processLog(store, args, 'note', `candidate: ${row.title} (${row.source}${row.cve ? ' ' + row.cve : ''}) — ${row.state}`)
          return { candidate: row }
        }
        case 'list':
          return { candidates: store.listCandidates({ state: args.state ?? '', host: args.host ?? '' }) }
        case 'verdict': {
          if (!args.id) throw new Error('pt_candidate: verdict 需要 id')
          const row = store.setCandidateVerdict(args)
          processLog(store, args, row.state === 'refuted' ? 'dead-end' : 'note', `candidate ${row.id} → ${row.state}`, row.evidence)
          return { candidate: row }
        }
        default:
          throw new Error('pt_candidate: action must be add, list or verdict')
      }
    },
  }

  const ptEvidenceSave = {
    name: 'pt_evidence_save',
    description:
      '把证据原文（请求/响应、命令输出、日志、PoC 脚本）落盘并计算 sha256，返回路径与哈希。漏洞复现、链推进、报告引用都以它为准——正文写进上下文会被压缩剥掉，落盘不会。',
    parameters: {
      type: 'object',
      properties: {
        name: str('文件名语义（如 poc-upload-rce）'),
        content: str('证据正文（完整请求/响应或命令输出）'),
        note: str('可选备注：采集方式、时间、目标'),
      },
      required: ['name', 'content'],
      additionalProperties: false,
    },
    output: { schema: ANY_OBJECT, render: jsonRender('证据已固化：') },
    async execute(args = {}) {
      return store.saveEvidence(args)
    },
  }

  const ptNext = {
    name: 'pt_next',
    description:
      '本轮该干什么（ARTEX planner 的程序化替代）：读 mission、frontier（intent 队列）、攻击链 ready 步骤、未测资产、待定候选、带外回连，算出一个 decision 和具体下一步动作（带工具名与参数）。每轮开局、每次收口之后都先调它——进度由程序算，不要凭对话或记忆推断。decision=execute 就去做这一条；verify 是去补证据；converge 表示要么 prove 目标、要么补一条全新方向。',
    parameters: {
      type: 'object',
      properties: {},
      additionalProperties: false,
    },
    output: { schema: ANY_OBJECT, render: jsonRender('下一步：') },
    async execute() {
      return nextActions({ store })
    },
  }

  const ptMission = {
    name: 'pt_mission',
    description:
      '任务框架（ARTEX 的 mission）：action=start 建立目标/范围/约束、action=state 看现状与 intent 统计、action=prove 标记目标达成（必须有真实证据，且有未收口 intent 时会被拒绝）、action=report 生成 Markdown 报告并落盘、action=workspace 看本次 mission 的工作目录（work/ 中间产物 + evidence/ 证据）、action=stop 中止。一个 mission 对应一次完整的对话式渗透，并拥有独立工作目录 <dataDir>/missions/<missionId>/。',
    parameters: {
      type: 'object',
      properties: {
        action: { type: 'string', enum: ['start', 'state', 'prove', 'report', 'workspace', 'clean', 'stop'], description: 'start/state/prove/report/workspace/clean/stop' },
        goal: str('start：一句话目标（如「拿到 https://demo.test 的管理员权限或证明无法拿到」）'),
        scope: strList('start：授权范围（域名/IP/CIDR/站点），后续所有意图都应落在其中'),
        constraints: strList('start：禁止的操作（如「不碰 /admin 删除接口」「不做 DoS」）'),
        goals: strList('start：可选，把目标拆成多条可独立验收的子目标（必须逐个 prove；省略则用 goal 本身作为唯一目标）'),
        title: str('start：可读标题，默认用 goal'),
        replace: bool('start：已有进行中的 mission 时是否重开'),
        evidence: str('prove：达成依据（命令/请求 + 回显，或证据文件 sha256/路径）'),
        note: str('prove/stop：补充说明'),
        force: bool('prove：承认还有未收口 intent 也收尾'),
        reason: str('stop：中止原因'),
        includeWork: bool('clean：清空 work/（默认 true）'),
        includeEvidence: bool('clean：连 evidence/ 一起清（默认 false；清完会同步删除 state 里的证据索引）'),
        includeArtifacts: bool('clean：连 report.md / manifest.json 一起删（默认 false）'),
      },
      required: ['action'],
      additionalProperties: false,
    },
    output: { schema: ANY_OBJECT, render: jsonRender('mission：') },
    async execute(args = {}) {
      switch (args.action) {
        case 'start':
          return { mission: store.startMission(args) }
        case 'state': {
          const mission = store.missionView()
          if (!mission) throw new Error('pt_mission: 还没有 mission；先 action=start')
          return { mission, intents: store.listIntents({ limit: 20 }) }
        }
        case 'prove':
          return { mission: store.proveMission(args) }
        case 'report': {
          const report = store.missionReport()
          const artifacts = store.writeWorkspaceArtifacts()
          return { ...report, artifacts }
        }
        case 'workspace':
          return { workspace: store.workspaceListing({ limit: args.limit ?? 50 }) }
        case 'clean':
          return store.cleanWorkspace({
            work: args.includeWork !== false,
            evidence: args.includeEvidence === true,
            artifacts: args.includeArtifacts === true,
          })
        case 'stop':
          return { mission: store.stopMission(args) }
        default:
          throw new Error('pt_mission: action must be start, state, prove, report or stop')
      }
    },
  }

  const ptIntent = {
    name: 'pt_intent',
    description:
      '意图队列（ARTEX 的 frontier，一次一个 worker 一条意图）：action=add 派意图（1..8 条，一句话方向；与在跑/在排队的实质重复会被跳过）、action=claim 原子领取下一条（只做它）、action=done 收口并统计这条意图实际写回了多少 facts/assets/findings（写 0 会被点名）、action=list 查看。串行链请用 pt_chain_plan 记步骤，并行维度才用多条 intent。',
    parameters: {
      type: 'object',
      properties: {
        action: { type: 'string', enum: ['add', 'claim', 'done', 'list'], description: 'add/claim/done/list' },
        summaries: strList('add：意图方向（一句话，写清目标资产 + 做什么 + 为什么），最多 8 条'),
        hintIds: strList('add：把这次派的第一条意图关联到这些 hint（hint 会离开 open 集，并连 hint —spawns→ intent）'),
        priority: int('add：优先级（大的先领），默认 0'),
        worker: str('claim/done：worker 标识（默认 chat）。多 worker 并行时每人领一条、各自收口'),
        id: str('done：要收口的 intent id'),
        state: { type: 'string', enum: ['open', 'done', 'exhausted', 'blocked'], description: 'done：收口状态（exhausted=预算/轮次耗尽、blocked=外部故障）' },
        output: str('done：一句话结论（做到了什么 / 卡在哪）'),
        limit: int('list：返回条数，默认 20'),
      },
      required: ['action'],
      additionalProperties: false,
    },
    output: { schema: ANY_OBJECT, render: jsonRender('意图队列：') },
    async execute(args = {}) {
      switch (args.action) {
        case 'add':
          return store.addIntents({
            summaries: (args.summaries ?? []).map((summary, index) => ({
              summary,
              hintIds: index === 0 ? (args.hintIds ?? []) : [],
            })),
            priority: args.priority,
          })
        case 'claim':
          return store.claimIntent({ by: String(args.worker ?? '').trim() || 'chat' })
        case 'done':
          if (!args.id) throw new Error('pt_intent: done 需要 id')
          return store.finishIntent({ id: args.id, state: args.state ?? 'done', output: args.output ?? '' })
        case 'list':
          return { intents: store.listIntents({ state: args.state === 'open' || args.state === 'done' || args.state === 'exhausted' || args.state === 'blocked' ? args.state : '', limit: args.limit }) }
        default:
          throw new Error('pt_intent: action must be add, claim, done or list')
      }
    },
  }

  const ptAsset = {
    name: 'pt_asset',
    description:
      '资产图（与意图/事实分开的真值库）：action=add 登记资产（按 type+name 去重合并 props）、action=list 检索（可按 q/type/tested 过滤）、action=mark 标记已测。type 取 root_domain/subdomain/ip/service/app/endpoint/credential/host。资产是共享事实，覆盖度（已测/总数）会进 pt_next 的判定。',
    parameters: {
      type: 'object',
      properties: {
        action: { type: 'string', enum: ['add', 'list', 'mark'], description: 'add/list/mark' },
        assets: {
          type: 'array',
          description: 'add：资产列表',
          items: {
            type: 'object',
            properties: {
              type: { type: 'string', enum: ['root_domain', 'subdomain', 'ip', 'service', 'app', 'endpoint', 'credential', 'host'] },
              name: str('资产标识（域名/URL/IP:port/路径）'),
              host: str('可选：所属主机'),
              port: { type: 'integer', description: '可选：端口' },
              url: str('可选：可访问 URL'),
              props: { type: 'object', additionalProperties: true, description: '可选：指纹/参数/标题等结构化属性' },
            },
            required: ['type', 'name'],
            additionalProperties: false,
          },
        },
        q: str('list：关键字'),
        type: str('list：按类型过滤'),
        tested: bool('list：true=只要已测，false=只要未测'),
        limit: int('list：返回条数，默认 40'),
        id: str('mark：资产 id'),
        worker: str('add/mark：可选 worker 标识；给了就会自动记一条过程 step'),
        intentId: str('可选：归属意图 id'),
      },
      required: ['action'],
      additionalProperties: false,
    },
    output: { schema: ANY_OBJECT, render: jsonRender('资产图：') },
    async execute(args = {}) {
      switch (args.action) {
        case 'add': {
          const result = store.addAssets({ assets: args.assets })
          for (const asset of result.created) {
            processLog(store, args, 'asset', `asset: ${asset.type} ${asset.name}`)
          }
          return result
        }
        case 'list':
          return {
            assets: store.listAssets({
              q: args.q ?? '',
              type: args.type ?? '',
              tested: args.tested === undefined ? '' : args.tested,
              limit: args.limit,
            }),
          }
        case 'mark':
          if (!args.id) throw new Error('pt_asset: mark 需要 id')
          return { asset: store.markAsset({ id: args.id, tested: args.tested !== false }) }
        default:
          throw new Error('pt_asset: action must be add, list or mark')
      }
    },
  }

  const ptFinding = {
    name: 'pt_finding',
    description:
      '已确认漏洞（与候选队列分开）：action=add 登记（severity=info/low/medium/high/critical，必须给真实证据，只有版本/模板匹配请用 pt_candidate）、action=list 查看、action=state 改处置状态（fixed/false_positive 等）。报告与复测都读这里。',
    parameters: {
      type: 'object',
      properties: {
        action: { type: 'string', enum: ['add', 'list', 'state'], description: 'add/list/state' },
        title: str('add：漏洞标题'),
        severity: { type: 'string', enum: ['info', 'low', 'medium', 'high', 'critical'], description: 'add：严重度' },
        evidence: str('add：真实证据（命令/payload + 关键回显）'),
        assetId: str('add：关联资产 id（pt_asset 的返回）'),
        chainId: str('add：可选，关联攻击链 id'),
        cvss: { type: 'number', description: 'add：可选 CVSS 分' },
        id: str('state：finding id'),
        state: { type: 'string', enum: ['confirmed', 'fixed', 'false_positive', 'suspected'], description: 'state：新状态' },
        note: str('state：状态变更依据'),
        limit: int('list：返回条数，默认 20'),
        worker: str('add：可选 worker 标识；给了就会自动记一条过程 step'),
        intentId: str('可选：归属意图 id'),
      },
      required: ['action'],
      additionalProperties: false,
    },
    output: { schema: ANY_OBJECT, render: jsonRender('漏洞：') },
    async execute(args = {}) {
      switch (args.action) {
        case 'add': {
          const row = store.addFinding(args)
          processLog(store, args, 'finding', `finding[${row.severity}]: ${row.title}`, row.evidence)
          return { finding: row }
        }
        case 'list':
          return { findings: store.listFindings({ state: '', severity: '', limit: args.limit }) }
        case 'state':
          if (!args.id) throw new Error('pt_finding: state 需要 id')
          return { finding: store.setFindingState(args) }
        default:
          throw new Error('pt_finding: action must be add, list or state')
      }
    },
  }

  const ptTrace = {
    name: 'pt_trace',
    description:
      'worker 之间的过程级信息交换（ARTEX 的 activity 库）：action=add 记一条执行过程（试了什么/回了什么，包含死路与 WAF 细节）、action=search 在**其他 worker** 的过程里按关键字检索（自动排除自己那条意图，命中项带 intentId）、action=get 取某条意图的具体步骤全文、action=list 看谁跑过哪些意图。过程 ≠ 事实：事实是结论，过程是别人还能接着挖的原始痕迹。写回时带 worker 参数会自动记一条 step。',
    parameters: {
      type: 'object',
      properties: {
        action: { type: 'string', enum: ['add', 'search', 'get', 'list'], description: 'add/search/get/list' },
        worker: str('worker 标识（如 w1/w2/chat）；add 时决定归属，search/list 时可过滤'),
        intentId: str('可选：所属意图 id；省略时取该 worker 当前 running 的意图'),
        kind: {
          type: 'string',
          enum: ['claim', 'close', 'note', 'probe', 'fact', 'asset', 'finding', 'error', 'dead-end', 'bypass'],
          description: 'add：步骤类型（probe=探测、error=报错、dead-end=死路、bypass=有效绕过）',
        },
        summary: str('add：一句话过程（如「POST /upload 用 .php5 扩展名 → 500，日志报 mime 不匹配」）'),
        detail: str('add：可选全文（原始请求/响应片段、报错栈、payload）'),
        q: str('search：关键字（必填；匹配 summary+detail）'),
        excludeIntent: str('search：排除该意图的过程（通常填自己的意图 id）'),
        kinds: strList('search：只看这些 kind'),
        steps: strList('get：step id 列表；省略则返回该意图全部步骤'),
        limit: int('返回条数，默认 20'),
      },
      required: ['action'],
      additionalProperties: false,
    },
    output: { schema: ANY_OBJECT, render: jsonRender('过程库：') },
    async execute(args = {}) {
      switch (args.action) {
        case 'add': {
          const worker = String(args.worker ?? '').trim() || 'chat'
          const intentId = String(args.intentId ?? store.runningIntentOf(worker)?.id ?? '')
          return {
            step: store.logActivity({
              worker,
              intentId,
              kind: args.kind ?? 'note',
              summary: args.summary,
              detail: args.detail ?? '',
            }),
          }
        }
        case 'search':
          return { hits: store.searchActivity({ q: args.q, excludeIntent: args.excludeIntent ?? '', worker: args.worker ?? '', kinds: args.kinds ?? [], limit: args.limit }) }
        case 'get':
          return { intentId: args.intentId ?? '', steps: store.traceSteps({ intentId: args.intentId ?? '', stepIds: args.steps ?? [], limit: args.limit ?? 50 }) }
        case 'list':
          return { traces: store.listTraces({ worker: args.worker ?? '', limit: args.limit }) }
        default:
          throw new Error('pt_trace: action must be add, search, get or list')
      }
    },
  }

  const ptWorker = {
    name: 'pt_worker',
    description:
      '把子 agent 当 worker 用：action=brief 生成一段可直接投给 subagent 的作业说明（身份/范围/claim/写回/过程交换/回报格式）、action=status 看每个 worker 领了哪条意图、走了几步、静默多久、action=reap 把静默超时的 worker 手里的意图放回 frontier（防止僵尸 worker 卡死队列）。',
    parameters: {
      type: 'object',
      properties: {
        action: { type: 'string', enum: ['brief', 'status', 'reap'], description: 'brief/status/reap' },
        worker: str('brief：worker 标识（如 w1），会成为 claim 的 owner'),
        phase: { type: 'string', enum: ['recon', 'sweep', 'deepdive', 'verify'], description: 'brief：按阶段生成合同（默认取 mission.phase）' },
        cat: str('brief：phase=sweep 时的类目（recon/auth/access/injection/file/client/logic/api/infra/iot）'),
        staleMs: int('status/reap：静默多久算卡住，默认 600000（10 分钟）'),
        note: str('brief：可选补充（这个 worker 的偏好/已知线索）'),
      },
      required: ['action'],
      additionalProperties: false,
    },
    output: { schema: ANY_OBJECT, render: jsonRender('worker：') },
    async execute(args = {}) {
      switch (args.action) {
        case 'brief': {
          const worker = String(args.worker ?? '').trim()
          if (worker === '') throw new Error('pt_worker: brief 需要 worker（如 w1）')
          const mission = store.missionView()
          if (!mission) throw new Error('pt_worker: 先 pt_mission action=start，worker 才有目标可做')
          const open = store.listIntents({ state: 'open', limit: 10 })
          const phase = String(args.phase ?? mission.phase ?? store.phaseOf()).trim()
          const cat = String(args.cat ?? '').trim()
          const brief = [
            `你是 ARTEX worker「${worker}」。你在一个共享状态上工作，规则是：**一次只做一条意图，做完写回并收口**。`,
            '',
            `## 任务框架（不要改动）`,
            `- 目标: ${mission.goal}`,
            `- 授权范围: ${mission.scope.length ? mission.scope.join(', ') : '(未声明，按 mission 原文)'}`,
            `- 约束（最高优先级，违反即停）: ${mission.constraints.length ? mission.constraints.join('; ') : '(无额外约束)'}`,
            `- 当前阶段: ${phase}${phase === 'sweep' && cat ? ` / ${cat}` : ''}`,
            '',
            workerContract(phase, cat, worker),
            '',
            `## 起手`,
            `1. \`pt_intent action=claim worker=${worker}\` —— 领一条。返回的 intent id 记下来。`,
            `   若返回 reused=true，说明你手上已有一条 running，先做完它。`,
            `2. \`pt_next\` 看一眼全局（可选）：确认你的方向和别人不重复。`,
            '',
            `## 干活`,
            `- 用真实工具（bash/curl/浏览器）执行你所领意图的具体动作，不要只做推理。`,
            `- 动手前先用 \`pt_trace action=search q=<关键字> excludeIntent=<你的 intent id>\` 查别人试过什么；`,
            `  别人的过程是线索不是证据，要自己复现一次才算 observed。`,
            `- 遇到值得记的原始痕迹（报错全文、被过滤的 payload、有效的变形、死路）立刻`,
            `  \`pt_trace action=add worker=${worker} kind=error|probe|dead-end|bypass summary=… detail=…\`。`,
            '',
            `## 写回（写进库才算数）`,
            `- 新资产 → \`pt_asset action=add worker=${worker} assets=[…]\``,
            `- 结论/观察 → \`pt_fact_add worker=${worker} label=… summary=… confidence=observed|inferred evidence=<命令+关键回显>\``,
            `- 真触发过的漏洞 → \`pt_finding action=add worker=${worker} title=… severity=… evidence=…\``,
            `- 只匹配版本/模板/CVE → \`pt_candidate action=add worker=${worker} …\`，**不要**升级成 finding。`,
            `- 拿到凭据 → \`pt_cred action=add worker=${worker} host=… kind=… secret=…\`，不要贴进对话正文。`,
            '',
            `## 收口`,
            `\`pt_intent action=done id=<你的 intent id> worker=${worker} state=done output="<一句话结论>"\``,
            `- 被预算掐断或外部故障没跑成形 → state=exhausted / blocked（别写 done）。`,
            `- done 会统计你这条意图实际写回了多少；写 0 会被点名，说明你的观察没进库。`,
            '',
            `## 回报格式（回给调度者，一行足够）`,
            `\`${worker} | intent <id> | <state> | writes {facts:N,assets:N,findings:N} | <最关键的一条观察或线索>\``,
            '',
            `## 红线`,
            `- 只做你领到的那一条意图；看到别的线索写进 fact 或 trace，交给调度者。`,
            `- 不碰授权范围外的目标；不做破坏性操作（删除/清空/DoS）。`,
            `- 没有真实回显/回连的结论，只能记 inferred，不能当已确认漏洞。`,
            args.note ? `\n## 调度者补充\n${String(args.note)}` : '',
          ]
            .filter((line) => line !== '')
            .join('\n')
          return {
            worker,
            dataDir: store.paths.root,
            mission: { id: mission.id, goal: mission.goal, scope: mission.scope, constraints: mission.constraints },
            openIntents: open.map((intent) => ({ id: intent.id, summary: intent.summary, priority: intent.priority })),
            brief,
          }
        }
        case 'status':
          return { workers: store.workerStatus({ staleMs: args.staleMs ?? 600000 }), dataDir: store.paths.root }
        case 'reap':
          return store.reapStaleWorkers({ staleMs: args.staleMs ?? 600000 })
        default:
          throw new Error('pt_worker: action must be brief, status or reap')
      }
    },
  }

  const ptGraph = {
    name: 'pt_graph',
    description:
      '双图查询（ARTEX 的探索图 + 资产图 + 锚点）：action=nodes 看两边节点计数与边/锚点数、action=coverage 看范围内覆盖度（分母=授权范围资产，已测=标记过或锚定过事实/漏洞）、action=edges/anchors 看原始边与锚点、action=around 绕某个 assetId 或 node（如 intent:intent-4 / fact:fact-8）看血缘：谁产出了它、它落在哪台资产、有哪些子资产。',
    parameters: {
      type: 'object',
      properties: {
        action: { type: 'string', enum: ['nodes', 'coverage', 'edges', 'anchors', 'around'], description: 'nodes/coverage/edges/anchors/around' },
        assetId: str('around：资产 id（pt_asset 的返回）'),
        node: str('around：节点引用，形如 intent:intent-4 / fact:fact-8 / finding:finding-16'),
        limit: int('返回条数，默认 50'),
      },
      required: ['action'],
      additionalProperties: false,
    },
    output: { schema: ANY_OBJECT, render: jsonRender('双图：') },
    async execute(args = {}) {
      switch (args.action) {
        case 'coverage':
          return store.coverage()
        case 'nodes': {
          const view = store.graphView({ limit: args.limit })
          return { nodes: view.nodes, edges: view.edges, anchors: view.anchors, coverage: view.coverage }
        }
        case 'edges':
          return { edges: store.graphView({ all: true, limit: args.limit }).edgeList ?? [] }
        case 'anchors':
          return { anchors: store.graphView({ all: true, limit: args.limit }).anchorList ?? [] }
        case 'around': {
          if (!args.assetId && !args.node) throw new Error('pt_graph: around 需要 assetId 或 node')
          return store.graphView({ assetId: args.assetId ?? '', node: args.node ?? '', limit: args.limit })
        }
        default:
          throw new Error('pt_graph: action must be nodes, coverage, edges, anchors or around')
      }
    },
  }

  const ptHint = {
    name: 'pt_hint',
    description:
      '人给的提示（hint）节点：action=add 把用户原话记成 hint（不占 frontier，但会进 pt_next 的 reasons；文本里提到的资产自动挂锚点）、action=list 查看、action=address 手动标为已接手（并连 hint —spawns→ intent）。hint 是"人指的方向"，不是意图；派意图时用 pt_intent add hintIds=[…] 关联，它会自动离开 open 集。',
    parameters: {
      type: 'object',
      properties: {
        action: { type: 'string', enum: ['add', 'list', 'address'], description: 'add/list/address' },
        text: str('add：用户原话（逐字，不要改写）'),
        assetIds: strList('add：可选，强制锚定到这些资产（默认按文本匹配）'),
        id: str('address：hint id'),
        intentId: str('address：接手它的意图 id（会连一条 spawns 边）'),
        state: { type: 'string', enum: ['open', 'addressed'], description: 'list：按状态过滤' },
        worker: str('add：记录者标识，默认 human'),
        limit: int('list：返回条数，默认 20'),
      },
      required: ['action'],
      additionalProperties: false,
    },
    output: { schema: ANY_OBJECT, render: jsonRender('hint：') },
    async execute(args = {}) {
      switch (args.action) {
        case 'add':
          return { hint: store.addHint({ text: args.text, assetIds: args.assetIds ?? [], worker: args.worker ?? 'human' }) }
        case 'list':
          return { hints: store.listHints({ state: args.state ?? '', limit: args.limit }) }
        case 'address':
          if (!args.id) throw new Error('pt_hint: address 需要 id')
          return { hint: store.addressHint({ id: args.id, intentId: args.intentId ?? '' }) }
        default:
          throw new Error('pt_hint: action must be add, list or address')
      }
    },
  }

  const ptGoal = {
    name: 'pt_goal',
    description:
      '目标分解（ARTEX 的 goals + prove_goal）：action=add 加一个可独立验收的子目标、action=list 查看、action=prove 用真实证据把某个目标标为达成。pt_mission prove 要求所有目标都已达成（除非 force），所以量化验收标准要拆成多条。',
    parameters: {
      type: 'object',
      properties: {
        action: { type: 'string', enum: ['add', 'list', 'prove'], description: 'add/list/prove' },
        text: str('add：可判真假的一句话目标'),
        id: str('prove：目标 id'),
        evidence: str('prove：达成依据（命令/请求 + 回显，或证据文件 sha256/路径）'),
        force: bool('prove：无证据也标记（不推荐，会记在报告里）'),
      },
      required: ['action'],
      additionalProperties: false,
    },
    output: { schema: ANY_OBJECT, render: jsonRender('目标：') },
    async execute(args = {}) {
      switch (args.action) {
        case 'add':
          return { goal: store.addGoal({ text: args.text }), summary: store.goalsSummary() }
        case 'list':
          return { goals: store.listGoals(), summary: store.goalsSummary() }
        case 'prove':
          if (!args.id) throw new Error('pt_goal: prove 需要 id')
          return { goal: store.proveGoal({ id: args.id, evidence: args.evidence ?? '', force: args.force === true }), summary: store.goalsSummary() }
        default:
          throw new Error('pt_goal: action must be add, list or prove')
      }
    },
  }

  const ptNuclei = {
    name: 'pt_nuclei',
    description:
      '把 nuclei 的 -json 输出灌进类型矩阵：命中的模板 → 标记对应「资产 × 类型」格子为 tested，并按严重度生成 pt_candidate（不直接生成 finding，确认仍需人工/独立复验）；无法归属类型的模板（如 CVE-xxxx）只生成 candidate，不动矩阵。也支持 dryRun 只看映射结果。',
    parameters: {
      type: 'object',
      properties: {
        action: { type: 'string', enum: ['ingest', 'map'], description: 'ingest=落库 / map=只做映射预览' },
        json: str('nuclei 的 JSON 输出（jsonl 或 JSON 数组）'),
        file: str('或给一个 jsonl/json 文件路径'),
        severityMin: { type: 'string', enum: ['info', 'low', 'medium', 'high', 'critical'], description: '低于该严重度不生成 candidate（默认 info）' },
        markCoverage: bool('是否把命中格子标 tested（默认 true）'),
        createCandidates: bool('是否为命中生成 candidate（默认 true）'),
        addMissingAssets: bool('结果里的主机不在资产图时自动登记（默认 true）'),
        worker: str('可选：worker 标识；给了会记一条过程 step'),
      },
      required: ['action'],
      additionalProperties: false,
    },
    noLock: true,
    output: { schema: ANY_OBJECT, render: jsonRender('nuclei 结果：') },
    async execute(args = {}) {
      const results = args.json ? parseNuclei(args.json) : args.file ? readNucleiFile(args.file) : []
      if (results.length === 0) throw new Error('pt_nuclei: 需要 json 或 file，且至少一条结果')
      const severityRank = { info: 0, low: 1, medium: 2, high: 3, critical: 4 }
      const minRank = severityRank[String(args.severityMin ?? 'info')] ?? 0
      const preview = results.map((result) => {
        const info = result?.info ?? {}
        return {
          templateId: result['template-id'] ?? '',
          name: info.name ?? '',
          severity: info.severity ?? 'unknown',
          tags: Array.isArray(info.tags) ? info.tags : String(info.tags ?? '').split(',').filter(Boolean),
          host: hostOf(result),
          url: urlOf(result),
          classId: classForTemplate(result),
        }
      })
      if (args.action === 'map') return { mapped: preview, total: preview.length }

      store.load()
      store.acquire()
      try {
        store.reloadIfChanged()
        const created = []
        const marked = []
        const unmapped = []
        const skipped = []
        const existing = store.listCandidates({ limit: 500 })
        for (const row of preview) {
          let assetId = store.assetIdForHost(row.host)
          if (assetId === '' && args.addMissingAssets !== false && row.url !== '') {
            let name = row.url
            try {
              name = new URL(row.url).pathname
            } catch {}
            const added = store.addAssets({ assets: [{ type: 'endpoint', name, host: row.host, props: { source: 'nuclei' } }] })
            assetId = added.created[0]?.id ?? ''
          }
          if (row.classId === '') {
            unmapped.push({ templateId: row.templateId, name: row.name, severity: row.severity, host: row.host })
          } else if (assetId !== '' && args.markCoverage !== false) {
            const cellResult = store.markCoverage({
              assetId,
              classId: row.classId,
              state: 'tested',
              note: `nuclei ${row.templateId} (${row.severity}) @ ${row.url}`,
              skipResolved: true,
            })
            // 只统计"这次真的填上"的格子（skipResolved 会把已定论的过滤掉）
            if (cellResult.marked.length > 0) marked.push({ assetId, classId: row.classId, templateId: row.templateId })
          }
        }

        // 候选按 (host, CVE) 或 (host, template) 聚合：全量模板库跑一遍会有成百上千条命中，
        // 同一个洞在几十个路径上重复报，不聚合会淹没候选队列。
        const groups = aggregateNuclei(results)
        if (args.createCandidates !== false) {
          for (const group of groups) {
            if ((severityRank[group.severity] ?? 0) < minRank) continue
            const ref = group.cve !== '' ? group.cve : group.templateIds[0] ?? ''
            if (ref === '') continue
            const dup = existing.find((candidate) => candidate.ref === ref && candidate.host === group.host)
            if (dup) {
              skipped.push({ templateId: ref, host: group.host, reason: `已存在候选 ${dup.id}` })
              continue
            }
            const candidate = store.addCandidate({
              host: group.host,
              title: `${group.name}${group.count > 1 ? ` (+${group.count - 1} 处)` : ''} [${ref}]`,
              source: 'template',
              ref,
            })
            existing.push(candidate)
            created.push({ id: candidate.id, ref, host: group.host, severity: group.severity, matches: group.count })
          }
        }
        store.save()
        processLog(store, args, 'note', `nuclei: ${results.length} 条结果 → ${marked.length} 格 tested / ${created.length} candidate（聚合自 ${groups.length} 组）`)
        return {
          total: results.length,
          aggregatedGroups: groups.length,
          groups: groups.slice(0, 20).map((group) => ({
            host: group.host,
            ref: group.cve || group.templateIds[0],
            classId: group.classId,
            severity: group.severity,
            matches: group.count,
          })),
          markedCells: marked.length,
          candidates: created.length,
          duplicates: skipped.length,
          unmapped: unmapped.length,
          mapped: marked.slice(0, 30),
          created: created.slice(0, 30),
          unmappedList: unmapped.slice(0, 30),
          duplicatesList: skipped.slice(0, 10),
          stats: store.coverageStats(),
        }
      } finally {
        store.release()
      }
    },
  }
  const ptBiz = {
    name: 'pt_biz',
    description:
      '业务逻辑层：把"要懂业务才能想到的洞"变成可证伪的不变量清单。action=playbook 取行业规则清单（电商/SaaS/金融/社区，每条=不变量+验证配方+判定信号）；action=model 记业务模型（角色/实体/规则备注）；action=invariant 增/列不变量（带 classId 会自动关联矩阵格子）；action=test 记录结论（holds/violated/inconclusive，violated 必须给证据）；action=mutate 把一条真实请求变异成金额/数量/币种/重复参数/换方法/并发重放等变体。',
    parameters: {
      type: 'object',
      properties: {
        action: { type: 'string', enum: ['playbook', 'model', 'invariant', 'test', 'mutate'], description: 'playbook/model/invariant/test/mutate' },
        domain: str('playbook：ecommerce/saas/finance/community；model：标记本任务所属行业'),
        actors: arr('model：角色/身份（如 user、admin、tenant-a）'),
        entities: arr('model：业务实体（如 order、coupon、balance）'),
        notes: str('model：业务规则备注（定价页/会员条款/结算流程里抄来的原话）'),
        statement: str('invariant：不变量陈述（可证伪的一句话）'),
        classId: str('invariant：对应矩阵类型（如 price-tamper / race-condition / workflow-bypass / tenant-isolation）'),
        recipe: arr('invariant：验证步骤'),
        detect: str('invariant：怎样的响应算"被违反"'),
        id: str('test：不变量 id'),
        state: { type: 'string', enum: ['open', 'holds', 'violated', 'inconclusive'], description: 'test：结论' },
        evidence: str('test：violated 必须给命令/payload + 关键回显'),
        assetId: str('test：关联资产（给了就把对应矩阵格子标 tested）'),
        items: arr('invariant：批量导入（对象数组）', { type: 'object' }),
        method: str('mutate：请求方法'),
        url: str('mutate：请求 URL'),
        headers: obj('mutate：请求头'),
        body: obj('mutate：请求体（对象）'),
        stateFilter: str('invariant：按状态过滤'),
      },
      required: ['action'],
      additionalProperties: false,
    },
    noLock: true,
    output: { schema: ANY_OBJECT, render: jsonRender('业务逻辑：') },
    async execute(args = {}) {
      if (args.action === 'playbook') {
        const domain = String(args.domain ?? '').trim()
        if (domain === '') {
          return {
            domains: Object.entries(PLAYBOOKS).map(([key, value]) => ({ domain: key, name: value.name, invariants: value.invariants.length })),
            hint: '选定行业后 action=playbook domain=<key> 取清单，再用 action=invariant items=[...] 把适用条目抄进本任务。',
          }
        }
        const playbook = PLAYBOOKS[domain]
        if (!playbook) throw new Error(`pt_biz: 未知行业 ${domain}（可用 ${Object.keys(PLAYBOOKS).join('/')}）`)
        return { domain, name: playbook.name, invariants: playbook.invariants }
      }
      if (args.action === 'model') {
        return store.setBusinessModel({ domain: args.domain ?? '', actors: args.actors ?? [], entities: args.entities ?? [], notes: args.notes ?? '' })
      }
      if (args.action === 'invariant') {
        const items = []
        if (args.statement) {
          items.push({ statement: args.statement, classId: args.classId ?? '', recipe: args.recipe ?? [], detect: args.detect ?? '', source: 'manual' })
        }
        for (const raw of args.items ?? []) {
          if (raw && typeof raw === 'object' && raw.statement) items.push({ ...raw, source: raw.source ?? 'playbook' })
        }
        if (items.length > 0) return store.addBizInvariants({ items })
        return { invariants: store.listBizInvariants({ state: args.stateFilter ?? '' }), summary: store.businessSummary(), model: store.businessOf() }
      }
      if (args.action === 'test') {
        if (!args.id) throw new Error('pt_biz: test 需要 id')
        return store.testBizInvariant({ id: args.id, state: args.state ?? 'inconclusive', evidence: args.evidence ?? '', assetId: args.assetId ?? '' })
      }
      if (args.action === 'mutate') {
        const variants = mutateRequest({ method: args.method ?? 'POST', url: args.url ?? '', headers: args.headers ?? {}, body: args.body ?? {} })
        return { count: variants.length, variants }
      }
      throw new Error('pt_biz: action must be playbook/model/invariant/test/mutate')
    },
  }

  const ptAuthz = {
    name: 'pt_authz',
    description:
      '认证差分矩阵（IDOR/BFLA/租户隔离）：同一请求在多个身份下重放（identities[0]=owner/基线，其余=应被拒绝的身份），比较状态码 + 响应体相似度（数字归一后词集合 Jaccard）。非基线身份也拿到 2xx/3xx 且与 owner 响应相似（≥0.6）→ 证据落盘 + confirmed 候选 + observed 事实 + 覆盖格 tested。身份用 identities=[{name,headers}] 或 credIds=[cred-id]（cookie/token/jwt 自动拼成 Cookie/Authorization 头）。请求可用 url 里的 {{ID}} 标记 + ids=[…]、或 param=参数替换、或单条 url（BFLA 场景）。action=run|list。',
    parameters: {
      type: 'object',
      properties: {
        action: { type: 'string', enum: ['run', 'list'], description: 'run=跑矩阵 / list=历史' },
        url: str('目标 URL（可含 {{ID}} 标记）'),
        method: str('HTTP 方法，默认 GET'),
        ids: strList('要遍历的资源 id（替换 {{ID}} 或 param）'),
        param: str('用查询参数替换 id 时的参数名（不传且 url 无标记时用 id）'),
        marker: str('id 占位符，默认 {{ID}}'),
        headers: obj('所有身份共有的请求头'),
        body: obj('请求体（JSON 对象）'),
        identities: arr('身份数组 [{name, headers}]；第一个为 owner/基线', { type: 'object' }),
        credIds: arr('从凭据库取身份：["cred-5",…] 或 [{name, credId}]', { type: ['string', 'object'] }),
        classId: { type: 'string', enum: AUTHZ_CLASSES, description: '要标记的矩阵类型，默认 idor-bola' },
        timeoutMs: int('单请求超时，默认 9000'),
        assetId: str('关联资产 id（省略时按 host 解析/登记）'),
        worker: str('可选：worker 标识'),
        limit: int('list：返回条数，默认 10'),
      },
      required: ['action'],
      additionalProperties: false,
    },
    noLock: true,
    output: { schema: ANY_OBJECT, render: jsonRender('身份差分矩阵：') },
    async execute(args = {}) {
      if (args.action === 'list') return { runs: store.listAuthzRuns({ limit: args.limit ?? 10 }) }
      if (!args.url) throw new Error('pt_authz: run 需要 url')
      const identities = []
      for (const item of args.identities ?? []) {
        if (item && typeof item === 'object' && item.name) identities.push({ name: String(item.name), headers: item.headers ?? {} })
      }
      for (const item of args.credIds ?? []) {
        const credId = typeof item === 'string' ? item : item?.credId
        const name = typeof item === 'string' ? `cred:${item}` : item?.name ?? `cred:${credId}`
        const { row, secret } = store.credSecret(credId)
        const headers = {}
        if (row.kind === 'cookie' || row.kind === 'session') headers.Cookie = secret
        else if (row.kind === 'token') headers.Authorization = /^bearer\s/i.test(secret) ? secret : `Bearer ${secret}`
        else if (row.kind === 'jwt') headers.Authorization = `Bearer ${secret}`
        else throw new Error(`pt_authz: cred ${credId} kind=${row.kind} 无法直接变请求头；请用 identities=[{name,headers}]`)
        identities.push({ name, headers })
      }
      if (identities.length < 2) {
        throw new Error('pt_authz: 至少给出 2 个身份（identities=[{name,headers},…] 或 credIds=[…]）：第一个是 owner/基线，其余是应被拒绝的身份')
      }
      const marker = String(args.marker ?? '{{ID}}')
      const method = String(args.method ?? 'GET').toUpperCase()
      const url = String(args.url)
      const ids = Array.isArray(args.ids) ? args.ids : []
      let requests = []
      if (ids.length === 0) requests = [{ label: 'url', method, url, body: args.body }]
      else if (url.includes(marker)) {
        requests = ids.map((id) => ({ label: `id=${id}`, method, url: url.split(marker).join(encodeURIComponent(String(id))), body: args.body }))
      } else if (args.param) {
        requests = ids.map((id) => {
          let next = url
          try {
            const u = new URL(url)
            u.searchParams.set(args.param, String(id))
            next = u.toString()
          } catch {}
          return { label: `id=${id}`, method, url: next, body: args.body }
        })
      } else {
        requests = ids.map((id) => {
          const sep = url.includes('?') ? '&' : '?'
          return { label: `id=${id}`, method, url: `${url}${sep}id=${encodeURIComponent(String(id))}`, body: args.body }
        })
      }

      const result = await runAuthzMatrix({ requests, identities, commonHeaders: args.headers ?? {}, timeoutMs: Number(args.timeoutMs) || 9000 })
      const classId = AUTHZ_CLASSES.includes(args.classId) ? args.classId : 'idor-bola'
      store.load()
      store.acquire()
      try {
        store.reloadIfChanged()
        const host = new URL(url).host
        let assetId = String(args.assetId ?? '')
        if (assetId === '') assetId = store.assetIdForHost(host)
        if (assetId === '') {
          let name = '/'
          try {
            name = new URL(url).pathname
          } catch {}
          const added = store.addAssets({ assets: [{ type: 'endpoint', name, host, props: { source: 'pt_authz', classId } }] })
          assetId = added.created[0]?.id ?? ''
        }
        const flags = result.flags
        const evidenceText = flags.map((flag) => `${flag.detail}\n  ${flag.requestLine}\n  ${flag.evidenceSnippet}`).join('\n---\n')
        const ev = flags.length > 0 ? store.saveEvidence({ name: `authz-${classId}-${host}`, content: evidenceText, note: `pt_authz ${classId} @ ${url}` }) : null
        const createdCands = []
        for (const flag of flags) {
          const title = `${classId} 身份差分: ${flag.identity} ↔ ${flag.baselineIdentity} @ ${flag.request.label} [pt_authz]`
          const existing = store.listCandidates({ host, limit: 200 }).find((row) => row.title === title && row.state === 'confirmed')
          if (existing) continue
          const cand = store.addCandidate({ host, title, source: 'model', ref: `pt_authz:${classId}` })
          store.setCandidateVerdict({
            id: cand.id,
            verdict: 'confirmed',
            evidence: `${flag.detail}\n${flag.requestLine}\n${flag.evidenceSnippet}`.slice(0, 800),
            note: `similarity=${flag.similarity}`,
          })
          createdCands.push(cand.id)
          store.addFact({
            label: `authz-${classId}-${cand.id}`,
            summary: flag.detail,
            host,
            confidence: 'observed',
            evidence: `${flag.requestLine} → status ${flag.status}, ${flag.bytes}B, sim ${flag.similarity}`,
            assetId,
          })
        }
        if (flags.length > 0) {
          store.markCoverage({ assetId, classId, state: 'tested', note: `pt_authz hit: ${flags.length} 个身份差分 (${identities.map((i) => i.name).join('/')})${ev ? ` ev ${ev.id}` : ''}` })
        } else {
          store.markCoverage({ assetId, classId, state: 'tested', note: `pt_authz ${requests.length} 请求 × ${identities.length} 身份，无差分` })
        }
        const run = store.addAuthzRun({
          classId,
          host,
          url,
          method,
          ids: ids.map(String),
          identities: identities.map((i) => i.name),
          flags: flags.length,
          candidates: createdCands,
        })
        return {
          runId: run.id,
          classId,
          host,
          assetId,
          identities: identities.map((i) => i.name),
          rows: result.rows,
          flags: flags.map((flag) => ({
            identity: flag.identity,
            baselineIdentity: flag.baselineIdentity,
            request: flag.request.label,
            status: flag.status,
            bytes: flag.bytes,
            similarity: flag.similarity,
            detail: flag.detail,
          })),
          candidateIds: createdCands,
          evidenceId: ev?.id ?? '',
        }
      } finally {
        store.release()
      }
    },
  }

  const ptBypass = {
    name: 'pt_bypass',
    description:
      '网关/响应码绕过（真实发请求）：给定一个被拦截的端点（基线 401/403/405/429…），按组自动发变体——path（尾斜杠 // /./ %2e ;.json 大小写 %2f 反斜杠等下）、header（X-Forwarded-For / X-Real-IP / X-Originating-IP / X-Forwarded-Host / Forwarded / Referer）、override（X-Original-URL / X-Rewrite-URL / X-Original-URI / X-Forwarded-Prefix）、method（换方法 / X-HTTP-Method-Override）。命中 = 拦截码变 2xx/3xx，或同码但响应体差异大（sim<0.4 且更大）→ 证据 + confirmed 候选 + 覆盖格 tested（forced-browsing / auth-bypass / method-tampering）。action=run|list。',
    parameters: {
      type: 'object',
      properties: {
        action: { type: 'string', enum: ['run', 'list'], description: 'run=执行 / list=历史' },
        url: str('被拦截的 URL'),
        method: str('HTTP 方法，默认 GET'),
        headers: obj('基线请求头（Cookie 等）'),
        body: obj('请求体（JSON 对象）'),
        groups: strList('只跑哪些组：path/header/override/method'),
        classId: str('无命中时用于标记覆盖的 classId（默认 forced-browsing）'),
        timeoutMs: int('单请求超时，默认 9000'),
        assetId: str('关联资产 id（省略时按 host 解析/登记）'),
        worker: str('可选：worker 标识'),
        limit: int('list：返回条数，默认 10'),
      },
      required: ['action'],
      additionalProperties: false,
    },
    noLock: true,
    output: { schema: ANY_OBJECT, render: jsonRender('绕过结果：') },
    async execute(args = {}) {
      if (args.action === 'list') return { runs: store.listBypassRuns({ limit: args.limit ?? 10 }) }
      if (!args.url) throw new Error('pt_bypass: run 需要 url')
      const result = await runBypass({
        url: args.url,
        method: args.method ?? 'GET',
        headers: args.headers ?? {},
        body: args.body,
        timeoutMs: Number(args.timeoutMs) || 9000,
        groups: args.groups,
      })
      if (result.skipped) return result
      store.load()
      store.acquire()
      try {
        store.reloadIfChanged()
        const host = new URL(String(args.url)).host
        let assetId = String(args.assetId ?? '')
        if (assetId === '') assetId = store.assetIdForHost(host)
        if (assetId === '') {
          let name = '/'
          try {
            name = new URL(String(args.url)).pathname
          } catch {}
          const added = store.addAssets({ assets: [{ type: 'endpoint', name, host, props: { source: 'pt_bypass' } }] })
          assetId = added.created[0]?.id ?? ''
        }
        const hits = result.hits
        const ev = hits.length > 0 ? store.saveEvidence({ name: `bypass-${host}`, content: hits.map((hit) => `${hit.group}/${hit.label}: ${hit.detail}\n  ${hit.method} ${hit.rawPath}\n  ${hit.evidenceSnippet}`).join('\n---\n'), note: `pt_bypass @ ${args.url}` }) : null
        const candidateIds = []
        for (const hit of hits) {
          const title = `网关/状态码绕过 ${hit.group}:${hit.label} → ${hit.status} @ ${hit.rawPath} [pt_bypass]`
          const existing = store.listCandidates({ host, limit: 200 }).find((row) => row.title === title && row.state === 'confirmed')
          if (existing) continue
          const cand = store.addCandidate({ host, title, source: 'model', ref: `pt_bypass:${hit.group}` })
          store.setCandidateVerdict({
            id: cand.id,
            verdict: 'confirmed',
            evidence: `${hit.detail}\n${hit.method} ${hit.rawPath}\n${hit.evidenceSnippet}`.slice(0, 800),
            note: `criterion=${hit.criterion}`,
          })
          candidateIds.push(cand.id)
          store.addFact({
            label: `bypass-${hit.group}-${cand.id}`,
            summary: hit.detail,
            host,
            confidence: 'observed',
            evidence: `${hit.method} ${hit.rawPath} → ${hit.status} (${hit.bytes}B)`,
            assetId,
          })
          store.markCoverage({ assetId, classId: args.classId ?? hit.classId, state: 'tested', note: `pt_bypass hit: ${hit.group}:${hit.label} $→ ${hit.status}`.replace('$→', '→') })
        }
        if (hits.length === 0) {
          store.markCoverage({ assetId, classId: args.classId ?? 'forced-browsing', state: 'tested', note: `pt_bypass ${result.variants.length} variants, no bypass` })
        }
        const run = store.addBypassRun({
          host,
          url: args.url,
          method: String(args.method ?? 'GET').toUpperCase(),
          baselineStatus: result.baseline.status,
          variants: result.variants.length,
          hits: hits.map((hit) => ({ group: hit.group, label: hit.label, status: hit.status, classId: hit.classId })),
          candidates: candidateIds,
        })
        return {
          runId: run.id,
          host,
          assetId,
          hint: result.hint,
          baseline: result.baseline,
          hitCount: hits.length,
          hits: hits.map((hit) => ({ group: hit.group, label: hit.label, status: hit.status, bytes: hit.bytes, similarity: hit.similarity, criterion: hit.criterion, classId: hit.classId, detail: hit.detail })),
          variants: result.variants.map((item) => ({ group: item.group, label: item.label, status: item.status, bytes: item.bytes, similarity: item.similarity })),
          candidateIds,
          evidenceId: ev?.id ?? '',
        }
      } finally {
        store.release()
      }
    },
  }

  const ptRecord = {
    name: 'pt_record',
    description:
      '录制型流量代理（本机，零依赖）：start 在 127.0.0.1:<port> 起 HTTP 记录代理——forward 代理模式（浏览器/curl 的代理指过来，绝对 URI）或 reverse 模式（start 时给 upstream，把相对请求转给目标）；每条请求/响应记到 <dataDir>/traffic.ndjson；HTTPS 以 CONNECT 隧道记录（无 CA 不解密，TLS 内容用 DSH 浏览器的 network_request 或浏览器导出 HAR → pt_recon action=import）。ingest 把 DSH 浏览器工具的 network_request 结果数组转成记录；import 把已录流量转成资产（可选把 Cookie/Authorization 存进凭据库）；har 导出 HAR；stop/status/list/clear。',
    parameters: {
      type: 'object',
      properties: {
        action: { type: 'string', enum: ['start', 'stop', 'status', 'list', 'ingest', 'import', 'har', 'clear'], description: 'start/stop/status/list/ingest/import/har/clear' },
        port: int('start：端口，默认 18090（0=随机）'),
        upstream: str('start：reverse 模式的上游 base URL（如 http://127.0.0.1:18200）；留空=forward 代理模式'),
        entries: arr('ingest：DSH browser_network_request 样式数组 [{method,url,requestHeaders|headers,requestBody|postData,status,responseHeaders,responseBody}]', { type: 'object' }),
        limit: int('list：返回条数，默认 20'),
        saveAuth: bool('import：把 Cookie/Authorization/x-api-key 存进凭据库，默认 true'),
        markCoverage: bool('import：把 app 的 recon 类目标 tested，默认 true'),
        worker: str('可选：worker 标识'),
      },
      required: ['action'],
      additionalProperties: false,
    },
    noLock: true,
    output: { schema: ANY_OBJECT, render: jsonRender('录制流量：') },
    async execute(args = {}) {
      const action = args.action
      if (action === 'start') {
        const info = await recorder.start({ port: args.port ?? 18090, upstream: args.upstream ?? '' })
        return {
          info,
          howto: {
            curl: `curl -x ${info.url} http://target/   # forward 代理模式（只解 HTTP；HTTPS 为 CONNECT 隧道）`,
            reverse: args.upstream ? `curl ${info.url}/api/x   # reverse 模式，转发到 ${info.upstream}` : 'start 时给 upstream 可开 reverse 模式',
            dshBrowser: 'DSH 浏览器：browser_network_requests → browser_network_request（取 request/response）→ 组 entries 数组 → pt_record action=ingest → action=import',
            https: 'HTTPS 内容：浏览器 DevTools 导出 HAR → pt_recon action=import file=…（或用 DSH 浏览器 network_request 走 ingest）',
          },
        }
      }
      if (action === 'stop') return { info: await recorder.stop() }
      if (action === 'status') return { info: recorder.info() }
      if (action === 'clear') return { info: recorder.clear() }
      if (action === 'list') {
        return {
          info: recorder.info(),
          entries: recorder.list({ limit: args.limit ?? 20 }).map((entry) => ({
            id: entry.id,
            method: entry.method,
            url: entry.url,
            status: entry.status,
            bytes: Buffer.byteLength(entry.responseBody ?? ''),
            tunnel: entry.tunnel === true,
            ts: entry.ts,
          })),
        }
      }
      if (action === 'har') {
        const har = recorder.har()
        const file = recorder.root ? `${recorder.root}${require_sep()}traffic.har` : ''
        if (file) fs.writeFileSync(file, JSON.stringify(har, null, 2), 'utf8')
        return { file, entries: har.log.entries.length }
      }
      if (action === 'ingest') {
        const entries = Array.isArray(args.entries) ? args.entries : []
        if (entries.length === 0) throw new Error('pt_record: ingest 需要 entries 数组')
        let count = 0
        for (const raw of entries) {
          if (!raw || typeof raw !== 'object') continue
          const url = String(raw.url ?? raw.request?.url ?? '')
          if (!/^https?:\/\//i.test(url)) continue
          const requestHeaders = raw.requestHeaders ?? raw.headers ?? raw.request?.headers ?? {}
          const responseHeaders = raw.responseHeaders ?? raw.response?.headers ?? {}
          recorder.record({
            method: String(raw.method ?? raw.request?.method ?? 'GET').toUpperCase(),
            url,
            requestHeaders: Array.isArray(requestHeaders)
              ? Object.fromEntries(requestHeaders.map((h) => [String(h?.name ?? h?.key ?? '').toLowerCase(), String(h?.value ?? '')]))
              : requestHeaders,
            requestBody: typeof raw.requestBody === 'string' ? raw.requestBody : raw.postData?.text ?? raw.postData ?? '',
            status: Number(raw.status ?? raw.response?.status ?? 0),
            responseHeaders: Array.isArray(responseHeaders)
              ? Object.fromEntries(responseHeaders.map((h) => [String(h?.name ?? h?.key ?? '').toLowerCase(), String(h?.value ?? '')]))
              : responseHeaders,
            responseBody: typeof raw.responseBody === 'string' ? raw.responseBody : raw.response?.body ?? '',
            contentType: String((Array.isArray(responseHeaders) ? '' : responseHeaders['content-type']) ?? raw.contentType ?? ''),
            source: 'dsh-browser',
          })
          count += 1
        }
        return { ingested: count, total: recorder.info().recorded, hint: '再调 action=import 或直接 pt_recon action=import har=<pt_record action=har>' }
      }
      if (action === 'import') {
        const discovery = importHar(recorder.har())
        if (!discovery.origin) throw new Error('pt_record: 还没有可导入的录制记录（先 start+录流量，或 ingest）')
        store.load()
        store.acquire()
        try {
          store.reloadIfChanged()
          const origin = discovery.origin
          const host = new URL(origin).host
          const appResult = store.addAssets({
            assets: [{ type: 'app', name: origin, host, url: `${origin}/`, props: { source: 'pt_record', params: discovery.params.map((p) => p.name).slice(0, 50) } }],
          })
          const appAssetId = appResult.created[0]?.id ?? appResult.merged[0]?.id ?? ''
          const endpointAssets = discovery.endpoints.length
            ? store.addAssets({
                assets: discovery.endpoints.slice(0, 300).map((endpoint) => ({
                  type: 'endpoint',
                  name: endpoint.path,
                  host,
                  props: { methods: endpoint.methods, sources: endpoint.sources, sample: endpoint.sample, source: 'pt_record' },
                })),
              })
            : { created: [], merged: [] }
          let credsSaved = 0
          if (Array.isArray(discovery.auth) && args.saveAuth !== false) {
            const existing = store.listCreds({})
            const mask = (secret) => {
              const s = String(secret ?? '')
              if (s.length <= 4) return '****'
              if (s.length <= 10) return `${s.slice(0, 1)}****${s.slice(-1)}`
              return `${s.slice(0, 3)}…${s.slice(-4)}`
            }
            for (const item of discovery.auth) {
              const masked = mask(item.secret)
              if (existing.some((c) => c.host === item.host && c.kind === item.kind && c.masked === masked)) continue
              try {
                store.addCred({ host: item.host, kind: item.kind, username: item.username, secret: item.secret, note: `pt_record import (${item.source})` })
                credsSaved += 1
              } catch {}
            }
          }
          const coverage =
            args.markCoverage !== false && appAssetId !== ''
              ? store.markCoverage({
                  assetId: appAssetId,
                  cat: 'recon',
                  state: 'tested',
                  note: `pt_record 录制流量：${discovery.endpoints.length} 接口 / ${discovery.params.length} 参数`,
                  skipResolved: true,
                })
              : null
          store.addFact({
            label: `record-surface:${host}`,
            summary: `录制流量：${discovery.endpoints.length} 个接口 / ${discovery.params.length} 个参数`,
            host,
            confidence: 'observed',
            evidence: discovery.endpoints.slice(0, 10).map((endpoint) => `${endpoint.methods.join('/') || 'ANY'} ${endpoint.path}`).join(' ; '),
            worker: args.worker ?? '',
          })
          return {
            saved: {
              appAssetId,
              endpoints: endpointAssets.created.length,
              endpointsMerged: endpointAssets.merged.length,
              creds: credsSaved,
              coverage: coverage ?? null,
            },
            endpoints: discovery.endpoints.slice(0, 40),
            params: discovery.params.slice(0, 40),
            hints: discovery.hints.slice(0, 20),
          }
        } finally {
          store.release()
        }
      }
      throw new Error('pt_record: action must be start/stop/status/list/ingest/import/har/clear')
    },
  }

  function require_sep() {
    return '/'
  }

  const ptProbe = {
    name: 'pt_probe',
    description:
      '主动漏洞探针（确定性 oracle 引擎，会真实发请求）：给端点 + 注入位（param 字段，或 url/body 里的 {{INJ}} 标记）与类别，先发 baseline 再逐条发 payload，用保守判据判定（SQL 报错/布尔对/延时、反射未编码、模板算术、命令延时/带外、SSRF/XXE 回连、文件签名、3xx Location、CORS 任意 Origin 反射、安全头/Cookie/错误栈）。命中即：证据落盘 + 生成 confirmed 候选 + 登记事实 + 覆盖格标 tested；未命中也会把覆盖格标 tested（有资产时）。action=classes 列出可测类别；action=run 执行；action=list 看历史；action=retest id=<probeId> 复测（still/fixed）。',
    parameters: {
      type: 'object',
      properties: {
        action: { type: 'string', enum: ['classes', 'run', 'list', 'retest'], description: 'classes/run/list/retest' },
        classId: { type: 'string', enum: PROBE_CLASS_IDS, description: '探针类别' },
        url: str('目标 URL（run 必填）'),
        method: str('HTTP 方法，默认 GET'),
        param: str('注入的参数名（query 或 body 字段，支持 a.b 路径）；用 marker 时可不传'),
        where: { type: 'string', enum: ['query', 'body', 'marker'], description: '注入位置；不传自动判断（url/body 含 {{INJ}} → marker；body 含该字段 → body；否则 query）' },
        marker: str('marker 占位符，默认 {{INJ}}'),
        headers: obj('请求头（可带 Cookie / Authorization）'),
        body: obj('请求体（JSON 对象）'),
        bodyText: str('请求体原始字符串（表单/XML/JSON 文本，优先于 body）'),
        assetId: str('关联资产 id（省略时按 host 自动解析/登记 endpoint 资产）'),
        timeoutMs: int('单请求超时，默认 9000（时间型探针需要 > sleep(3)+）'),
        oob: bool('是否创建带外探测点（ssrf/xxe 必需，cmdi 可选；默认 true）'),
        waitMs: int('OOB 回连等待毫秒，默认 900'),
        bypass: bool('WAF 自适应绕过：首轮被拦（40x/429/503 或拦截页）时用编码/注释/大小写变体重发同一 oracle，默认 true'),
        waf: str('可选：已知 WAF 名称（cloudflare/akamai/safedog/360waf/modsecurity），用于排序变体'),
        id: str('retest：probe 记录 id'),
        limit: int('list：返回条数，默认 10'),
      },
      required: ['action'],
      additionalProperties: false,
    },
    noLock: true,
    output: { schema: ANY_OBJECT, render: jsonRender('漏洞探针：') },
    async execute(args = {}) {
      const action = args.action ?? 'run'
      if (action === 'classes') return { classes: listProbeClasses() }
      if (action === 'list') {
        return {
          probes: store.listProbes({ limit: args.limit ?? 10, classId: args.classId ?? '' }).map((row) => ({
            id: row.id,
            classId: row.classId,
            verdict: row.verdict,
            host: row.host,
            assetId: row.assetId,
            candidateId: row.candidateId,
            hits: row.hits.length,
            retests: row.retests ?? [],
            ts: row.ts,
          })),
        }
      }
      const fromRecord = action === 'retest'
      let record = null
      let classId = args.classId ?? ''
      let requestSpec = null
      if (fromRecord) {
        record = store.probe(args.id)
        if (!record) throw new Error(`pt_probe: 没有 probe 记录 ${JSON.stringify(args.id)}`)
        classId = record.classId
        requestSpec = record.request
      } else {
        if (!classId) throw new Error('pt_probe: run 需要 classId')
        if (!args.url) throw new Error('pt_probe: run 需要 url')
        requestSpec = {
          method: args.method ?? 'GET',
          url: args.url,
          headers: args.headers ?? {},
          body: args.bodyText ?? args.body,
          param: args.param ?? '',
          where: args.where ?? '',
          marker: args.marker ?? '{{INJ}}',
        }
      }
      const spec = probeSpec(classId)
      if (!spec) throw new Error(`pt_probe: 未知类别 ${classId}（可用 ${PROBE_CLASS_IDS.join('/')}）`)

      // 需要带外回连的类别：先申请探测点，payload 里带上 URL
      const needsOob = classId === 'ssrf' || classId === 'xxe' || classId === 'cmdi'
      let oobRow = null
      if (needsOob && args.oob !== false) {
        const info = await oob.ensure()
        if (info.baseUrl) {
          store.load()
          store.acquire()
          try {
            store.reloadIfChanged()
            const token = newToken()
            oobRow = store.addOob({ token, kind: 'http', note: `pt_probe ${classId}`, url: `${info.baseUrl}/${token}`, dnsName: '' })
          } finally {
            store.release()
          }
        }
      }

      const result = await runClassProbe({
        classId,
        request: requestSpec,
        oobUrl: oobRow?.url ?? '',
        oobHost: oobRow ? new URL(oobRow.url).host : '',
        timeoutMs: Number(args.timeoutMs) || 9000,
        bypass: args.bypass !== false,
        waf: args.waf ?? '',
      })

      let oobHits = []
      if (oobRow) {
        await sleep(Math.min(6000, Math.max(200, Number(args.waitMs) || 900)))
        oobHits = oob.poll({ id: oobRow.id })
        if (oobHits.length > 0) {
          result.hits.push({
            label: 'oob-callback',
            payload: oobRow.url,
            oracle: 'oob',
            detail: `OOB 回连 ${oobHits.length} 次：${oobHits[0].method ?? ''} ${oobHits[0].path ?? ''} from ${oobHits[0].remote ?? ''}`,
            status: 0,
            ms: 0,
            request: { method: requestSpec.method, url: requestSpec.url, body: requestSpec.body ?? null },
            responseSnippet: JSON.stringify(oobHits[0]).slice(0, 300),
          })
          result.verdict = 'hit'
        }
      }

      const hits = result.hits
      store.load()
      store.acquire()
      try {
        store.reloadIfChanged()
        const host = new URL(String(requestSpec.url)).host
        if (result.bypass?.detected) {
          try {
            const working = hits
              .filter((hit) => String(hit.label).includes('~'))
              .map((hit) => String(hit.label).split('~').slice(1).join('~'))
              .join(',')
            store.noteDefense({
              host,
              waf: result.bypass.waf || 'unknown',
              blockedSignature: result.bypass.signature || '',
              blockedFamilies: [classId],
              workingBypass: working,
            })
          } catch {}
        }
        let assetId = String(args.assetId ?? record?.assetId ?? '')
        if (assetId === '') assetId = store.assetIdForHost(host)
        if (assetId === '') {
          let name = '/'
          try {
            name = new URL(String(requestSpec.url)).pathname
          } catch {}
          const added = store.addAssets({ assets: [{ type: 'endpoint', name, host, props: { source: 'pt_probe', classId } }] })
          assetId = added.created[0]?.id ?? ''
        }
        const evidenceText = hits.map((hit) => describeHit(hit)).join('\n---\n')
        const ev =
          !fromRecord && hits.length > 0
            ? store.saveEvidence({ name: `probe-${classId}-${host}`, content: evidenceText, note: `pt_probe ${classId} @ ${requestSpec.url}` })
            : null

        let candidateId = ''
        if (hits.length > 0 && !fromRecord) {
          let path = String(requestSpec.url)
          try {
            path = new URL(String(requestSpec.url)).pathname
          } catch {}
          const cand = store.addCandidate({
            host,
            title: `${spec.label}${requestSpec.param ? ` (${requestSpec.param})` : ''} @ ${path} [pt_probe]`,
            source: 'model',
            ref: `pt_probe:${classId}`,
          })
          store.setCandidateVerdict({
            id: cand.id,
            verdict: 'confirmed',
            evidence: describeHit(hits[0]).slice(0, 800),
            oobId: oobRow ? oobRow.id : '',
            note: `oracle=${hits[0].oracle}`,
          })
          candidateId = cand.id
          store.addFact({
            label: `probe-hit-${classId}-${cand.id}`,
            summary: `pt_probe ${classId} 命中: ${hits[0].label} — ${String(hits[0].detail).slice(0, 120)}`,
            host,
            confidence: 'observed',
            evidence: describeHit(hits[0]).slice(0, 500),
            assetId,
          })
          store.markCoverage({
            assetId,
            classId,
            state: 'tested',
            note: `pt_probe hit: ${hits.map((h) => h.label).join(',')}${ev ? ` ev ${ev.id}` : ''}`,
          })
        } else if (assetId !== '' && !fromRecord) {
          store.markCoverage({ assetId, classId, state: 'tested', note: `pt_probe ${result.results.length} payloads, no hit` })
        }

        let retestInfo = null
        if (record) {
          retestInfo = { ts: Date.now(), outcome: hits.length > 0 ? 'still' : 'fixed', hits: hits.map((h) => h.label) }
          const fresh = store.probe(record.id)
          if (fresh) fresh.retests = [...(fresh.retests ?? []), retestInfo]
        }

        const row = store.addProbe({
          classId,
          verdict: hits.length > 0 ? 'hit' : 'miss',
          host,
          assetId,
          request: {
            method: requestSpec.method,
            url: requestSpec.url,
            headers: requestSpec.headers ?? {},
            body: requestSpec.body ?? null,
            param: requestSpec.param ?? '',
            where: requestSpec.where ?? '',
            marker: requestSpec.marker ?? '{{INJ}}',
          },
          baseline: result.baseline,
          results: result.results,
          hits,
          oobId: oobRow?.id ?? '',
          candidateId,
          evidenceId: ev?.id ?? '',
        })

        return {
          probeId: row.id,
          classId,
          label: result.label,
          verdict: hits.length > 0 ? 'hit' : 'miss',
          host,
          assetId,
          param: requestSpec.param ?? '',
          hits: hits.map((hit) => ({
            label: hit.label,
            oracle: hit.oracle,
            payload: hit.payload,
            detail: hit.detail,
            status: hit.status,
            ms: hit.ms,
          })),
          baseline: {
            status: result.baseline.response?.status,
            ms: result.baseline.response?.ms,
            bytes: result.baseline.response?.bytes,
          },
          sent: result.results.length,
          candidateId,
          evidenceId: ev?.id ?? '',
          oobId: oobRow?.id ?? '',
          retest: retestInfo,
          bypass: result.bypass,
          coverageClass: classId,
        }
      } finally {
        store.release()
      }
    },
  }

  const ptPhase = {
    name: 'pt_phase',
    description:
      '阶段状态机：recon（挖面）→ sweep（按类目横扫）→ deepdive（串行利用链）→ report（收口）。action=status 看当前阶段与允许的迁移；action=set 切换（非法迁移会被拒，除非 force）。阶段决定 pt_next 推什么、worker brief 的合同是什么——防止"面还没摸清就开始逐个试 payload"。',
    parameters: {
      type: 'object',
      properties: {
        action: { type: 'string', enum: ['status', 'set'], description: 'status/set' },
        phase: { type: 'string', enum: ['recon', 'sweep', 'deepdive', 'report'], description: 'set：目标阶段' },
        note: str('set：切换理由（会记进 activity）'),
        force: bool('set：允许非常规迁移'),
      },
      required: ['action'],
      additionalProperties: false,
    },
    output: { schema: ANY_OBJECT, render: jsonRender('阶段：') },
    async execute(args = {}) {
      if (args.action === 'status') {
        const mission = store.missionView()
        if (!mission) throw new Error('pt_phase: 还没有 mission')
        const current = store.phaseOf()
        const allowed = { recon: ['sweep', 'deepdive'], sweep: ['deepdive', 'report', 'recon'], deepdive: ['sweep', 'report'], report: ['sweep', 'deepdive'] }
        return {
          phase: current,
          note: mission.phaseNote ?? '',
          at: mission.phaseAt ?? 0,
          allowedNext: allowed[current] ?? [],
          coverage: store.coverageStats(),
          goals: store.goalsSummary(),
        }
      }
      if (args.action === 'set') {
        if (!args.phase) throw new Error('pt_phase: set 需要 phase')
        return store.setPhase({ phase: args.phase, note: args.note ?? '', force: args.force === true })
      }
      throw new Error('pt_phase: action must be status or set')
    },
  }

  const ptCoverage = {
    name: 'pt_coverage',
    description:
      '漏洞测试类型矩阵（按「资产 × 类目」计算，防止只打一类就收工）：action=taxonomy 列出全部类型（含适用资产与一句打法）、action=matrix 看明细（可按 assetId/cat/state 过滤）、action=next 取下一批未覆盖的格子、action=stats 按类目看覆盖率、action=mark 标记某个格子或整类（state=tested|na|testing，na 必须写 note 说明为什么不适用）。有未覆盖格子时 pt_next 不许收敛。',
    parameters: {
      type: 'object',
      properties: {
        action: { type: 'string', enum: ['taxonomy', 'matrix', 'next', 'stats', 'mark'], description: 'taxonomy/matrix/next/stats/mark' },
        assetId: str('mark：资产 id；matrix：按资产过滤'),
        classId: str('mark：单个类型 id（见 action=taxonomy）'),
        cat: str('mark：整类批量标记；matrix：按类目过滤'),
        state: {
          type: 'string',
          enum: ['untested', 'testing', 'tested', 'na'],
          description: 'mark：新状态（na 需 note 说明原因）；matrix：按状态过滤',
        },
        note: str('mark：依据/不适用原因（如「无上传功能」）'),
        intentId: str('mark：归属意图 id'),
        skipResolved: bool('mark：整类兜底时只填未定论的格子（不覆盖已单独测过的结论）'),
        quiet: bool('mark：只回标记结果，不回全量覆盖统计（省上下文）'),
        worker: str('mark：worker 标识；给了会记一条过程 step'),
        limit: int('next/matrix：返回条数'),
      },
      required: ['action'],
      additionalProperties: false,
    },
    output: { schema: ANY_OBJECT, render: jsonRender('类型覆盖：') },
    async execute(args = {}) {
      switch (args.action) {
        case 'taxonomy':
          return { categories: store.taxonomySummary() }
        case 'matrix':
          return { cells: store.coverageMatrix({ assetId: args.assetId ?? '', cat: args.cat ?? '', state: args.state ?? '', limit: args.limit }), stats: store.coverageStats() }
        case 'next':
          return { cells: store.uncovered({ limit: args.limit ?? 10 }), stats: store.coverageStats() }
        case 'stats':
          return store.coverageStats()
        case 'mark': {
          const result = store.markCoverage({
            assetId: args.assetId,
            classId: args.classId ?? '',
            cat: args.cat ?? '',
            state: args.state ?? 'tested',
            note: args.note ?? '',
            intentId: args.intentId ?? '',
            skipResolved: args.skipResolved === true,
          })
          processLog(store, args, 'note', `coverage ${result.assetId}: ${result.marked.join(',')} → ${result.state}${args.note ? ` (${args.note})` : ''}`)
          return args.quiet === true ? result : { ...result, stats: store.coverageStats() }
        }
        default:
          throw new Error('pt_coverage: action must be taxonomy, matrix, next, stats or mark')
      }
    },
  }

  const ptRecon = {
    name: 'pt_recon',
    description:
      '静态资产发现（唯一会出站请求的工具）：抓页面 + 同源 JS bundle，并递归动态 chunk（import()/chunk 字面量）、解析 sourcemap 的 sourcesContent，挖出被 SPA 藏起来的接口/参数/功能点/线索。action=scan 只看结果；action=save 写进资产图并把 recon 类目标 tested；action=import 读取浏览器导出的 HAR（登录后运行时流量），同样落资产。',
    parameters: {
      type: 'object',
      properties: {
        action: { type: 'string', enum: ['scan', 'save', 'import'], description: 'scan=只看结果 / save=写进资产图（默认） / import=导入 HAR' },
        url: str('入口 URL（页面地址）'),
        js: strList('可选：额外要抓的 JS URL（跨域 bundle 时用）'),
        maxScripts: int('最多抓几个同源脚本（含动态 chunk），默认 40'),
        depth: int('动态 chunk 递归层数，默认 2；0=不递归'),
        sourcemaps: bool('是否下载 .map 并解析 sourcesContent，默认 true'),
        file: str('import：HAR 文件路径'),
        har: str('import：HAR 内容（JSON 字符串）'),
        saveAuth: bool('import：把 HAR 里的 Cookie/Authorization/x-api-key 存进凭据库（默认 true）'),
        timeoutMs: int('单请求超时，默认 10000'),
        maxBytes: int('单文件字节上限，默认 1500000'),
        markCoverage: bool('save 时是否把 recon 类目标为 tested，默认 true'),
        worker: str('可选：worker 标识；给了会记一条过程 step'),
      },
      required: [],
      additionalProperties: false,
    },
    noLock: true,
    output: { schema: ANY_OBJECT, render: jsonRender('静态资产发现：') },
    async execute(args = {}) {
      const action = args.action ?? 'save'
      if (action === 'import' && !args.file && !args.har) throw new Error('pt_recon: action=import 需要 file 或 har')
      if (action !== 'import' && !args.url) throw new Error('pt_recon: 需要 url')
      const discovery = action === 'import'
        ? (() => {
            const raw = args.har ?? fs.readFileSync(String(args.file), 'utf8')
            return importHar(raw)
          })()
        : await discover({
        url: args.url,
        extraJs: args.js ?? [],
        maxScripts: args.maxScripts ?? 40,
        depth: args.depth ?? 2,
        sourcemaps: args.sourcemaps !== false,
        timeoutMs: args.timeoutMs ?? 10000,
        maxBytes: args.maxBytes ?? 1500000,
      })
      const found = {
        origin: discovery.origin,
        pages: discovery.pages,
        scripts: discovery.scripts,
        endpoints: discovery.endpoints,
        params: discovery.params,
        features: discovery.features.slice(0, 40),
        hints: discovery.hints,
        errors: discovery.errors,
      }
      if (action === 'scan') return found

      store.load()
      store.acquire()
      let saved
      try {
        store.reloadIfChanged()
        const origin = discovery.origin
        const host = new URL(origin).host
        const title = discovery.pages[0]?.title ?? ''
        const appResult = store.addAssets({
          assets: [
            {
              type: 'app',
              name: origin,
              host,
              url: origin + '/',
              props: {
                title,
                source: 'pt_recon',
                scripts: discovery.scripts.length,
                params: discovery.params.map((param) => param.name).slice(0, 50),
              },
            },
          ],
        })
        const appAssetId = appResult.created[0]?.id ?? appResult.merged[0]?.id ?? ''

        let endpointAssets = { created: [], merged: [] }
        if (discovery.endpoints.length > 0) {
          endpointAssets = store.addAssets({
            assets: discovery.endpoints.slice(0, 300).map((endpoint) => ({
              type: 'endpoint',
              name: endpoint.path,
              host,
              props: {
                methods: endpoint.methods,
                sources: endpoint.sources,
                sample: endpoint.sample,
                source: 'pt_recon',
              },
            })),
          })
        }

        if (discovery.hints.length > 0) {
          store.addFact({
            label: `recon-hints:${host}`,
            summary: `静态产物里有 ${discovery.hints.length} 条线索（token/密钥/外部域名/sourcemap）`,
            host,
            confidence: 'observed',
            evidence: discovery.hints.slice(0, 8).join(' | ').slice(0, 900),
            worker: args.worker ?? '',
          })
        }
        store.addFact({
          label: `recon-surface:${host}`,
          summary: `静态采集：${discovery.endpoints.length} 个接口 / ${discovery.params.length} 个参数 / ${discovery.features.length} 个功能点 / ${discovery.scripts.length} 个 bundle`,
          host,
          confidence: 'observed',
          evidence: discovery.endpoints.slice(0, 10).map((endpoint) => `${endpoint.methods.join('/') || 'ANY'} ${endpoint.path}`).join(' ; '),
          worker: args.worker ?? '',
        })

        let coverage
        // 只有真的拿到页面（2xx/3xx）才把 recon 类目算作已测；抓取失败/超时不能算测过。
        const pageStatus = Number(discovery.pages[0]?.status ?? 0)
        if (args.markCoverage !== false && appAssetId !== '' && pageStatus >= 200 && pageStatus < 400) {
          coverage = store.markCoverage({
            assetId: appAssetId,
            cat: 'recon',
            state: 'tested',
            note: `pt_recon 静态采集：${discovery.endpoints.length} 接口 / ${discovery.params.length} 参数 / ${discovery.features.length} 功能点；hints ${discovery.hints.length} 条`,
            skipResolved: true,
          })
        }
        let credsSaved = 0
        if (action === 'import' && Array.isArray(discovery.auth) && args.saveAuth !== false) {
          const existing = store.listCreds({})
          const mask = (secret) => {
            const s = String(secret ?? '')
            if (s.length <= 4) return '****'
            if (s.length <= 10) return `${s.slice(0, 1)}****${s.slice(-1)}`
            return `${s.slice(0, 3)}…${s.slice(-4)}`
          }
          for (const item of discovery.auth) {
            const masked = mask(item.secret)
            if (existing.some((c) => c.host === item.host && c.kind === item.kind && c.masked === masked)) continue
            try {
              store.addCred({ host: item.host, kind: item.kind, username: item.username, secret: item.secret, note: `HAR import (${item.source})` })
              credsSaved += 1
            } catch {}
          }
        }
        saved = {
          appAssetId,
          endpoints: endpointAssets.created.length,
          endpointsMerged: endpointAssets.merged.length,
          coverage: coverage ?? null,
          creds: credsSaved,
        }
      } finally {
        store.release()
      }
      processLog(store, args, 'probe', `recon ${discovery.origin}: ${discovery.endpoints.length} endpoints / ${discovery.params.length} params`)
      return { ...found, saved }
    },
  }

  // 只读动作不占锁：pt_oob_poll 可能等 10s，占锁会把其他 worker 全卡住。
  const READ_ONLY_ACTIONS = new Set(['state', 'report', 'list', 'search', 'get', 'show', 'poll', 'status', 'brief', 'nodes', 'coverage', 'edges', 'anchors', 'around', 'taxonomy', 'matrix', 'next', 'stats'])
  const READ_ONLY_TOOLS = new Set(['pt_state', 'pt_next', 'pt_fact_list', 'pt_oob_poll', 'pt_oob_payload'])
  const isReadOnly = (toolName, args) => {
    if (READ_ONLY_TOOLS.has(toolName)) return true
    const action = args?.action
    return typeof action === 'string' && READ_ONLY_ACTIONS.has(action)
  }

  // Wrap every execute:
  //   1. 写操作先取跨进程锁 + 重新加载（子 agent / CLI / MCP 可能同时写同一份状态）
  //   2. 返回前过 lossless()，避免 undefined 被 harness 判成"非无损 JSON"
  return [
    ptState,
    ptNext,
    ptMission,
    ptIntent,
    ptAsset,
    ptFinding,
    ptChainPlan,
    ptChainAdvance,
    ptFactAdd,
    ptFactList,
    ptOobNew,
    ptOobPoll,
    ptOobPayload,
    ptCred,
    ptDefense,
    ptCandidate,
    ptEvidenceSave,
    ptTrace,
    ptWorker,
    ptGraph,
    ptHint,
    ptGoal,
    ptCoverage,
    ptPhase,
    ptProbe,
    ptAuthz,
    ptBypass,
    ptRecord,
    ptRecon,
    ptNuclei,
    ptBiz,
  ].map((tool) => {
    const run = tool.execute
    return {
      ...tool,
      async execute(args, exec) {
        const readOnly = isReadOnly(tool.name, args) || tool.noLock === true
        store.load()
        if (!readOnly) store.acquire()
        try {
          // 读也要追上别人的提交：rename 是原子的，读到的永远是完整文档。
          store.reloadIfChanged()
          return lossless(await run(args, exec))
        } finally {
          if (!readOnly) store.release()
        }
      },
    }
  })
}
