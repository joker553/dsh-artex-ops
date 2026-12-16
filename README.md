# dsh-artex-ops

> ⚠️ **仅限授权使用 / Authorized use only**
> 本工具面向**已获得书面授权的渗透测试、红队演练、CTF 与自有靶场**。请勿用于任何未授权的系统。
> 使用者须自行确认授权范围与当地法律，并承担全部使用后果；作者不提供任何担保，也不对使用本工具造成的任何后果负责。
> 详见文末 [免责声明与使用条款](#免责声明与使用条款)。

把 **ARTEX 那套「规划者出意图 → 执行者做一条 → 写回图谱 → 再规划」** 做成可移植的状态层：一个 Cordis 插件（DeepSeekRuntime）、一个独立 CLI、一个 MCP server，共用同一份引擎与同一份磁盘状态。

- **可移植**：纯 `node:*` 内置模块，零第三方依赖；`node install.mjs` 在任意装了 DSH 的机器上一键挂载；换 harness（任何 MCP 客户端 / 任意 shell agent）读同一份 `state.json` 接着跑。
- **对话即测试**：`pt_next` 把「本轮该干什么」算成程序结论（不是模型自由发挥），`pt_intent claim/done` 一次一条意图，盲漏洞必须 `pt_oob_new/poll` 拿到回连，结论不够证据的调用会被工具直接拒绝。

## 从 GitHub 安装

```bash
git clone https://github.com/joker553/dsh-artex-ops.git
cd dsh-artex-ops
node install.mjs                 # 自动探测 DSH home / profile，装包 + 挂 bundles + 写 patch + 装技能
```

改完 lib/ 不用重启 DeepSeekRuntime：宿主外壳会重启实现子进程并按 catalog 差量重注册工具。

重载是**串行**的（连续保存不会并发 spawn），旧进程先优雅退出、1s 内不退就强杀（Windows 再兜底 taskkill /T /F），超时的调用会主动回收实现并提示下次调用自动重启——	est/hot-reload-stability.mjs 专门回归这一点。
## 三种用法（同一引擎）

| 形态 | 入口 | 适用 |
|---|---|---|
| **DSH 插件** | `node install.mjs` → 重启/热重组 | 在 DeepSeekRuntime 对话里直接用 `pt_*` 工具 |
| **CLI** | `node bin/artex-ops.mjs <cmd>` | 任意 shell / 任意 agent harness；脚本化、可 cron、可 CI |
| **MCP server** | `node bin/artex-ops-mcp.mjs`（stdio JSON-RPC） | Claude Desktop / Cursor / Codex / DSH 的 `dsh-mcp-client` |

状态落在 `~/.dsh/artex-ops`（`ARTEX_OPS_HOME` 或 `--data`/`config.dataDir` 可覆盖），三种形态互认，**换入口不换进度**。

## 安装

```bash
# 任意机器（Node 20+，已装 DSH）
node install.mjs                                   # 自动探测 DSH home 与 profile（desktop/web/headless/tui）
node install.mjs --profile web --link              # 指定 profile，做软链接（改源码即生效）
node install.mjs --data D:/ops-data --dry-run      # 自定义数据目录，只看计划不落盘
node install.mjs --uninstall                       # 卸载（保留数据目录）
```

它只做四件事，且都会先备份：拷包到 `<dshHome>/plugins/dsh-artex-ops`、在 profile 的 `node_modules` 里放置副本/软链、改 `package.json`（dependency + `dsh.profile.bundles`）、在 `cordis.patch.yml` 写一个带 `>>> dsh-artex-ops managed block <<<` 标记的 insert 块（重跑幂等，不会出现两份 insert）。技能 `artex-ops` 同步到 `<dshHome>/skills`。

> 插件代码改动需要宿主重启才生效（ESM 模块缓存）；只改配置/patch 由 `dsh-hmr` 热重组。首次安装时若宿主已在运行，一次重启即可。

## 31 个工具

**循环骨架（ARTEX 本体）**

| 工具 | 作用 | 硬约束 |
|---|---|---|
| `pt_next` | 本轮该干什么：decision + 具体动作（带工具名与参数） | 由状态机算，不靠模型自觉 |
| `pt_mission` | start/state/prove/report/stop：目标、范围、约束、达成依据、报告 | `prove` 需证据，且有未收口意图会被拒 |
| `pt_intent` | add/claim/done/list：意图队列，一次一条 | `claim` 已有 running 时返回同一条；`done` 统计真实写回量，0 写回被点名 |
| `pt_asset` | add/list/mark：资产真值库（7 类节点 + 属性 + 已测标记） | 覆盖度进 `pt_next` 判定 |
| `pt_finding` | add/list/state：**已确认**漏洞（severity + evidence） | 无证据拒收；可疑一律走候选队列 |
| `pt_trace` | add/search/get/list：worker 间的**过程级**交换（试了什么、回了什么，含死路与报错） | `search` 必填 `q`；`excludeIntent` 排除自己那条；写回带 `worker` 自动留 step |
| `pt_worker` | brief（生成可投给 subagent 的作业说明）/ status（谁领了哪条、几步、静默多久）/ reap（僵尸 worker 的意图放回 frontier） | 子 agent 即 worker；reap 只动 `running` |
| `pt_graph` | nodes/coverage/edges/anchors/around：双图查询——资产包含边、探索血缘、锚点、覆盖度（分母=授权范围） | 只读；`around` 需 assetId 或 node |
| `pt_hint` | add/list/address：**用户原话**即 hint 节点（不进 frontier，进 `pt_next`；文本提到的资产自动挂锚点） | 派意图时 `hintIds` 才算出它被接手 |
| `pt_goal` | add/list/prove：把目标拆成多个可独立验收的子目标，逐个 prove | 未全部达成时 `pt_mission prove` 被拒（单条 derived 目标可用 mission 证据结清） |
| `pt_coverage` | taxonomy/matrix/next/stats/mark：**资产 × 漏洞类型**矩阵（10 类目 / 64 类型），每格可 tested/na/testing | 有未覆盖格子时 `pt_next` 不许收敛；`na` 必须写理由 |

**攻击链 / 事实**

| 工具 | 作用 | 硬约束 |
|---|---|---|
| `pt_chain_plan` | 建/改攻击链（≤24 步，每步 pre/post 断言） | 同名步骤重规划保留已完成状态 |
| `pt_chain_advance` | 推进下一步并校验 post | 断言不成立返回 `missing` 且不推进；`force` 只记 `unverified` |
| `pt_fact_add` / `pt_fact_list` | 事实板（label + evidence + observed/inferred） | 同 label 合并 |
| `pt_evidence_save` | 证据落盘 + sha256 | 正文非空 |

**带外 / 身份 / 防护 / 候选**

| 工具 | 作用 | 硬约束 |
|---|---|---|
| `pt_oob_new` / `pt_oob_poll` / `pt_oob_payload` | 探测点、回连、8 族即用 payload | 回连自动归属；未监听协议在 note 标明 |
| `pt_cred` | add/list/show：口令/cookie/JWT/sshkey/hash/token | 列表只回掩码，明文仅 `show` |
| `pt_defense` | note/list/matrix：WAF 画像 + 6 族变体（按 WAF 排序） | 同 payload 别重发 |
| `pt_candidate` | add/list/verdict：候选漏洞队列 | `confirmed` 需 evidence 或已回连 `oobId` |

链断言语法：`fact:<label>`、`oob:<id|token>`、`cred:<host>`、`defense:<host>`、`candidate:<id>:confirmed`，前缀 `!` 表示要求不存在。

## 与 ARTEX 的对应关系（架构映射）

| ARTEX（Go 版） | 这里（插件/CLI/MCP） | 落地方式 |
|---|---|---|
| `explorations` + `exploration_nodes/edges` | `mission` + `intents` + `chains` | 一次 mission 一条推进线；intent 是 frontier；chain 是串行依赖 |
| `assets`（全局共享真值） | `assets` | 7 类节点 + `props` + `tested`；覆盖度进 `pt_next` |
| `planner`（事件驱动、共享 todolist） | `pt_next` + chain `pre/post` 断言 | 决策由纯函数算（含硬底线）；链进度由断言求值，不靠模型自觉 |
| `worker` 领一条意图、写回即停 | `pt_intent claim --worker wN` / `done` | 一人一条 running；`done` 结算写回量 |
| `activity`（过程库，每步一条） | `activity` + `pt_trace` | 每步带 `worker/intentId/seq/kind/summary/detail` |
| `search_all_worker_traces(q)` | `pt_trace search q --exclude-intent <自己>` | 关键字搜 summary+detail，命中带 intentId，自动排除自己 |
| `list_worker_traces` / `get_worker_trace(intent_id, step_ids)` | `pt_trace list` / `pt_trace get` | 先看谁跑过，再取某条意图的步骤全文 |
| `WriteCounts`（facts/assets/findings 分计） | `intent.writes` | 按 activity 归属统计，多 worker 不串账 |
| `prove_goal` 逐个达成 → 任务收口 | `pt_mission prove` | 需证据；有未收口 intent 会被拒 |
| `findings` + 流量证据 | `pt_finding` + `pt_candidate` + `pt_evidence_save` | 候选/确认分离；确认需真实证据或已回连 OOB；证据落盘带 sha256 |
| `exploration_edges`（spawns/derived_from/yields/proves） | `edges[]` | 写回时自动连：`intent —yields→ fact`、`intent —proves→ finding`；资产侧 `asset —contains→ asset` |
| `exploration_anchors(node_id, asset_id)` | `anchors[]` | 事实按 host → 最具体资产（精确>后缀>包含）；漏洞按 assetId；于是"方向↔资产"双向可查 |
| 覆盖度（范围内资产 + 已测高亮） | `pt_graph action=coverage` | 分母=授权范围内资产；已测=标记过 **或** 被事实/漏洞锚定过 |

### 双图与锚点：怎么落地

```
资产图（全局真值）                            探索图（本任务推进）
root_domain demo.test                       intent-4 ──yields──▶ fact-8
   └─contains─ subdomain api.demo.test      intent-4 ──proves──▶ finding-16
        └─contains─ endpoint /api/v1/users
                    ▲                              │
                    └────── anchors ───────────────┘
                    finding:16 → asset(endpoint)   fact:8 → asset(subdomain)
```

- **父子由程序算**：`pt_asset add` 只交 `type/name/host`，`inferParentId()` 按"子域挂根域、服务/端点挂同 host 的 app/host"补 `parentId` 并连 `contains` 边；显式 `parentId` 优先。
- **锚点自动挂**：`pt_fact_add` 用 `host` 反查资产（**精确 > 后缀 > 包含**，避免 `api.demo.test` 被父域 `demo.test` 抢走），`pt_finding` 用 `assetId`。锚点即"这条结论落在哪台资产上"。
- **双向可查**：`pt_graph action=around assetId=<端点>` 看它被哪些节点锚过、父是谁、子是谁；`around node=intent:4` 看它产出了什么、证出了什么。
- **覆盖度因此有了分母**：`coverage.inScope` 只算授权范围内的资产，锚定过的资产视为已测——这就是"范围内资产 + 已测高亮"的可计算版本，`pt_next` 的 `plan` 分支用的就是它。

### 多 worker 的过程级交换，具体怎么实现

1. **归属**：每条 step 写 `worker` + `intentId` + `seq`（该 worker 在该意图内的第几步）。没有归属的过程等于噪音，因此只记带 `worker` 的。
2. **写回自动留痕**：`pt_fact_add` / `pt_asset add` / `pt_finding add` / `pt_cred add` / `pt_candidate add|verdict` / `pt_chain_advance` 只要带 `worker`，就自动落一条 step（kind 分别为 `fact/asset/finding/bypass/note/dead-end`）；`intentId` 省略时取该 worker 当前 running 的意图。
3. **过程 ≠ 事实**：事实是结论（进断言、进报告）；过程是"试了什么、回了什么"，包含报错与死路。原始报错用 `pt_trace add kind=error detail="<栈/响应>"` 记，别硬塞进 fact。
4. **检索排除自己**：`pt_trace search q=<关键字> excludeIntent=<自己手上的 intent>`——不排除的话搜到的全是自己刚写的。
5. **采信边界**：别人的 step 只作线索，要自己触发一次才写 `observed` 事实，否则会出现"二手证据"污染结论。
6. **写回量按归属**：`pt_intent done` 优先用 activity 归属算 `writes`，多 worker 并行时不会把别人的写回算到自己头上；没有 activity 的旧数据回落到 baseline 差值。

## 对话式测试长什么样

```
你：用 ARTEX 方法测 http://demo.test，目标是拿到管理员权限或证明拿不到
我：pt_mission start(goal, scope, constraints)
    pt_next → decision=plan（3 个未测资产）
    pt_intent add [测 /api 鉴权, 测 /upload 校验]
    pt_intent claim → intent-5
    bash: curl -s http://demo.test/api/v1/users        ← 真实探测
    pt_fact_add(observed) + pt_asset mark(tested)
    pt_intent done → writes {facts:1}
    pt_intent claim → intent-6
    bash: 上传探针 + 访问回读                          ← 真实探测
    pt_candidate add(上传→RCE) → 回读未执行 → verdict=refuted
    pt_intent done → writes {facts:2}
    pt_finding add(未鉴权泄露, high, evidence) + pt_evidence_save
    pt_next → decision=converge → pt_mission prove + report
```

`decision=converge` 只在「没有 ready 步骤 / 没有待执行意图 / 没有未测资产 / 没有待定候选」时出现——这是 `pt_next` 给的分岔口，不是模型「觉得差不多了」。

### 本机实测（fixture，非真实目标）

`test/fixture-server.mjs` 起一个本地演示靶（`/api/v1/users` 故意无鉴权、`/upload` 接受任意扩展名但 `/u/*.php` 不解析），完整跑一遍闭环：

```bash
node test/fixture-server.mjs 18099 &
CLI="node bin/artex-ops.mjs"; D="--data $TEMP/artex-live-demo"
$CLI mission start $D --goal "拿到 http://127.0.0.1:18099 的管理员权限，或证明不可得" --scope http://127.0.0.1:18099
$CLI asset add $D --assets '[{"type":"app","name":"http://127.0.0.1:18099"},{"type":"endpoint","name":"/api/v1/users"},{"type":"endpoint","name":"/upload"}]'
$CLI next $D                 # decision=plan
$CLI intent add $D --summary "测 /api/v1/users 的鉴权" --summary "测 /upload 的校验"
$CLI intent claim $D         # → intent-5
curl -s http://127.0.0.1:18099/api/v1/users
$CLI fact $D --label demo-users-api-no-auth --summary "..." --evidence "curl ... -> 200 [...]" --confidence observed
$CLI intent done $D --id intent-5 --state done --output "确认未鉴权"
...
$CLI report $D               # Markdown：漏洞/覆盖/证据索引/达成依据
```

实测结果：`覆盖 3/3`、`intent done 2/0 blocked`、`finding high ×1`（未鉴权泄露 admin 用户）、`candidate refuted ×1`（上传可写但不解析，**没有**被报成 RCE）、证据 sha256 `53ddaf390e9f174d…`。`pt_next` 在「app 资产未测」时坚持 `plan`，补测后才放行 `converge`。

## 配置

`cordis.patch.yml` 里 `config`（或 CLI `--data`、MCP 环境变量）：

| 字段 | 默认 | 说明 |
|---|---|---|
| `enabled` | `true` | 关掉后不注册工具 |
| `dataDir` | `$ARTEX_OPS_HOME` → `$DSH_HOME/artex-ops` → `~/.dsh/artex-ops` | 状态根目录 |
| `debug` | `false` | 宿主侧诊断日志 |
| `oob.port` | `18080` | HTTP 监听；被占用自动退临时端口 |
| `oob.bindHost` | `127.0.0.1` | 远程目标回连需 `0.0.0.0` |
| `oob.publicHost` | 绑定地址（0.0.0.0 时取首个非内网 IP） | 写进 payload 的 host |
| `oob.publicPort` | 实际端口 | NAT/端口映射后的对外端口 |
| `oob.dnsDomain` | 空 | 有通配域名时用 `<token>.<domain>` |
| `oob.dns.enabled` / `port` | `false` / `53` | DNS 应答器（需权限） |

MCP 侧对应环境变量：`ARTEX_OPS_HOME`、`ARTEX_OPS_OOB_PORT`、`ARTEX_OPS_OOB_HOST`、`ARTEX_OPS_OOB_PUBLIC_HOST`。

**远程目标最容易踩的坑**：默认只绑 `127.0.0.1`。没配 `bindHost/publicHost` 时，目标回连不到你，盲漏洞会被误判成"不存在"。

## 每次测试的工作目录

每个 mission 有自己的目录，互不覆盖：

```
<dataDir>/missions/<missionId>/
├── work/                  # 脚本、payload、抓包等中间产物（agent 写这里）
├── evidence/              # pt_evidence_save 落盘（sha256 记在 state.json 索引里）
├── report.md              # pt_mission report / prove 生成
└── manifest.json          # 任务快照：目标/范围/漏洞/覆盖/证据清单/链
```

相关动作：

```bash
pt_mission action=workspace    # 看路径 + work/、evidence/ 里的文件
pt_mission action=report       # 生成 report.md 并写 manifest.json
pt_mission action=prove        # 收尾时再写一次，回传 artifacts 路径
```

`pt_state` 与 `pt_mission action=state` 都会带上 `workspace` 字段。多个测试互不污染，整包可直接交给客户复现或归档。
## 数据布局

```
<dataDir>/
├── state.json                 # mission/intents/assets/chains/facts/oobs/creds/defense/candidates/findings/evidence 索引（原子写）
├── secrets/<cred-id>.secret   # 凭据明文
├── oob/hits.ndjson            # 每次回连的完整记录（协议/路径/来源/头/体）
└── evidence/<ts>-<slug>.txt   # 证据原文（索引里带 sha256）
```

`state.json` 损坏时改名为 `.corrupt-<ts>` 后重建，不会静默丢库。

## 主动漏洞探针：`pt_probe`（确定性 oracle 引擎）

不是"让模型猜 payload"，而是把常见的可判定漏洞做成**基线对比 + 判据**，一次调用自动发完并把结果写回状态：

```bash
pt_probe action=classes                     # 13 类可测：sqli / xss-reflected / ssti / cmdi / ssrf / xxe /
                                            # path-traversal / lfi / open-redirect / cors-misconfig /
                                            # security-headers / cookie-flags / verbose-error
pt_probe action=run classId=sqli url="http://target/api/search" param=q
pt_probe action=run classId=ssrf url="http://target/api/fetch" param=url oob=true
pt_probe action=run classId=cmdi url="http://target/api/ping" param=host     # 时间 / 带外 双 oracle
pt_probe action=retest id=prb-12             # 复测：still / fixed
```

判定逻辑（保守，宁可漏报也不造假）：

| 类别 | oracle | 判据 |
|---|---|---|
| sqli | 报错 / 布尔对 / 延时 | SQL 错误签名；true/false 两响应对基线归一化比对；≥2.2s 延时且基线 <1.2s |
| xss-reflected | reflect | payload 未编码地出现在 HTML 响应里 |
| ssti | math | 随机 a×b 的计算结果出现在响应中（基线里没有） |
| cmdi | 延时 / OOB | sleep 延时或带外回连（`oobId` 绑定到候选） |
| ssrf / xxe | OOB | 带外探测点收到回连 |
| path-traversal / lfi | file-read | 响应命中 `/etc/passwd` / `win.ini` 签名 |
| open-redirect | redirect | 3xx Location 指向外域 |
| cors-misconfig | cors | 任意 `Origin: https://evil.example` 被回显进 ACAO |
| security-headers / cookie-flags / verbose-error | passive | 缺失头 / Cookie 无 HttpOnly·Secure·SameSite / 栈信息泄露 |

命中自动完成：`evidence_save` → `pt_candidate` 置 **confirmed**（带 payload+请求+响应证据段，OOB 命中带 `oobId`）→ `pt_fact_add` 记为 observed → 对应「资产 × 类型」格子标 `tested`。未命中也会把格子标 `tested`（note 写明 payload 数与 "no hit"）。

支持三种注入位置：`param`（query）、`param`（body，JSON/表单，支持 `a.b` 路径）或 url/body 中 `{{INJ}}` 标记；`retest` 用原记录重放，不重复造候选。
## 高级利用：认证差分 / 网关绕过 / 录制代理

### 1) `pt_authz` —— 同一请求，多身份重放

```bash
pt_authz action=run classId=idor-bola url="http://target/api/orders?id={{ID}}" ids=[1,2] \
  identities=[{name:owner,headers:{Authorization:"Bearer <owner>"}},{name:other,headers:{Authorization:"Bearer <other>"}}]
pt_authz action=run url="http://target/api/admin/users" classId=bfla identities=[admin,user]
pt_authz action=run url="…/orders?id=1" credIds=[cred-5] identities=[{name:other,headers:{…}}]
```

判据：owner（identities[0]）2xx，其他身份也 2xx 且响应相似（数字归一 + 词集合 Jaccard ≥0.6）→ 命中；`credIds` 会把 `cookie/session/token/jwt` 凭据自动拼成 `Cookie`/`Authorization: Bearer` 头。命中自动：候选 confirmed + 事实 + 矩阵格子 tested + 证据文件。

### 2) `pt_bypass` —— 403/401/405/429 的网关与状态码绕过

```bash
pt_bypass action=run url="http://target/admin"
pt_bypass action=run url="http://target/admin" groups=[path,header]
```

| 组 | 变体示例 |
|---|---|
| path | `/admin/`、`//admin`、`/./admin`、`/admin/.`、`/%2e/admin`、`/admin;`、`/admin;.json`、`/admin.json`、`/ADMIN`、`/admin%20`、`/admin%2f`、`/admin/..;/admin`、`\\admin` |
| header | `X-Forwarded-For: 127.0.0.1`、`X-Real-IP`、`X-Originating-IP`、`X-Client-IP`、`X-Remote-Addr`、`X-Custom-IP-Authorization`、`X-Forwarded-Host: localhost`、`X-Host`、`X-Forwarded-Proto: https`、`Forwarded: …`、`Referer` |
| override | 请求 `/` 并带 `X-Original-URL` / `X-Rewrite-URL` / `X-Original-URI` / `X-Forwarded-Prefix` |
| method | GET/POST/PUT/PATCH/DELETE/HEAD/OPTIONS 轮换、`X-HTTP-Method-Override`、`X-Method-Override` |

路径变体用 `node:http` 的原始 `path` 发出（不经 URL 规范化）；命中判据：拦截码变 2xx/3xx，或同码但响应体差异大（sim<0.4 且更大）。命中 → confirmed 候选 + 事实 + 格子 tested（path→forced-browsing，header→auth-bypass，method/override→method-tampering）。

### 3) `pt_probe` 的 WAF 自适应绕过

`pt_probe run` 首轮若收到 403/406/429/503 或 WAF 拦截页（Cloudflare / ModSecurity / 安全狗 / Access Denied…），自动用**全字符百分号编码、双重编码 + `bypassVariants`（case/comment/hex/tab…）** 重发同一 oracle；命中标签形如 `error-single-quote~double-percent-encode`，同时更新目标防护画像（`pt_defense`）的 waf/签名/有效绕过。可用 `bypass=false` 关闭。

### 4) `pt_record` —— 录制代理 + DSH 浏览器流量

```bash
pt_record action=start port=18090 upstream=http://127.0.0.1:18200   # reverse 模式；不给 upstream 则是 forward 代理
curl -x http://127.0.0.1:18090 http://target/…                     # forward 代理模式
pt_record action=list
pt_record action=ingest entries=[…]   # DSH 浏览器 browser_network_request 的输出直接喂进来
pt_record action=import               # → 资产 + Cookie/Authorization 存凭据
pt_record action=har                  # → <dataDir>/traffic.har
pt_record action=stop
```

- 录制文件：`<dataDir>/traffic.ndjson`（不提交，body ≤64KB）；
- **HTTPS**：forward 代理只记 CONNECT 隧道（无自签 CA，不解密）；TLS 内容走 **DSH 浏览器 `browser_network_request` → ingest** 或浏览器导出 HAR → `pt_recon action=import`；
- `pt_recon action=import` 的 HAR 导入现在会把 `Cookie` / `Authorization: Bearer|Basic` / `x-api-key` 自动存进凭据库（`saveAuth` 默认 true），可直接用于 `pt_authz` 的 `credIds`。

## 业务逻辑洞：不变量驱动（而不是 payload 驱动）

注入类靠"发个畸形输入看反应"，逻辑洞靠"这条业务规则能不能被违反"。所以这一层是**清单 + 建模 + 变异**：

```bash
pt_biz action=playbook                    # 4 个行业：ecommerce / saas / finance / community
pt_biz action=playbook domain=ecommerce   # 每条 = 不变量 + 验证配方 + 判定信号
pt_biz action=model domain=ecommerce actors=[user,admin] entities=[order,coupon] notes="满199减50，券不可叠加"
pt_biz action=invariant items=[...]       # 把适用条目抄进本任务（可只挑 2 条）
pt_biz action=mutate method=POST url=/api/price body={"price":199,"quantity":1}
pt_biz action=test id=inv-4 state=violated evidence="POST price=0.01 → charged=0.01"
```

- **`violated` 必须带证据**（命令 + 关键回显），否则只能记 `inconclusive`——逻辑洞同样不许拍脑袋；
- 结论落库后会**自动把对应矩阵格子标 tested**（`price-tamper`/`race-condition`/`workflow-bypass`/`tenant-isolation`/`bfla`…）；
- `pt_next` 会把"未验证的不变量"推到决策里：想收敛就必须先给它们定论；
- `mutate` 生成 21 类变体：金额 0/负数/极小/极大/浮点噪声/字符串/科学计数、数量、重复参数、数组化、换方法、并发重放、状态后重放。

行业清单是**起点**：真正值钱的规则在目标自己的定价页、会员条款、结算流程里——把它们抄进 `notes`/`invariant` 才是把"业务知识"灌进来的正确方式。
## 资产发现：三种输入

```bash
# 1) 静态：页面 + 同源 bundle + 动态 chunk + sourcemap 源码
pt_recon action=save url=https://target/            # depth 默认 2，sourcemaps 默认 true
pt_recon action=scan  url=https://target/ depth=3   # 只看结果不落库

# 2) 运行时：浏览器 DevTools → Network → 右键 Save all as HAR
pt_recon action=import file=./target.har

# 3) 外部工具结果：ffuf / subfinder 输出逐条登记
pt_asset action=add assets=[{"type":"endpoint","name":"/api/v2/x","host":"target"}]
```

| 能力 | 说明 |
|---|---|
| 动态 chunk | 跟 `import('...')` 与 `*.js` 字面量，广度优先、按 `depth` 限层，脚本上限 `maxScripts`（默认 40） |
| sourcemap | 命中 `//# sourceMappingURL=` 就下载 `.map`，把 `sourcesContent` 当源码再跑一遍提取器（有 sourcemap 的站等于白送路由表） |
| HAR | 一条命令把登录后的全量请求转成资产：path 去重、method 归并、query 与 **JSON/form body 字段都变参数**、`Authorization/x-api-key/cookie` 记为线索、4xx/5xx 记 hint |
| 幂等 | 同一 URL 重复采集是 merge，不重复登记；recon 类目自动置 tested |

**限制**（写清楚免得误判）：不执行 JS（运行时必须靠浏览器/HAR）；只抓同源；GraphQL operation 名、WebSocket 帧、表单字段（`<input name>`）尚未抽取。
## 扫描器桥接（nuclei → 类型矩阵）

```bash
nuclei -u https://target -json -o nuclei.jsonl      # 用你熟悉的模板集
pt_nuclei action=map    file=nuclei.jsonl          # 先看映射：哪些模板能归到 64 类
pt_nuclei action=ingest file=nuclei.jsonl          # 落库：命中格子标 tested + 生成 candidate
```

- **映射依据**：`info.tags` 优先（sqli/xss/ssrf/xxe/ssti/lfi/cve…），其次模板 id/名称关键词；
- **CVE 类**没有稳定的类型归属 → 只生成 candidate，不污染矩阵；
- **幂等**：同一 (host, template) 不会重复生成候选，已 tested 的格子不重复计；
- 命中的格子 note 里会写 `nuclei <template-id> (<severity>) @ <matched-at>`，报告可直接引用；
- candidate 仍需独立复验才升 finding（`pt_candidate verdict=confirmed` 要证据）；
- **聚合**：同一 `(host, CVE)` 或 `(host, template)` 只留一条候选，标题带 `(+N 处)`，避免全量模板库把候选队列淹没；
- 全量跑完想清场：`pt_mission action=clean`（默认清 `work/`，`includeEvidence: true` 连证据一起清并同步索引）。

## 本地靶场演练（5 分钟）

仓库自带一个刻意留洞的靶场（无外部依赖，只监听回环）：

```bash
node test/lab-server.mjs 18200 18201     # 主站 + 仅回环可达的「内网元数据」服务
```

然后在对话里（或 CLI/MCP）走一遍：

```bash
pt_mission start goal="拿到管理员面并留证" scope=["http://127.0.0.1:18200","http://127.0.0.1:18201"]
pt_recon action=save url=http://127.0.0.1:18200/     # 15 个隐藏接口 + 6 参数 + 4 功能点
pt_phase set phase=sweep
pt_coverage action=next cat=injection limit=20       # 按类目横扫…
pt_oob_new kind=http note="命令注入带外确认"
pt_phase set phase=deepdive
pt_chain_plan title="上传→RCE→凭据→管理面" steps=[…]
pt_mission prove evidence="…" && pt_mission report
```

靶场内置：默认弱口令、cookie 越权、未授权 IDOR、SQLi（错误回显+布尔）、命令注入（可 OAST）、SSRF→内网元数据、路径穿越、任意上传 + eval RCE、SSTI、价格篡改、反射 XSS、缺安全头。**它只用于本机验证，不要改配置暴露到公网。**
`node scripts/doctor.mjs` 可一次看清：实现子进程数（**应为 1**）、数据目录、mission 数、state 概要、pre-commit 是否启用。

## 自测

```bash
node test/selftest.mjs        # 132 项：schema 校验、真实回连、链断言拒绝、意图生命周期、prove 门槛、CLI、MCP 握手、多 worker 过程交换、阶段机
node test/install-check.mjs   # 安装位：patch/manifest/解析/apply 25 工具 + CLI 从安装目录可执行
node test/hot-reload.mjs      # 宿主外壳：catalog 注册、调用往返、lib 改动后重启子进程并重注册
node test/hot-reload-stability.mjs  # 连续改动 lib/：始终只剩 1 个实现子进程、卸载后无孤儿
```

## 边界

- **会出站的是** `pt_recon`（页面 + 同源脚本 + sourcemap）、`pt_probe`（你给的 URL 与注入口）、`pt_authz`（多身份重放）、`pt_bypass`（变体重放）、`pt_record`（反代/导入）；其余工具零出站。
- 回连监听默认只绑 `127.0.0.1`；公网可达性、域名解析、端口映射由使用者自行配置。
- 插件不做提权/横向的实际动作，只提供状态机、payload 构造、证据链与覆盖核算。
- 使用范围、授权与合规由使用者负责。

## 下一步

| 项 | 做法 |
|---|---|
| 后渗透主机层 | `hosts` 表 + `pt_host`（注册/路由/pivot 拓扑），命令仍走宿主 shell |
| 手法记忆 | `tactics`（fingerprint → 链模板），`pt_chain_plan` 可引用模板，全链 satisfied 时沉淀 |
| 扫描器桥接 | nuclei `-json` 输出批量灌 `pt_candidate`，再由 agent 逐条真触发 |

## 提交纪律（敏感信息）

仓库**只放代码**。以下内容永远不进 git：

```
state.json / state.json.*      # 任务状态（含资产、意图、凭据索引）
secrets/  evidence/  oob/      # 凭据明文、证据、回连日志
missions/                      # 每个任务的工作目录
.env / *.pem / *.key           # 任何凭据文件
*nuclei*.jsonl / *.har         # 扫描原始输出（可能含目标信息）
```

防线：

- `.gitignore` 已覆盖上面全部路径；
- **pre-commit 钩子**（`.githooks/pre-commit`，已 `git config core.hooksPath .githooks`）会扫暂存文件：GitHub/AWS/Slack/OpenAI token、私钥块、`Authorization: Bearer`、字面量口令、`Set-Cookie`、本地状态路径；命中即阻止提交并打印掩码片段；
- 手动跑：`npm run check:secrets`；`npm install` 时会通过 `prepare` 自动设置 `core.hooksPath`，新克隆的仓库同样生效；
- 测试夹具里的假值请用 `lab` / `fake` / `example` 之类字样（扫描器会放行），或在文件头加 `secret-scan: allow-file`。

**万一已经提交了**：先把该凭据**吊销/轮换**（git 历史里的 token 等于已泄露），再用 `git filter-repo` 重写历史并强推；不要只删文件了事——对象库里还留着。
## 许可

本项目代码以 **MIT** 发布，见 [LICENSE](LICENSE)。

架构参考了 **ARTEX**（AGPL-3.0）、**ARTEX-God**（AGPL-3.0）、**Cairn**（AGPL-3.0）与 **norma SDK**（Apache-2.0）的公开设计；**代码为本仓库独立实现（JavaScript/Node），未复制其源码**，各自许可仅约束其自身代码。若你要基于上述项目二次开发，请遵守对应许可（AGPL-3.0 要求衍生作品同样开源、网络服务须提供源码）。详见 [参考项目与出处](#6-参考项目与出处及其各自许可)。

---

# 免责声明与使用条款

> 本节是作者对使用者的**使用约定**，与 MIT 许可证并行：许可证授予你代码权利，本节界定**预期用途与责任边界**。

## 1. 允许使用范围（仅限授权）

本工具**仅**可用于下列场景，且必须事先取得**书面授权**或属于你**自有资产**：

- ✅ 已签署授权书的渗透测试 / 红队演练（授权书写明目标、时间窗、禁止操作）；
- ✅ CTF、靶场、漏洞复现环境、你本机搭建的测试服务；
- ✅ 安全产品、检测规则、Agent 编排方案的研发与自测；
- ✅ 阅读、学习、研究本项目源码（个人学习、学术研究、代码审阅）。

## 1.1 禁止事项

- ❌ 对**未授权**系统进行扫描、探测、利用或数据获取（无论是否"只是看看"）；
- ❌ 对关键信息基础设施、医疗 / 交通 / 能源 / 工控等可能危及人身安全的系统做任何测试；
- ❌ 数据窃取、勒索、破坏、拒绝服务、植入持久化等任何破坏性活动；
- ❌ 伪造授权、绕过客户约定的范围或时间窗、把测试成果用于敲诈或交易；
- ❌ 任何违反所在国家/地区法律法规的用途。

> 技术上可行 ≠ 允许执行。范围之外的任何测试，即使工具支持，也不得进行。

## 2. 工具会做什么（请事先知情）

- `pt_recon` **会向目标发起 HTTP 请求**（页面 + 同源 JS），并在本地保存抓到的内容片段；
- `pt_oob_*` 会在本机**开启回调监听**（默认 `127.0.0.1`），用于确认盲漏洞；若你把它暴露到公网，回调可能被任何来源访问；
- 工具会**在本地明文保存**凭据（`secrets/`）与证据（`evidence/`），请自行做好磁盘加密与访问控制；
- 工具会**驱动你本机的 shell**（经宿主 bash/pwsh 工具）执行你或模型生成的命令。**命令的后果由执行者承担。**

## 3. 无担保

本工具按 **"AS IS"** 提供，不附带任何明示或默示担保，包括但不限于适销性、特定用途适用性与不侵权担保。作者不保证工具无缺陷、不保证检测结果准确、不保证对任何特定目标有效。

## 4. 责任限制

在适用法律允许的最大范围内，**作者与贡献者不对任何直接、间接、偶然、特殊、惩罚性或后果性损害承担责任**，包括但不限于：数据丢失或泄露、业务中断、系统损坏、法律责任、第三方索赔、名誉或经济损失——无论其如何产生、基于何种责任理论，即使已被告知可能发生此类损害。

**你使用本工具即表示你已理解并接受：一切使用后果由你自行承担。**

## 5. 合规提示

使用者须自行遵守所在国家/地区关于网络安全、数据保护、隐私与计算机犯罪的全部法律法规（例如中国大陆的《网络安全法》《数据安全法》《个人信息保护法》《刑法》第 285/286 条等），以及目标所在司法辖区的法律。**授权范围之外的任何测试，即使技术上可行，也不得进行。**

## 6. 参考项目与出处（及其各自许可）

本项目的**架构与工程取舍**参考了下列公开项目，但**代码为本仓库独立实现（JavaScript / Node ESM），未复制其源码**：

| 项目 | 链接 | 许可 | 参考了什么 |
|---|---|---|---|
| **ARTEX** | `Autumn-27/ARTEX`（原仓库当前不可公开访问；其 README 记载为 AGPL-3.0） | **AGPL-3.0** | 核心范式：planner 出意图 / worker 领一条、双图（资产图 + 探索图）与锚点、activity 过程级交换、planner 共享 todolist 稳定串行链 |
| **ARTEX-God** | https://github.com/Xiao1an/ARTEX-God | **AGPL-3.0** | 二开增强思路（资产合集 / FOFA 同步、IoT 与 SATCOM 技能、拦截规则收紧），也是本项目对照实现的目标 |
| **Cairn** | https://github.com/oritera/Cairn | **AGPL-3.0** | 任务编排与工具层抽象的思路 |
| **norma SDK** | https://github.com/Autumn-27/norma | **Apache-2.0** | `agentcore / tool / permission / harness / memory / transcript` 的分层概念（本插件**不依赖**该 SDK，只用其分层思想） |

说明：

- 上述项目的许可**仅约束其自身代码**。本仓库不包含它们的源码、不链接其二进制，因此本仓库自身以 **MIT** 发布（见 [LICENSE](LICENSE)）。
- 若你打算基于上述项目的代码做二次开发/分发，请遵守对应许可。**AGPL-3.0 的关键义务**：衍生作品须同样以 AGPL-3.0 开源；若以网络服务形式提供，须向使用者公开对应完整源码。
- 上游 ARTEX 的条款比本项目更严格（其 README 明确"不得用于任何线上系统或网站"）。本项目**不沿用**该条款，而采用上文「仅限授权范围内使用」的框架；若你希望与上游保持完全一致的许可与条款，把根目录 `LICENSE` 替换为 AGPL-3.0 全文、并把本节与第 1 节一并调整即可。
- 若你是上述项目的作者并认为本项目的署名/引用方式需要调整，请开 issue，会立即处理。

## 7. 报告问题

若你发现本工具存在可能被滥用的缺陷、或希望收窄某项能力（如默认关闭出站、强制审批），请开 issue，作者会优先处理。
