# dsh-artex-ops

> **给 DeepSeekRuntime（DSH）用的对话式渗透测试编排插件。**
> 把「AI 随便试试」变成「按阶段推进、有证据才下结论、每个漏洞类型都不漏」的工程化流程。

> ⚠️ **仅限授权使用 / Authorized use only**
> 本工具面向**已获得书面授权的渗透测试、红队演练、CTF 与自有靶场**。请勿用于任何未授权的系统。
> 使用者须自行确认授权范围与当地法律，并承担全部使用后果；作者不提供任何担保。详见文末[免责声明](#免责声明与使用条款)。

## 它是什么

一个轻量状态层 + 一组工具（`pt_*`），让 AI 在对话里按 ARTEX 式闭环工作：

**规划（`pt_next` 算出下一步）→ 执行（`pt_probe`/`pt_recon`/bash/浏览器）→ 写回（资产/事实/候选/证据）→ 再规划**，直到目标被证明或明确无法推进。

| 核心机制 | 做什么 | 解决什么问题 |
|---|---|---|
| **mission + 阶段机** | `recon → sweep → deepdive → report`，非法跳转被拒 | 防止"面没摸清就开始乱试" |
| **意图队列 + 多 worker** | `pt_intent claim/done` 一次一条；子 agent 就是 worker | 长任务可续跑、可并行、不重复劳动 |
| **证据门** | finding 必须带请求/响应；盲漏洞必须带外回连（`pt_oob_*`） | 杜绝"模型说它存在" |
| **覆盖矩阵** | 64 类漏洞 × 每个资产，未定论的格子会卡住收敛 | 防止只打一类就收工 |
| **主动探针 `pt_probe`** | 13 类确定性 oracle（SQL 报错/布尔/延时、反射 XSS、SSTI、命令注入、SSRF/XXE、路径穿越、开放重定向、CORS…），命中自动落证据+候选+格子；支持 WAF 自适应变体与 retest | 把"判洞"从猜变成测量 |
| **认证差分 `pt_authz`** | 同一请求多身份重放，比对状态码与响应相似度 | IDOR / BFLA / 租户隔离 |
| **绕过 `pt_bypass`** | 27 类路径/请求头/方法/覆盖头变体 | 401/403/405/429 的网关与状态码绕过 |
| **资产发现 `pt_recon`** | 页面 + 同源 JS + 递归动态 chunk + sourcemap 源码 + HAR 导入 | 找出 SPA 里藏起来的接口/参数/功能点 |
| **业务逻辑 `pt_biz`** | 行业不变量清单 + 业务模型 + 请求变异器 | 需要业务知识才能想到的深层逻辑洞 |
| **知识沉淀** | 双图（资产图 + 探索图）、锚点、过程级 `pt_trace`、凭据库、防护画像、hint | 跨会话不丢上下文、worker 间可交换线索 |

一句话：**它不靠灵感挖洞，靠"不漏面 + 不留假证 + 不半途而废"挖洞。**

## 安装

需要 **Node 20+** 与已安装的 DSH（DeepSeekRuntime）。

```bash
git clone https://github.com/joker553/dsh-artex-ops.git
cd dsh-artex-ops
node install.mjs        # 自动探测 DSH home/profile，装包 + 挂 bundles + 写 patch + 装技能
```

装完**重启一次 DSH**。之后修改 `lib/**` 会由宿主外壳自动热重载，无需重启（改 `index.js` 除外）。

## 三种用法（同一引擎、同一份状态）

| 形态 | 入口 | 场景 |
|---|---|---|
| **对话**（推荐） | DSH 里直接调 `pt_*` 工具 | 日常测试、AI 自主推进 |
| **CLI** | `node bin/artex-ops.mjs <命令>` | 终端调试、CI、宿主不在时 |
| **MCP server** | `node bin/artex-ops-mcp.mjs`（stdio） | 接入其它支持 MCP 的 agent |

## 30 秒上手（在对话里）

```text
pt_mission action=start goal="拿到管理员权限并留证" scope=["http://target"] constraints=["不删数据"]
pt_phase   action=set phase=sweep
pt_recon   action=save url=http://target/                     # 抓接口/参数/功能点
pt_probe   action=run classId=sqli url="http://target/api/search" param=q
pt_authz   action=run classId=idor-bola url="http://target/api/orders?id={{ID}}" ids=[1,2] \
           identities=[{name:owner,headers:{…}},{name:other,headers:{…}}]
pt_bypass  action=run url="http://target/admin"               # 基线被拦时自动试 27 类变体
pt_mission action=prove evidence="…" ; pt_mission action=report
```

不用记顺序——**每轮先调 `pt_next`**，它会按当前状态告诉你下一步该做什么。
也可以直接用 `pt_worker action=brief worker=w1 phase=sweep cat=injection` 生成一份子 agent 作业说明，让它自己干活。

## 工具速览（31 个）

| 分组 | 工具 |
|---|---|
| 规划与状态 | `pt_state` `pt_next` `pt_mission` `pt_phase` `pt_intent` `pt_goal` `pt_hint` `pt_worker` |
| 资产与图谱 | `pt_asset` `pt_recon` `pt_graph` `pt_coverage` |
| 漏洞发现 | `pt_probe` `pt_authz` `pt_bypass` `pt_biz` `pt_nuclei` `pt_record` `pt_candidate` `pt_finding` |
| 证据与凭据 | `pt_oob_new` `pt_oob_poll` `pt_oob_payload` `pt_cred` `pt_evidence_save` `pt_defense` |
| 知识记录 | `pt_fact_add` `pt_fact_list` `pt_trace` `pt_chain_plan` `pt_chain_advance` |

详细用法见 [skills/artex-ops/SKILL.md](skills/artex-ops/SKILL.md) 与各工具的 description。

## 数据与工作目录

默认数据目录 `~/.dsh/artex-ops`（可用 `--data` 或 `ARTEX_OPS_HOME` 改）：

```
<dataDir>/
├── state.json              # 任务状态：mission/意图/资产/事实/候选/漏洞/凭据索引/覆盖矩阵
├── secrets/<id>.secret     # 凭据明文
├── evidence/               # 证据原文（state 里记 sha256）
├── traffic.ndjson          # pt_record 录制的流量
└── missions/<missionId>/   # 每次测试独立目录：work/ evidence/ report.md manifest.json
```

## 本地靶场（5 分钟跑通全流程）

```bash
node test/lab-server.mjs 18200 18201     # 内置漏洞靶场（只监听 127.0.0.1）：SPA、SQLi、XSS、SSTI、
                                         # 命令注入、SSRF、上传→RCE、IDOR、弱口令、路径穿越、CORS…
```

然后在对话里 `pt_mission start` → `pt_recon save` → `pt_phase set sweep` → `pt_probe run …` → `pt_mission report`。

## 自测

```bash
node test/selftest.mjs              # 132 项：工具契约、证据门、覆盖闸门、探针 oracle、认证差分、绕过、录制代理…
node test/install-check.mjs         # 安装位：patch/manifest/解析/31 工具 + CLI 可执行
node test/hot-reload.mjs            # 热重载：catalog 注册、调用往返
node test/hot-reload-stability.mjs  # 连续改动 lib/ 后仍只有 1 个实现子进程、无孤儿
```

## 边界

- **会出站的是** `pt_recon`、`pt_probe`、`pt_authz`、`pt_bypass`、`pt_record`（都只打你给的 URL/入口）；其余工具零出站。
- 回连监听默认只绑 `127.0.0.1`（`pt_oob_*`）；公网可达性、端口映射由使用者自行配置。
- `pt_record` 对 HTTPS 只记 CONNECT 隧道（不自签 CA 解密）；TLS 内容用浏览器 `browser_network_request` ingest 或导出 HAR。
- 插件只做状态、探针、证据与覆盖核算；实际命令执行走宿主 shell/浏览器。

## 提交纪律（敏感信息）

仓库只放代码。`state.json`、`secrets/`、`evidence/`、`oob/`、`missions/`、`.env`、私钥、`*.har` 已在 `.gitignore`；
`pre-commit` 钩子会扫描暂存文件里的 token/私钥/字面量凭据并阻止提交。测试夹具的假值请带 `lab`/`fake` 字样。

## 许可

本项目代码以 **MIT** 发布，见 [LICENSE](LICENSE)。

架构参考了 **ARTEX**（AGPL-3.0）、**ARTEX-God**（AGPL-3.0）、**Cairn**（AGPL-3.0）与 **norma SDK**（Apache-2.0）的公开设计；
**代码为本仓库独立实现（JavaScript/Node），未复制其源码**，各自许可仅约束其自身代码。详见文末「参考项目与出处」。

---

# 免责声明与使用条款

> 本节是作者对使用者的**使用约定**，与 MIT 许可证并行：许可证授予你代码权利，本节界定**预期用途与责任边界**。

## 1. 允许使用范围（仅限授权）

本工具**仅**可用于已事先取得**书面授权**或属于你**自有资产**的场景：

- ✅ 已签署授权书的渗透测试 / 红队演练（授权书写明目标、时间窗、禁止操作）；
- ✅ CTF、靶场、漏洞复现环境、你本机搭建的测试服务；
- ✅ 安全产品、检测规则、Agent 编排方案的研发与自测；
- ✅ 阅读、学习、研究本项目源码。

## 1.1 禁止事项

- ❌ 对**未授权**系统进行扫描、探测、利用或数据获取；
- ❌ 对关键信息基础设施、医疗 / 交通 / 能源 / 工控等可能危及人身安全的系统做任何测试；
- ❌ 数据窃取、勒索、破坏、拒绝服务、植入持久化等任何破坏性活动；
- ❌ 伪造授权、绕过客户约定的范围或时间窗、把测试成果用于敲诈或交易；
- ❌ 任何违反所在国家/地区法律法规的用途。

> 技术上可行 ≠ 允许执行。范围之外的任何测试，即使工具支持，也不得进行。

## 2. 工具会做什么（请事先知情）

- `pt_recon` 会向目标发起 HTTP 请求（页面 + 同源 JS + sourcemap），并在本地保存内容片段；
- `pt_probe` / `pt_authz` / `pt_bypass` 会按你给的 URL 与注入口发送请求/变体；
- `pt_oob_*` 会在本机开启回调监听（默认 `127.0.0.1`）；若暴露到公网，回调可能被任何来源访问；
- `pt_record` 会把录到的请求/响应写到本地 `<dataDir>/traffic.ndjson`；`pt_cred` 在 `secrets/` 明文保存凭据；
- 插件会通过宿主 shell/浏览器驱动真实请求与命令，**后果由执行者承担**。

## 3. 无担保

按 **"AS IS"** 提供，不附带任何明示或默示担保，包括适销性、特定用途适用性与不侵权担保。不保证无缺陷、不保证结果准确、不保证对任何目标有效。

## 4. 责任限制

在适用法律允许的最大范围内，**作者与贡献者不对任何直接、间接、偶然、特殊、惩罚性或后果性损害承担责任**，包括数据丢失或泄露、业务中断、系统损坏、法律责任、第三方索赔等——无论其如何产生。**使用即表示你理解并接受：一切后果由你自行承担。**

## 5. 合规提示

使用者须自行遵守所在国家/地区关于网络安全、数据保护、隐私与计算机犯罪的全部法律法规（例如中国大陆的《网络安全法》《数据安全法》《个人信息保护法》《刑法》第 285/286 条等），以及目标所在司法辖区的法律。

## 6. 参考项目与出处（及其各自许可）

| 项目 | 链接 | 许可 | 参考了什么 |
|---|---|---|---|
| ARTEX | `Autumn-27/ARTEX`（原仓库当前不可公开访问） | AGPL-3.0 | planner/worker 分工、双图 + 锚点、activity 过程交换、共享 todolist |
| ARTEX-God | https://github.com/Xiao1an/ARTEX-God | AGPL-3.0 | 二开增强思路（资产合集、IoT 技能） |
| BaaRai/ARTEX | https://github.com/BaaRai/ARTEX | AGPL-3.0 | 社区延续版：证据分级、retest、审批/预算、流量捕获（架构对照） |
| Cairn | https://github.com/oritera/Cairn | AGPL-3.0 | 任务编排与工具层抽象 |
| norma SDK | https://github.com/Autumn-27/norma | Apache-2.0 | agentcore/tool/permission/harness 分层概念（不依赖该 SDK） |

本仓库不包含上述项目的源码；若你要基于它们二次开发/分发，请遵守对应许可（AGPL-3.0 要求衍生作品同样开源、网络服务须提供源码）。
若你是上述项目的作者并认为本项目的署名/引用方式需要调整，请开 issue。

## 7. 报告问题

若你发现本工具存在可能被滥用的缺陷、或希望收窄某项能力，请开 issue。
