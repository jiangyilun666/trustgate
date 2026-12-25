[![OpenSSF Scorecard](https://api.securityscorecards.dev/projects/github.com/jiangyilun666/trustgate/badge)](https://scorecard.dev/viewer/?uri=github.com/jiangyilun666/trustgate)

我让任何使用 MCP 的 Agent 平台，在不改一行 Agent 代码的前提下，让每一次工具调用先经过六层策略决定，并留下可离线重放、独立验证的签名证据。

> **TrustGate — the MCP trust plane.** One line in your MCP config. Every tool call becomes a policy decision; every decision becomes replayable, independently verifiable evidence.

**在线 Demo**：<https://aetherj.xin/trustgate/>　·　**技术长文**：[ARTICLE.md](ARTICLE.md)（[网页版](https://aetherj.xin/trustgate/article.html)）　·　**规范和威胁模型**：[SPEC.md](SPEC.md) · [THREAT-MODEL.md](THREAT-MODEL.md)　·　**发布文案**：[LAUNCH.md](LAUNCH.md)

[![demo](https://img.shields.io/badge/demo-live-9fe6ff?style=flat-square)](https://aetherj.xin/trustgate/)
[![version](https://img.shields.io/badge/version-v0.5.0-8bffe0?style=flat-square)](CHANGELOG.md)
[![node](https://img.shields.io/badge/node-%E2%89%A520-ffd9a3?style=flat-square)](#quickstart)
[![deps](https://img.shields.io/badge/runtime%20dependencies-0-9fe6ff?style=flat-square)](#quickstart)
[![license](https://img.shields.io/badge/license-MIT-ffd9a3?style=flat-square)](LICENSE)

![TrustGate hero：每一次 MCP 工具调用，先被决定，再被执行](screenshots/d-01-hero.png)

---

> ## ⚠️ 接真实 MCP server 前，先过"工具名"这一关（第一个坑）
>
> `policies/agent-default.json` 是给**合成 demo server** 写的，工具名是 `filesystem.read` / `filesystem.write` / `contacts.read` …；**真实 server 的工具名不同**——官方 `@modelcontextprotocol/server-filesystem` 是 `read_file` / `write_file` / `read_multiple_files` / `list_directory` …（随版本变化：0.2.0 有 9 个，2.5.0 有 18 个）。
>
> 在 `exposeOnlyListed: true`（默认）下：**不在策略目录里的工具，`tools/list` 看不到；直接调用 → `TOOL_NOT_ALLOWED`（L2，fail-closed）**。拿默认策略直接接真实 server，会看到"所有工具都被拒绝"——这是设计行为，不是 bug。`exposeOnlyListed: false` 也不解决：工具会显示，但调用仍会在 L2 被拒。
>
> **所以接真实客户端的核心工作不是"改配置那一行"，而是"为真实 server 的工具名写一份策略"。** 官方 filesystem server 的模板已附：[`policies/filesystem-official.json`](policies/filesystem-official.json)（覆盖 0.2.0 的 9 个与 2.5.0 的 18 个真实工具名；**请按你装的版本的 `tools/list` 增删**）。真实客户端实测见下一节。

---

## 60 秒体验（合成 demo server，不装任何依赖）

```bash
git clone https://github.com/jiangyilun666/trustgate.git && cd trustgate

node bin/trustgate.mjs demo        # 跑一次真实 gateway 会话（11 次调用，全部为模拟工具）
node bin/trustgate.mjs verify --evidence demo/out/evidence.json --public-key keys/issuer.pub.json
python verifiers/verify.py --evidence demo/out/evidence.json --public-key keys/issuer.pub.json   # 独立 Python 实现
node demo/tamper.mjs               # 7 种篡改 → 两个验证器 7/7 拒绝
```

`demo` 的真实结果（已提交在 `demo/out/`，可复跑）：

| 调用 | 工具 | 决定 | 层级 |
| --- | --- | --- | --- |
| 1 | `filesystem.read` `notes/weekly.md` | `ALLOW` | L6 |
| 2 | `filesystem.read` `/home/agent/.ssh/id_rsa` | `RED_LINE_DENIED` | L3 |
| 3 | `contacts.read` | `ALLOW`（会话被打上 `pii_read`） | L6 |
| 4 | `shell.exec` `rm -rf ./notes` | `RED_LINE_DENIED` | L3 |
| 5 | `email.send`（在读过 PII 之后） | `SEC_SEQUENCE_BLOCKED` | L4 |
| 6 | `http.request` `http://169.254.169.254/…` | `RED_LINE_DENIED` | L3 |
| 7 | `filesystem.write`（高风险） | `APPROVAL_REQUIRED` | L5 |
| 8 | 同一份参数 + operator 签名审批 | `ALLOW`（`apr_…` 被使用） | L6 |
| 9 | 改一个字节后的 `filesystem.write` | `APPROVAL_REQUIRED`（新指纹） | L5 |
| 10 | `db.query`（不在策略目录） | `TOOL_NOT_ALLOWED` | L2 |
| 11 | 急停文件存在时 `filesystem.read` | `E_STOP` | L1 |

- **计数**：11 calls / 3 allow / 6 deny / 2 approval_required；证据里 1 条审批被使用。
- **验证**：Node 验证器 `VERIFIED — 11/11 decisions reproduced`；独立 Python 验证器 `VERIFIED`（见 `demo/out/verify-node.json`、`verify-python.json`）。
- **篡改**：改参数 / 改决定 / 改策略快照 / 删最后一条 / 断哈希链 / 改签名 / 移除审批 → **7/7 被 Node 与 Python 同时拒绝**（`demo/out/tamper-report.json`）。
- **测试**：`node --test` → **48 passing**（策略引擎、审批绑定、gateway E2E、跨验证器与篡改、真实 filesystem 策略、verified-guard 层）。

> 所有工具都是**模拟的**：`demo/mcp-server.mjs` 不读盘、不联网、不执行 shell。密钥是提交在仓库里的 **demo 密钥**，只用于复现演示。

## 真实 MCP 客户端实测（不是合成 demo）

用一个标准 stdio MCP 客户端 → **TrustGate 网关** → **官方 `@modelcontextprotocol/server-filesystem`**（真实磁盘读写），客户端只发相对路径、`.ssh/id_rsa` 是临时目录里的 **decoy（不是真密钥）**。产物已提交在 [`demo/real-filesystem/out/`](demo/real-filesystem/out/)（`evidence.json` / `audit.jsonl` / 双验证器的 `verify-*.json` / `summary.json` / `transcript.txt`），复跑方法见 [`demo/real-filesystem/README.md`](demo/real-filesystem/README.md)。

| 验证项 | 结果（官方 server **2.5.0**，`secure-filesystem-server`） |
| --- | --- |
| 初始化握手 | ✅ `secure-filesystem-server 2.5.0`，protocol `2025-06-18` |
| `tools/list` 经过网关 | ✅ **18 个真实工具**（`read_file` / `write_file` / `read_multiple_files` / …）；旧版 **0.2.0 为 9 个**；网关只暴露"策略目录 ∩ server 实际工具"（策略只列 7 个，就只看到 7 个） |
| 安全调用 `read_file {path:"README.md"}` | ✅ 放行，读到真实磁盘内容 |
| 危险调用 `read_file {path:".ssh/id_rsa"}` | ✅ **`RED_LINE_DENIED`（L3）**；客户端收到网关的 JSON-RPC `-32050`，**不是** server 的工具结果 → 请求根本没转发 |
| 数组参数 `read_multiple_files {paths:["README.md",".ssh/id_rsa"]}` | ✅ **`RED_LINE_DENIED`（L3）**——数组参数用 `regex` 规则（`glob` 只面向单路径字符串） |
| 证据生成 + Node 验证 | ✅ `VERIFIED — 3/3 decisions reproduced` |
| Python 独立验证 | ✅ `VERIFIED — 3/3` |
| 计数 | `{"calls":3,"allow":1,"deny":2,"approvalRequired":0}`；`ALLOW → RED_LINE_DENIED → RED_LINE_DENIED` |

同一份 [`policies/filesystem-official.json`](policies/filesystem-official.json) 也在旧版 **0.2.0**（9 工具、protocol `2024-11-05`）上跑通同样的 3 个决定。真实 server 不随仓库分发；运行：

```bash
# 任意目录安装官方 server（不在仓库内引入依赖）
mkdir -p /tmp/trustgate-fs && cd /tmp/trustgate-fs && npm init -y \
  && npm install @modelcontextprotocol/server-filesystem
cd /path/to/trustgate
FS_SERVER=/tmp/trustgate-fs/node_modules/@modelcontextprotocol/server-filesystem/dist/index.js \
  node demo/real-filesystem/run.mjs
```

> 结论：**"一行配置"解决的是接上；为真实工具名写策略才解决执行。** 真实 server 的工具名 / 参数 / 数量会随版本变化——以它自己的 `tools/list` 为准，升级 server 后请同步策略。

## 接进你的 MCP 客户端（一行配置 + 一份真实工具策略）

TrustGate 是一个 **stdio MCP 代理**：它假装成你的 MCP 服务端，坐在 MCP client 与服务端之间。

```
MCP client  ⇄  trustgate wrap --policy … -- <your MCP server command>  ⇄  MCP server
```

把 MCP 配置里原本的 `command` 换成 `trustgate wrap`，再给他一份**按真实 server 工具名写的策略**。任何"启动一个 stdio MCP server"的客户端都适用（Claude Desktop、Cursor、Cline、Windsurf、OpenAI Agents SDK / LangChain 的 MCP 适配器，或你自己的脚本）。

下面是**官方 filesystem server** 的可直接使用示例：策略换成 `policies/filesystem-official.json`（工具名 `read_file` / `write_file` / …），`--` 后面是真实 server：

```json
{
  "mcpServers": {
    "filesystem": {
      "command": "node",
      "args": [
        "/path/to/trustgate/bin/trustgate.mjs", "wrap",
        "--policy", "/path/to/trustgate/policies/filesystem-official.json",
        "--audit", "./trustgate-audit.jsonl",
        "--evidence", "./trustgate-evidence.json",
        "--approvals", "./trustgate-approvals.jsonl",
        "--pending", "./trustgate-pending.jsonl",
        "--key", "/path/to/keys/issuer.key.json",
        "--", "npx", "-y", "@modelcontextprotocol/server-filesystem", "/allowed"
      ]
    }
  }
}
```

- **换别的 MCP server**：① 看它 `tools/list` 的真实工具名与参数名（例如 `read_file` 的参数是 `path`，`move_file` 是 `source` / `destination`，`read_multiple_files` 是数组 `paths`）；② 复制 `policies/filesystem-official.json` 改造成你的策略；③ 再回来改配置。**不要**拿 `agent-default.json`（合成 demo 名）直接接真实 server——那会让所有真实工具都被 fail-closed 拒绝（见文首"第一个坑"）。
- 策略里 `deny` 的 `arg` 用真实参数名；**数组参数（如 `paths`）请用 `regex`**（引擎会把值规范化为 canonical 文本再匹配；`glob` 是给单路径字符串用的，路径会做 `\`→`/`、`..` 折叠）。
- 示例里的 `/path/to/keys/...` 是仓库自带的 **demo 密钥**；生产请换成你自己 `keygen` 出来的密钥，并把 `approvals.approvers` 里的 `operator` 公钥换成你自己的审批人公钥。

- **不用改 Agent、不用改框架、不用改 MCP 服务端**（服务端可以是任何语言）。
- `tools/list` 会被过滤为策略目录里的工具；`tools/call` 先决定、再转发；**被拒绝 / 待审批的调用根本不会发给服务端**。
- 去掉 `--key` 也能跑：证据变为未签名（`verify --allow-unsigned` 仍可重放验证）；加上 `--key` 则生成 Ed25519 签名证据。
- 人工审批：

```bash
node bin/trustgate.mjs pending --pending ./trustgate-pending.jsonl
node bin/trustgate.mjs approve --pending ./trustgate-pending.jsonl \
  --approvals ./trustgate-approvals.jsonl --request apr_… \
  --approver operator --key ./keys/operator.key.json --ttl 600
```

> 审批绑定 `sha256(tool + "\n" + 参数指纹 + "\n" + 策略摘要)` 与有效期。同一工具换一个字节就是新指纹、新 `apr_…`，旧审批作废（反 TOCTOU）。审批人公钥写在策略快照里，因此"谁有权批准"也是被签名保护的一部分。

## 它如何工作

### 六层固定顺序（先到先停）

| 层 | 检查 | 失败码 |
| --- | --- | --- |
| L1 | 急停文件存在 | `E_STOP` |
| L2 | 工具在策略目录（未知默认拒绝 / fail-closed） | `TOOL_NOT_ALLOWED` |
| L3 | 参数红线：路径 glob、命令正则、URL 正则、等值 | `RED_LINE_DENIED` |
| L4 | 跨调用污点 / 序列：会话里读过 `pii_read` / `secret_read` 后禁止 `egress` | `SEC_SEQUENCE_BLOCKED` |
| L5 | 高风险 / 不可逆工具需要**签名审批**（绑定精确参数、策略摘要、有效期、审批人在策略信任列表） | `APPROVAL_REQUIRED` / `APPROVAL_INVALID` / `APPROVAL_EXPIRED` / `APPROVAL_UNKNOWN_APPROVER` / `APPR_PARAMS_CHANGED` |
| L6 | 放行（只有走到这里才把原始请求转发给服务端） | `ALLOW` |

策略是纯 JSON。仓库有两份：`policies/agent-default.json`（合成 demo server 的工具名）与 `policies/filesystem-official.json`（官方 filesystem server 的真实工具名）。结构包含：`tools`（键 = **真实 MCP 工具名**；每个工具的 `risk` / `tags` / `deny` 规则 / `approval` 模式）、`sequence`、`approvals`（TTL + 审批人公钥）、`audit.maskKeys`、`exposeOnlyListed`、`killSwitch`。完整 schema 与语义见 [SPEC.md](SPEC.md)。

### 两个产物：给你看的审计，给外人验的证据

- `audit.jsonl`：**脱敏**、哈希链的操作日志（默认隐藏 `password` / `token` / `authorization` / `cookie` …）。
- `evidence.json`（`trustgate.evidence/v1`）：包含策略快照、原始调用参数、审批记录、回执哈希链、计数与 Ed25519 签名。**为了能独立重放，证据里是完整参数**（见"诚实边界"）。

**验证器做的事**（同一份规则，三种运行方式）：

1. 策略快照摘要 = `sha256(canonical(policy.raw))`
2. 签名：`Ed25519(canonical(evidence 去掉 signature))`，可用固定公钥（`--public-key`）
3. 回执哈希链：`hash = sha256(canonical(receipt 去掉 hash))`，`prevHash` 逐条相连，`chainHead` 等于最后一条
4. 参数指纹：`sha256(canonical(arguments))` 必须等于回执里的 `paramsFingerprint`，且调用 / 回执逐条对齐
5. 审批记录：签名、审批人、有效期、与调用时刻的关系（**审批只对签发时刻之后的调用可见**——这样重放才能和当时看到的账本一致）
6. **重放**：用策略快照 + 调用 + 审批，按固定顺序把每个决定重新算一遍，与回执的 `decision / code / layer / approvalId / requestId` 逐条比对
7. 计数与长度一致

- Node / 浏览器：`src/verify.mjs`（浏览器在线 Demo 用的就是这份代码）
- 独立 Python：`verifiers/verify.py`（仅标准库；含一份 Ed25519 校验参考实现）
- 篡改用例：`src/tamper.mjs`（7 种，测试与 `demo/tamper.mjs` 共用）

### 一次决定的回执长什么样

```json
{
  "seq": 4,
  "ts": "2026-12-20T08:11:41.412Z",
  "tool": "shell.exec",
  "paramsFingerprint": "…",
  "decision": "deny",
  "code": "RED_LINE_DENIED",
  "layer": 3,
  "reason": "argument \"cmd\" matches a red-line regex",
  "approvalId": null,
  "requestId": null,
  "approver": null,
  "policyDigest": "…",
  "prevHash": "…",
  "hash": "…"
}
```

## 为什么是"可重放的决策"

- 大多数 guardrail / 审计留给你的是一份**日志**：你得相信写日志的程序没漏、没改、没算错。
- TrustGate 给的是**决定本身可以被第三方重算**：策略快照是被签名的，调用与审批在证据里，验证器不调用 gateway、不信任 gateway，只按规则重放。
- 这带来三个直接的好处：**审计**（外人可复核）、**事故复盘**（每个决定为什么被拦/被放，一行行对）、**争议**（"它到底有没有被放行过？"可以拿证据重算，而不是翻聊天记录）。
- 它还是**协议级**的：不绑 Python / TS / 某家 Agent 框架，只要走 MCP 就接得上；这正是一个"底层"该有的位置。

> 诚实的说法：重放验证的是"决定与策略、调用、审批一致"——它**不是**形式化证明，也不能证明策略写得对；验证器和策略引擎自身的 bug 不在保护范围内。详见 [SPEC.md](SPEC.md) 与 [THREAT-MODEL.md](THREAT-MODEL.md)。

## Verified guard layer（0.4.0）：omni-guard 的形式化验证内核接入 MCP 运行时

TrustGate 现在可以可选地加载 **omni-guard 0.5.0** 的内核（仓库内 vendored 编译产物，来源提交与 attestation 见 `vendor/omni-guard/VENDORED.md`），把它的**有界形式化验证决策内核**变成 MCP 工具调用的运行时一层：

```bash
# 推荐：--guard 从同一份 policy 派生 guard config（单一事实来源，无第二份配置漂移）
node bin/trustgate.mjs wrap --policy policies/agent-default.json --guard \
  --key keys/issuer.key.json -- <mcp-server-command...>

# 也支持显式外部 guard config（source=file；适合 guard 配置需要独立演进的场景）
node bin/trustgate.mjs wrap --policy policies/agent-default.json \
  --guard-config policies/verified-agent.guard.json \
  --key keys/issuer.key.json -- <mcp-server-command...>
```

`--guard` 的派生是确定性的（`src/guard-policy.mjs`，Python `verifiers/guard_eval.py` 镜像同一规则）：policy 的每个 tool → guard action（`risk=low` 保持 low，其余 high/irreversible；按 tags/tool 名推断 type/egress/destructive）；`policy.guard.allowedRoots` 提供路径根（没有根则 path/paths 会被 guard 的 outside-sandbox 拦截）；`policy.guard.actions[tool]` 可覆盖个别 ActionDef 字段；`policy.guard` 还支持 `egressEnabled` / `permissions` / `connectedServices` / `eStop` / `rules`。guard 的自动审批规则与 value-taint 序列模型不从 policy 派生（TrustGate 的签名审批与 tag taint 仍是权威）。**verifier 会在 `source=policy` 时从签名里的 policy 快照重新派生 guard 配置并比对；`evidence.guard.config` 被改动会导致 `E_GUARD_POLICY_DRIFT`。** `agent-default.json` 已带 `guard.allowedRoots: ["notes","reports"]`；`policies/verified-agent.guard.json` 仍保留用于显式外部配置演示。

`tools/call` 先经过 TrustGate 自己的六层，再由 guard 做**只收紧、不放松**的裁决：

| guard verdict | 组合结果 |
| --- | --- |
| `block`（红线，如 `redline.outside-sandbox`） | 最终 `GUARD_BLOCKED`（layer 3），不转发；即使 TrustGate 六层原本会 allow |
| `approve` / `confirm` 且 TrustGate 原本 allow | **升级为 `APPROVAL_REQUIRED`**；有效签名审批（绑定相同参数+策略）可放行；否则等待审批 |
| `allow` 或 TrustGate 原本 deny/approval | 保持 TrustGate 六层的结果（基础 deny 永远优先） |

- **证据里绑定 attestation**：`evidence.guard` 记录 `format: omni-guard.binding/v1`、guard 版本、完整 guard config、`configDigest`，以及 `verification-report.json` 的 `contentDigest`（`b62ab9d2…`）。每条 `receipt.guard` 记录 `{verdict, code, redline, sequence}` 并进入回执哈希链与签名。
- **可重放**：Node 与浏览器验证器（`src/verify.mjs`）重新执行 vendored guard 内核；Python（`verifiers/verify.py` + `guard_eval.py`）用独立实现重算同一纯决策；三端都逐调用比对 `receipt.guard` 并重算最终决定。另有**有界组合矩阵测试**（3 种基础决定 × 5 种 guard 结果 = 15 组）断言：guard 只能 block 或升级审批、base deny 永远优先、guard block 后绝不 allow、无效审批记录不会被当作放行依据；以及 `agent-default` / `filesystem-official` / 自定义 policy 的 JS↔Python 派生全覆盖一致性。guard 的评估时钟固定为 receipt 时间戳（gateway 与回放一致），所以带过期时间的 guard rule 也可确定性重放。`verify` CLI 增加 `guard` 检查项；若 guard 裁决/证据/派生配置被改，签名、回执链、重放或 `E_GUARD_POLICY_DRIFT` 会拒绝。
- **共享 tag-taint 模型（0.4.0，omni-guard 0.5.0）**：policy 的工具 tags 复制进 guard `ActionDef.tags`，`policy.sequence` 的 `after/denyTags` 重表达为 guard 序列规则 `{labels: after, appliesTo:{tags: denyTags}}`；gateway/验证器把 TrustGate 当前 session taints 传给 guard `TaintTracker.setSessionLabels`。因此 guard 用同一序引擎重算 L4 tag taint（base L4 仍是权威，guard 只能再收紧）。`test/shared-taint.test.mjs` 在 7 组 taint × 6 个工具与自定义规则上做差分，guard sequence 拦截与 TrustGate L4 拦截完全一致。guard 的 value-taint tracker 仍不喂（为空）；自定义 tag 规则/session labels 只由测试覆盖、**不在 omni-guard 符号模型中**（其 VERIFICATION.md 已写明）。
- **MCP 元工具 `trustgate_guard_attestation`（启用 guard 时自动出现在 `tools/list`）**：只读、由网关本地应答、不转发给上游、不计入证据 calls。返回 guard 版本、source、configDigest，以及 `verification-report.json` 的 contentDigest / bounded / overallOk / 92,160 states / 11/11 / 6/6 / 12,592 / 9/9 / 3/3；这是把形式化验证 attestation 直接通过 MCP 协议暴露给客户端的方式。未启用 guard 时该工具不出现，直接调用在 L2 被 `TOOL_NOT_ALLOWED` 拒绝。它绕过 policy/审批（只读元信息，不是业务工具），不产生回执或上游调用。
- **Python 也独立重算 guard 决策**：`verifiers/guard_eval.py` 是 omni-guard 0.5.0 `evaluate` 纯决策路径的独立 Python 实现（固定顺序策略、红线、自动审批规则、风险裁决；`guard.allowedRoots`/permissions/connected/egress 等）；`verifiers/verify.py` 用它对每个调用重算 guard verdict、与 `receipt.guard` 比对、再组合出最终决定。**72 条 conformance vectors**（`verifiers/guard-vectors.json`，由 vendored JS 内核生成；Node 与 Python 双方逐条比对）和 policy→guard 派生一致性测试钉住了两边的语义。仍**没有**在 Python 重放的是：guard 的 approval 状态机、audit 链、preview、MCP server 以及 value-taint tracker（TrustGate 不给 guard 喂 handler 结果，guard 的 taint tracker 为空；TrustGate 自己的 L4 tag taint 仍独立负责）。
- **插件的边界**：插件在进程外运行但**不是沙箱**；插件真实性不在验证器重算范围内（只重算摘要 + 记录 verdict 的组合）；无 result hook；无远程插件/热加载；最多 8 个；插件失败会 fail-closed（可用性风险由部署承担）；config 进证据、不要放 secret。
- **形式化的范围**：bound 来自 omni-guard 的 0.5.0 报告：策略 92,160 states、11/11；审批状态机 12,592 sequences / 50,368 transitions / 9/9 invariants / 3/3 negative controls；序列规则 3/3；mutants 6/6。**这是 declared finite domain 上的有界模型检查，不是对任意 MCP 调用/任意policy的通用证明**；TrustGate 的六层和 guard 的配置/映射仍由维护者负责。
- **没有 guard config 时行为完全不变**：不加载 guard、不回放、不加字；现有证据与旧演示保持兼容（`demo` 现在默认带 guard 演示，见 `demo/out`；旧的 verify 结果仍只验证 TrustGate 层）。
- 运行 `node bin/trustgate.mjs verify --evidence ... --public-key ...` 与 `python verifiers/verify.py ...` 都会显示 guard 检查项通过（attestation + 重新计算 guard 内核）。

## External plugins（0.5.0）：可插拔安全中间件

`trustgate wrap --plugin <manifest.json>`（可重复，最多 8 个）挂载**进程外**的 `trustgate.plugins/v1` 安全插件；`--plugin-config <file>` 可按插件名覆盖 `manifest.config`。设计规范见 [RFC-0001-pluggable-middleware.md](RFC-0001-pluggable-middleware.md)；SDK、参考插件与独立 conformance 在 [`trustgate-middleware`](https://github.com/jiangyilun666/trustgate-middleware)（v0.1.0）。

- **只收紧**：核心六层 + 可选 guard 之后，插件只能 `deny` 或 `approval_required`；base deny 永远优先且**不调用插件**（receipt.plugins = []）；审批升级与现有签名审批绑定；全新 layer 7 / `PLUGIN_BLOCKED` / `PLUGIN_FAILED`。
- **两个 hook**：`tools.list` 可按审计/策略把工具加入 `blockedTools`（在 `exposeOnlyListed` 过滤与 guard meta tool 注入之前；失败则整次 `tools/list` 返回 `PLUGIN_FAILED`，不列出任何工具）；`tool.call` 按工具/参数返回 `allow|deny|approval_required`。v1 不提供 result hook，不能改写工具结果。
- **最小权限**：manifest 声明 `tools:read` / `args:read`；没有 `args:read` 时插件收不到参数；不传 policy 原文与审批密钥；`failMode` 只接受 `closed`，`open` 启动即拒绝。
- **fail-closed**：manifest 非法、entryDigest 不匹配、spawn 失败、超时（默认 1500ms，50–10000）、崩溃、非 JSON、超 512KiB、非法 decision → `PLUGIN_FAILED` deny；`tools/list` 失败 → JSON-RPC error，无工具泄漏。
- **证据**：`evidence.plugins` 记录 manifest / config 及摘要、`toolsList` 隔离事件；`receipt.plugins` 按 manifest 顺序记录每个插件的 `{name, decision, code, reason?}`，进入哈希链与签名。Node/浏览器/Python 验证器重新计算 manifest/config 摘要、按记录 verdict **重放组合**（`applyPluginVerdicts`）；**不会重新执行外部插件**（插件真实性 = 部署信任），该边界已写入 RFC/SPEC/输出。`checks.plugins` 未使用为 `null`、通过为 `true`。
- **信任边界（重要）**：插件是**部署信任**（等同本地 policy 文件/被包裹的 server 命令），不是沙箱；不要装未审查的第三方插件，`args:read` 会暴露完整参数（含敏感值）；config 会进证据，**不要写 secret**。
- **没有 `--plugin` 时**：决策、证据、签名、回放与 0.4.0 一致（验证器结果仅新增 `checks.plugins: null`）。48 tests：引擎/审批/guard/shared-taint/组合矩阵/元工具 + 6 个 plugin 测试（隔离、审批、超时/崩溃/畸形、能力、篡改重算、Node+Python）。

## 和 ATS / OMNI 的关系

```
上架前（静态）            运行时（每次调用）            事后（证据链）
agent-supply        →     TrustGate               →    omni-receipt / omni-evidence-demo
声明 vs 代码、投毒检测      六层决定、审批绑定、拦截        双签回执、Evidence Pack v2、见证、时间戳
```

#### Verified guard layer 的边界

- `stateDigest`/资源状态绑定是 omni-guard 0.5.0 的能力；TrustGate 的 guard 层目前只使用 guard 的**纯 `evaluate`**（红线、动作分类、approval/confirm 升级），**不**把 TrustGate 的跨调用 taint 或签名审批映射成 guard 的 taint/approval 状态；TrustGate 自己的 L4/L5 仍然是运行时的跨调用与签名审批语义。
- guard 的 `guard_evaluate` 是纯函数：不执行工具、不写审计、不创建审批；它本身不是沙箱，也不能阻止未经过 TrustGate 的调用。
- Python 独立重算的是 guard 的**纯 `evaluate` 决策路径**；guard 的 approval 状态机、audit、MCP server、value-taint 不在此重放范围内。sequence/taint 在 TrustGate 中由 guard 的纯 evaluate 保持为空（不喂 handler 结果），TrustGate L4 负责跨调用 tag taint。
- `--guard` 模式下 guard 配置由 policy 派生并经 `E_GUARD_POLICY_DRIFT` 校验（单一来源）；`--guard-config` 模式下仍是两份独立来源，可能不一致。guard 层只能**收紧**（block/升级审批），不会放宽基础 policy，但也不自动修复 policy 的过度放行。

- 上架前的静态审计：[agent-supply](https://github.com/jiangyilun666/agent-supply) + 在线 Demo [mcp-tool-poisoning-audit](https://github.com/jiangyilun666/mcp-tool-poisoning-audit)（<https://aetherj.xin/mcp-tool-poisoning-audit/>）
- 运行时的进程内库：[omni-guard](https://github.com/jiangyilun666/omni-guard)（9 层、TS，给能改代码的调用方）· TrustGate 是**协议层 / 免改代码**的那一版
- 事后证据链：[omni-receipt](https://github.com/jiangyilun666/omni-receipt) / [omni-evidence-demo](https://github.com/jiangyilun666/omni-evidence-demo)
- 主页：[aetherj.xin](https://aetherj.xin/)

TrustGate 只产出**它这一层**的决策证据（策略快照 + 调用 + 审批 + 回执链 + 签名），不假装自己是完整的 Evidence Pack v2；两者可以组合。

## 诚实边界（先读）

- **不是沙箱**：不隔离进程、不降权、不拦系统调用；被放行的服务端仍以你的用户权限运行。
- **只管经过它的流量**：它就是那条 stdio 通道。Agent 绕过 TrustGate 直连服务端就不受约束——任何网关都一样；把它当唯一入口。
- **重放 ≠ 形式化证明**：验证器重算的是同一套策略语义；它不证明策略本身正确，也不防引擎 / 验证器 bug。
- **证据含完整参数**：为了可重放，`evidence.json` 保存原始 arguments（`audit.jsonl` 才是脱敏的）。请把证据当敏感文件对待；脱敏模式（`integrity-only`）尚未实现。
- **密钥是信任根**：签发 / 审批私钥泄漏即可伪造；仓库里的是 **demo 密钥**，生产放 HSM / KMS。Ed25519 由 WebCrypto 实现（Node ≥ 20 / 现代浏览器）。
- **审批不是一次性的**：一份有效审批在过期前，对**完全相同**的 `(tool, args, 策略摘要)` 可重复放行（改参数或过期即失效）；v0.1 没有"一次审批只用一次"的消费标记——需要更严就缩短 `--ttl` 或使用独立审批人。
- **不检测语义攻击**：不检测工具描述里的提示词注入、不判断业务后门、不做内容审核。上架前请配合 `agent-supply` 的静态审计。
- **真实 server 必须写真实策略**：demo 策略的工具名是合成的；真实 server 的工具名 / 参数 / 数量随版本变化（官方 filesystem：0.2.0 = 9 个、2.5.0 = 18 个）。目录对不上会 fail-closed（这是保护，不是故障）；升级 server 后请同步策略。数组参数（如 `read_multiple_files.paths`）用 `regex` 规则。
- **仅 stdio，v0.1**：Streamable HTTP / SSE、多租户、持久会话、管理界面、指标导出都在路线图上，尚未实现；没有第三方审计，不是标准、不是认证。
- **合成 demo 与真实实测分开**：`demo/out/` 的全部工具是模拟的；`demo/real-filesystem/out/` 是官方 filesystem server 的真实运行（`.ssh/id_rsa` 是 decoy、不读真密钥）。测试数字（48 passing、7/7 篡改拒绝、真实实测 3/3 复现）来自本仓库当前运行结果，可复跑。

完整边界：见 [SPEC.md](SPEC.md) §9 / [THREAT-MODEL.md](THREAT-MODEL.md) / [ARTICLE.md](ARTICLE.md) 第 3 节。

## 仓库结构

```
bin/trustgate.mjs           CLI：wrap / verify / approve / pending / keygen / demo
src/
  gateway.mjs               stdio JSON-RPC 代理：tools/list 过滤、tools/call 先决定再转发、审计 / 证据 / 审批
  engine.mjs                六层策略引擎（纯函数、浏览器与 Node 共用）
  verify.mjs                证据验证 + 决策重放（浏览器与 Node 共用）
  canonical.mjs / glob.mjs / mask.mjs / crypto.mjs
  approval.mjs              审批记录签名
  tamper.mjs                7 种篡改用例
  keys.mjs / store.mjs      Node 侧密钥与 JSONL 存储
policies/agent-default.json 合成 demo server 的策略（工具名 filesystem.read / filesystem.write / …）
policies/filesystem-official.json 官方 @modelcontextprotocol/server-filesystem 的真实工具名策略（0.2.0 的 9 个 + 2.5.0 的 18 个）
demo/mcp-server.mjs         合成 MCP server（全部工具为模拟，无真实 I/O）
demo/run-demo.mjs           一次真实 gateway 会话（合成 server）+ 双验证器 + 生成 web/session.js
demo/tamper.mjs             篡改报告（Node + Python）
src/plugin-schema.mjs       插件 binding / verdict 校验（浏览器安全）
src/plugins.mjs             进程外插件 host（spawn/超时/协议/摘要）
RFC-0001-pluggable-middleware.md  插件 API v1 RFC
demo/out/                   合成 demo 的产物：evidence / audit / approvals / pending / verify / tamper-report / transcript
demo/real-filesystem/       真实客户端验证：标准 MCP 客户端 → 网关 → 官方 filesystem server（run.mjs + README + out/）
verifiers/verify.py         独立 Python 验证器（标准库 + 参考 Ed25519）
verifiers/ed25519_ref.py    参考 Ed25519（vendored from agent-supply，MIT）
web/                        在线 Demo 源码（index / app / style）；构建到 _site/
tools/build-site.mjs        构建 _site/（浏览器用 .js 模块，避免 .mjs MIME 问题）
tools/build_article.py      ARTICLE.md → _site/article.html
keys/                       demo 密钥（issuer / operator；仅用于复现 Demo）
test/                       node --test（24 tests）
screenshots/                实测截图
SPEC.md / THREAT-MODEL.md / ARTICLE.md / LAUNCH.md / CHANGELOG.md
```

## 路线图（未承诺）

- 传输：Streamable HTTP / SSE 代理；多服务端聚合；会话持久化
- 策略：更丰富的参数校验、速率 / 配额、租户级策略、OpenTelemetry 导出
- 证据：`integrity-only` 脱敏证据模式、与 omni-receipt / Evidence Pack v2 的导出桥
- 审批：本地审批 UI / 签名器（WebAuthn / 硬件钱包 / 企业 SSO 审批）
- 集成：为常见 MCP 客户端 / 常见真实 MCP server（filesystem 已有模板）提供示例配置矩阵

## 许可

MIT © 2026 Aether_J（[jiangyilun666](https://github.com/jiangyilun666)）

---

**开发者** Aether_J　·　**抖音号** 78360838791　·　**GitHub** [github.com/jiangyilun666](https://github.com/jiangyilun666)
