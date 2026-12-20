# 发布与拉新文案（可直接复制 / 微调）

**一句话价值主张**：我让任何使用 MCP 的 Agent 平台，在不改一行 Agent 代码的前提下，让每一次工具调用先经过六层策略决定，并留下可离线重放、独立验证的签名证据。

**链接**
- 在线 Demo：<https://aetherj.xin/trustgate/>
- 仓库：<https://github.com/jiangyilun666/trustgate>
- 长文：<https://aetherj.xin/trustgate/article.html>
- 规范 / 威胁模型：<https://github.com/jiangyilun666/trustgate/blob/main/SPEC.md> · <https://github.com/jiangyilun666/trustgate/blob/main/THREAT-MODEL.md>
- 真实客户端实测：<https://github.com/jiangyilun666/trustgate/tree/main/demo/real-filesystem>（官方 `@modelcontextprotocol/server-filesystem`，真实文件读写）
- 官方 filesystem 策略模板：<https://github.com/jiangyilun666/trustgate/blob/main/policies/filesystem-official.json>
- 上架前静态审计（配套）：<https://aetherj.xin/mcp-tool-poisoning-audit/>

**目标**：第一批真实使用者与反馈。最想要的：① 真实 MCP 服务端的接入问题 ② 策略漏拦 / 误拦样本 ③ "可重放证据"在你们的审计 / 合规流程里是否真的有用。

---

## 1) V2EX · 分享创造（首推）

**标题**：我给 MCP 套了一层"信任平面"：一次调用先过六层决定，再留下可重放的证据

**正文**：
> 最近在折腾 Agent 的工具调用。MCP 把"工具怎么接"统一了，但"这次调用能不能做"还是散在各处：框架里的 guardrail、平台日志、审批弹窗。更麻烦的是，**日志是写日志的人说了算**——审计的时候你没法独立核对一个决定对不对。
>
> 我做了个东西：**TrustGate**。它是一个 stdio MCP 代理：改一行 MCP 配置 + **一份按真实工具名写的策略**，不改 Agent 代码、不改服务端：
> - `tools/list` 过滤成策略目录；`tools/call` 按固定顺序做六层决定（急停 → 目录 → 参数红线 → 跨调用污点 → 签名审批 → 放行），**被拒绝 / 待审批的调用绝不转发给服务端**；
> - 审批绑定精确参数：`apr_… = hash(tool + 参数指纹 + 策略摘要)`，改一个字节就是新指纹，旧审批作废；
> - 每个决定都留下回执，汇成一份 `evidence.json`：策略快照 + 调用 + 审批 + 回执哈希链 + Ed25519 签名。
>
> **先提醒一个接真实 server 必撞的坑**（我踩过）：合成 demo 的工具名是 `filesystem.read` / `filesystem.write`，真实官方 filesystem server 是 `read_file` / `write_file` / …（版本不同数量也不同：0.2.0 是 9 个，2.5.0 是 18 个）。默认 `exposeOnlyListed: true` 下，名字对不上 → `tools/list` 看不到、调用直接 `TOOL_NOT_ALLOWED`（fail-closed）。所以核心工作不是改那一行配置，而是"为真实 server 的工具名写策略"；官方 filesystem 的模板与实测产物我已经附在仓库里。
>
> 最有意思（也最花时间）的是**验证器**：它不信任 gateway，只拿证据里的策略快照、调用与审批，把每个决定重新算一遍并逐条比对。Node 一份、独立 Python（仅标准库）一份、浏览器里也跑同一份代码。合成 demo 会话：11 次调用 → 3 放行 / 6 拒绝 / 2 待审批；Node 与 Python 都 `VERIFIED — 11/11 decisions reproduced`；7 种篡改（改参数 / 改决定 / 改策略 / 删调用 / 断链 / 改签名 / 移审批）→ 两个验证器 7/7 拒绝。
>
> **真实客户端也测了**：标准 MCP 客户端 → 网关 → 官方 `@modelcontextprotocol/server-filesystem`（真实磁盘读写）。握手 `secure-filesystem-server 2.5.0`、18 个真实工具；`read_file("README.md")` 放行读到真实内容；`read_file(".ssh/id_rsa")` 被网关 `RED_LINE_DENIED` 拦下——客户端收到的是网关的 `-32050`，不是 server 结果（请求没转发）；Node / Python 都 `VERIFIED — 3/3`。实测目录：<https://github.com/jiangyilun666/trustgate/tree/main/demo/real-filesystem>。
>
> 在线 Demo（可以点篡改按钮，看浏览器当场 REJECTED）：<https://aetherj.xin/trustgate/>  
> 仓库（60 秒可跑）：<https://github.com/jiangyilun666/trustgate>  
> 长文（为什么是"可重放的决策"，以及一整节"拦不住什么"）：<https://aetherj.xin/trustgate/article.html>
>
> 边界先说清楚：不是沙箱；只管经过它的 stdio 流量；重放不是形式化证明；证据里是完整参数（敏感）；demo key 不是生产密钥；v0.1 只支持 stdio，没有第三方审计。它不是标准。真实 server 要自己写一份"真实工具名"的策略（升级 server 后要同步）；数组参数要用 `regex` 规则；合成 demo 的工具是模拟的，真实实测用的是官方 filesystem server。
>
> 想请教做 MCP / Agent 平台的朋友：现在你们的准入 / 审计是怎么做的？"每个决定可被第三方重放"这件事，在你们那里有没有用？欢迎拿真实服务端来试，或者告诉我策略漏了什么。

**配图**：`screenshots/d-01-hero.png` + `screenshots/d-04-verify-tampered.png`

---

## 2) 掘金 / 知乎 / 公众号

**标题**：为什么 Agent 安全的下一个层，是"可重放的决策"

**摘要**：Agent 的工具调用正在被 MCP 统一，但"能不能做"的决定仍是各框架自己写日志。TrustGate 把决定做成协议级、可被第三方重算的证据：六层策略、审批绑定参数指纹、拦截不转发、回放验证。文中包含合成 demo 会话（11 调用）与官方 filesystem server 的真实客户端实测（`read_file(.ssh/id_rsa)` 被拦下、Node/Python 3/3 复现）、7 种篡改的拒绝结果、接入真实 server 前必撞的"工具名/策略"坑，以及一整节"拦不住什么"。

**正文**：直接使用 [`ARTICLE.md`](ARTICLE.md)（网页版 <https://aetherj.xin/trustgate/article.html>）。发布时保留"拦不住什么"整节，不要删。

---

## 3) X / Twitter（英文）

> Built TrustGate: a trust plane for MCP. One line in your MCP config + a policy keyed by your server's real tool names; no agent-framework changes.
>
> The catch I hit first: the synthetic demo policy uses names like `filesystem.read`, but the real official filesystem server uses `read_file`, `write_file`, `read_multiple_files`, … (9 tools in 0.2.0, 18 in 2.5.0). With `exposeOnlyListed: true` a name mismatch fails closed with `TOOL_NOT_ALLOWED` — so the real integration work is writing the policy for the real tool names. Template + real test included.
>
> Every `tools/call` gets a fixed-order decision (e-stop → catalog → arg red lines → cross-call taint → signed approval → allow). Denied or approval-pending calls are **never forwarded** to the MCP server.
>
> Approvals bind `sha256(tool + paramsFingerprint + policyDigest)` — change one byte and the approval is dead. Every decision lands in a hash-chained, Ed25519-signed evidence bundle.
>
> The part I'm most happy with: the verifier doesn't trust the gateway. It replays all decisions from the policy snapshot + calls + approvals. Node (`verify.mjs`), an independent Python stdlib verifier, and the browser demo all agree.
>
> Synthetic demo session: 11 calls → 3 allow, 6 deny, 2 approval_required. 11/11 decisions reproduced. 7 tamper cases → 7/7 rejected by both verifiers.
>
> Real-client test (standard stdio MCP client → gateway → official `@modelcontextprotocol/server-filesystem`, real disk I/O): handshake `secure-filesystem-server 2.5.0`, 18 real tools; `read_file("README.md")` allowed with real content; `read_file(".ssh/id_rsa")` → gateway `RED_LINE_DENIED` (client got JSON-RPC -32050, not a tool result — never forwarded); Node + Python: 3/3 decisions reproduced. Artifacts: https://github.com/jiangyilun666/trustgate/tree/main/demo/real-filesystem
>
> Live (click a tamper button): https://aetherj.xin/trustgate/ · Repo: https://github.com/jiangyilun666/trustgate · Spec + threat model in the repo.
>
> Honest limits: not a sandbox; only polices traffic through it; replay is not a formal proof; evidence holds raw args; demo keys; stdio-only v0.1; not audited, not a standard. Real servers need a policy written from their own `tools/list` (and an update when the server adds tools); array args need explicit regex rules. Feedback wanted — especially real MCP servers and policy bypasses.

**配图**：`screenshots/d-01-hero.png`、`screenshots/d-02-replay.png`、`screenshots/d-04-verify-tampered.png`

---

## 4) Show HN / Reddit

**Show HN 标题**：Show HN: TrustGate – a replayable trust plane for MCP tool calls

**正文**：
> I built TrustGate, a zero-dependency stdio proxy that sits between any MCP client and any MCP server. Point your MCP config at `trustgate wrap --policy ... -- <server>` and every tool call goes through six ordered checks: e-stop → catalog allowlist → red lines on arguments → cross-call taint → signed approval bound to exact parameters → allow.
>
> One thing I'd flag up front: the policy catalog is keyed by the wrapped server's **real tool names**. The synthetic demo policy says `filesystem.read`; the official filesystem server says `read_file`, `write_file`, `read_multiple_files`, … With `exposeOnlyListed: true` a mismatch fails closed (`TOOL_NOT_ALLOWED`), so wrapping a real server means writing a policy from its `tools/list` (I include a template for the official filesystem server and a real-client test).
>
> Key properties:
> - Denied / approval-pending calls are never forwarded to the server; `tools/list` is filtered to the policy catalog.
> - Approvals are Ed25519-signed, bound to `sha256(tool + paramsFingerprint + policyDigest)`, expire, and only become visible to calls made after they are issued (so replay is deterministic).
> - Every call produces a hash-chained receipt; the session produces a signed `evidence.json` with the policy snapshot, calls, receipts and approvals.
> - A verifier replays every decision from the policy snapshot + calls + approvals. There is a Node verifier, an independent Python stdlib verifier, and the same verifier runs in the browser demo. 7 documented tamper cases are rejected by both.
> - Real-client test against the official `@modelcontextprotocol/server-filesystem`: `read_file("README.md")` allowed with real disk content; `read_file(".ssh/id_rsa")` denied by the gateway (JSON-RPC -32050, never forwarded); 3/3 decisions reproduced by both verifiers. Artifacts: https://github.com/jiangyilun666/trustgate/tree/main/demo/real-filesystem
>
> Live demo (browser-side replay + tamper buttons): https://aetherj.xin/trustgate/ · Repo: https://github.com/jiangyilun666/trustgate
>
> Limits, stated plainly: it's not a sandbox and only polices the stdio channel it wraps; response content isn't inspected; replay is deterministic re-execution, not a formal proof; evidence keeps raw arguments; demo keys are committed for reproducibility; stdio-only v0.1; not audited. Policies are per-server and per-version; tool names/args change between versions, array args (e.g. `paths`) need their own regex rules, and `exposeOnlyListed: false` does not relax the catalog check.
>
> I'm looking for feedback from people running MCP servers/registries: does per-decision replayable evidence fit your review/compliance flow? What policy gaps do you see? Real configs or bypasses are very welcome.

**Reddit**：r/mcp（先看版规）、r/netsec（偏技术、把"Limits"放前面）。

---

## 5) 抖音 / 视频号（30–60 秒）

**口播**：
> "MCP 让 Agent 什么工具都能调。但这次调用该不该放行、凭什么放行、谁来证明？我做了个在线 Demo：一行配置拦在 MCP 路上——读 SSH key，红线拒绝；读完联系人再发邮件，序列拦截；写文件，等人签名批准；改一个字节，审批作废。每个决定都进签名证据。点一下篡改按钮——浏览器当场 REJECTED，Python 独立验证器也拒绝。链接在简介。"

**画面**：`https://aetherj.xin/trustgate/` 的会话回放 + 验证器篡改演示（屏幕录制 40 秒）。

---

## 发布节奏

| 时间 | 动作 |
| --- | --- |
| Day 1 上午 | V2EX「分享创造」；朋友圈 / MCP·Agent 开发群（Demo + hero 图） |
| Day 1 下午 | 掘金 / 知乎长文；保留"拦不住什么" |
| Day 2 | X 英文；晚上 Show HN；r/mcp |
| Day 2–3 | 抖音/视频号 45 秒录屏；评论区置顶链接 |
| Day 3–7 | 每天 30 分钟回复 + 把真实反馈写入 `docs/FEEDBACK.md`；优先修"看不懂"和"漏拦/误拦" |

## 追踪

- [ ] Demo 可点开：https://aetherj.xin/trustgate/ （回放 11 条、篡改 7 种、恢复 VERIFIED）
- [ ] 仓库：README / SPEC / THREAT-MODEL / CHANGELOG / 截图齐全；tag `v0.1.0` + Release
- [ ] 长文已发（保留"拦不住什么"）
- [ ] 收到第一批反馈：来源 / 原话 / 类型（接不上 / 漏拦 / 误拦 / 不知道能干嘛）→ `docs/FEEDBACK.md`

## 别做的（这一阶段）

- 不要用"世界第一 / 颠覆 / 最强 / 终极"这类词——安全团队会直接关掉页面；
- 不要隐瞒"不是沙箱 / 证据含原始参数 / 未经审计"；
- 不要在没有真实用户前谈收费。
