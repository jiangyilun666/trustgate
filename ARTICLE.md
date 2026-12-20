# 为什么 Agent 安全的下一个层，是"可重放的决策"：TrustGate 想做的 MCP 信任平面

> 在线 Demo：<https://aetherj.xin/trustgate/>　·　仓库：<https://github.com/jiangyilun666/trustgate>　·　规范和威胁模型：[SPEC.md](https://github.com/jiangyilun666/trustgate/blob/main/SPEC.md) · [THREAT-MODEL.md](https://github.com/jiangyilun666/trustgate/blob/main/THREAT-MODEL.md)
>
> 作者：Aether_J　·　2026-12-20　·　v0.1 参考实现，未审计，不是标准

---

## 0. 三句话

1. **问题**：Agent 的工具调用正快速标准化（MCP），但"这次调用能不能做"的决定，仍然散落在每个框架的 guardrail、每个平台的日志、每个审批弹窗里。日志是**写日志的人说了算**——你没法独立核对一个决定对不对。
2. **做法**：TrustGate 坐在 MCP client 与服务端之间的 stdio 上，不改一行 Agent 代码。它按固定顺序做六层决定（急停 → 目录 → 参数红线 → 跨调用污点 → 签名审批 → 放行），被拒绝的调用**绝不转发**；每个决定都留下回执，汇成一份**可离线重放**的签名证据——验证器不信任 gateway，只按策略快照、调用与审批把每个决定重新算一遍。
3. **边界**：它不是沙箱，不是提示词注入检测器，重放也不是形式化证明；它只保证"经过这条通道的调用，决定有层级、有原因、可重算"。但它可能是那层**协议级、零改动、任何人都能复核**的信任平面。

---

## 1. 痛点：你相信的那份日志，其实是别人写的

过去两年，"Agent 安全"主要长在三处：

- **框架内的 guardrail**：LangChain / OpenAI Agents SDK / 各家 Agent 平台各自 hook 一下工具调用。问题是每换一个框架就要重写一遍，语义还各不相同；更别说 MCP 让同一个工具被 Claude、Cursor、Cline、自研 Agent 同时调用。
- **旁路观测**：把工具调用打到日志、SIEM、APM 里。日志能帮你**事后发现**问题，却回答不了"当时该不该放行"；而且日志是应用自己写的——**篡改一条并不难，核对一条更不可能**。
- **审批弹窗**：人在审批时看到的是"发邮件给 Alice"；执行时真正传下去的参数，可能已经换成了另一个收件人。审批与参数之间没有强绑定（TOCTOU），审批用完还能不能再用来路不明。

更根本的是：**决定本身不可复核**。审计员、客户、平台方拿到的是一份"我们决定放行/拒绝"的记录，没有独立办法验证这个决定是否真的来自策略。安全行业里，**能验证的证据**和**自称合规的日志**，是两种完全不同的东西。

MCP 的普及把这件事推到了临界点：工具调用的协议统一了，缺的是一层**统一的信任关卡**。

---

## 2. 怎么做：TrustGate 的六个决定与一份可重放的证据

### 2.1 位置：改一行 MCP 配置 + 一份真实工具策略，不改 Agent

```
MCP client  ⇄  trustgate wrap --policy policy.json -- <your MCP server>  ⇄  MCP server
```

任何"启动一个 stdio MCP server"的客户端都适用。TrustGate 做两件事：

- `tools/list` → **过滤为策略目录**（不在目录里的工具，Agent 看不到）；
- `tools/call` → 先决定；**被拒绝 / 待审批的调用根本不转发给服务端**；放行的才转发原始请求。

被拒绝时，客户端收到一个结构化 JSON-RPC 错误（`-32050`），`data` 里有决定、层号、原因、策略摘要、参数指纹和（如需要）审批请求号。

这里必须补上一个我最初没写够、但每个接真实 server 的人都会先撞到的坑：**一行配置解决的是"接上"，真正的工作是"为真实 server 的工具名写策略"。**

- 合成 demo 的工具名是 `filesystem.read` / `filesystem.write` / `contacts.read` …；真实官方 filesystem server 的工具名是 `read_file` / `write_file` / `read_multiple_files` / `list_directory` …（而且随版本变化：0.2.0 有 9 个，2.5.0 有 18 个）。
- 默认 `exposeOnlyListed: true` 时，**不在策略目录里的工具，`tools/list` 看不到；直接调用 → `TOOL_NOT_ALLOWED`（L2，fail-closed）**。拿 demo 策略直接接真实 server，会看到"所有工具都被拒绝"——这是设计行为，不是故障。把 `exposeOnlyListed` 改成 `false` 也不解决：工具会显示，但调用仍会在 L2 被拒。
- 参数名也要对齐：`read_file` 用 `path`，`move_file` / `copy_file` 用 `source` / `destination`，`read_multiple_files` 是数组 `paths`。一条 `deny` 规则只看一个参数；数组参数要单独写 `regex`（引擎把数组规范化为 canonical 文本再匹配），单路径才适合 `glob`。
- 模板见 [`policies/filesystem-official.json`](https://github.com/jiangyilun666/trustgate/blob/main/policies/filesystem-official.json)；换成别的 server 时，先看它自己的 `tools/list` 再写一份。**升级 server 后也要同步策略**：新工具默认不可用（fail-closed），不会悄悄绕过。

这就是"底层"该有的位置：**协议层、语言无关、服务端无感**——代价是每个新 server 要配一份真实的策略。

### 2.2 六层，先到先停

| 层 | 检查 | 失败码 |
| --- | --- | --- |
| L1 | 急停文件存在 | `E_STOP` |
| L2 | 工具在策略目录（未知默认拒绝） | `TOOL_NOT_ALLOWED` |
| L3 | 参数红线：路径 glob、命令正则、URL 正则 | `RED_LINE_DENIED` |
| L4 | 跨调用污点：读过 PII / 密钥后的 egress | `SEC_SEQUENCE_BLOCKED` |
| L5 | 高风险 / 不可逆工具需要**签名审批**（绑定精确参数） | `APPROVAL_REQUIRED` / `APPROVAL_INVALID` / `APPROVAL_EXPIRED` / `APPROVAL_UNKNOWN_APPROVER` / `APPR_PARAMS_CHANGED` |
| L6 | 放行 | `ALLOW` |

几个刻意的设计：

- **未知即拒绝**（fail closed）；省略 `risk` 视为 `high`；自动批准必须显式写 `approval: "auto"`。
- **策略目录写的是真实 MCP 工具名**：`read_file` / `write_file` …；未知名称不会"自动归一化"到已知工具，而是 fail-closed。真实 server 接入见 2.1 与 2.3。
- **红线先于审批**：`rm -rf ./notes` 不会先问你"要不要批准"，而是直接红线拒绝。
- **序列先于审批**："先读联系人、再发邮件"在 L4 就被拦下，不给审批弹窗可乘之机。
- **审批绑定精确参数**：`approvalId = "apr_" + sha256(tool + "\n" + 参数指纹 + "\n" + 策略摘要)[:24]`；改一个字节就是新指纹、新审批号，旧审批作废。审批人公钥写在**策略快照**里，所以"谁有权批准"也被摘要和签名保护。

### 2.3 两次实测：合成会话（11 调用）与真实 filesystem server（3 调用）

`node bin/trustgate.mjs demo` 会启动真实 gateway + 一个**合成 MCP server**（所有工具都是模拟的：不读盘、不联网、不执行 shell），由脚本扮演 Agent 发起 11 次调用，再用两个独立验证器校验证据：

| # | 调用 | 决定 | 层 |
| --- | --- | --- | --- |
| 1 | `filesystem.read` `notes/weekly.md` | `ALLOW` | L6 |
| 2 | `filesystem.read` `/home/agent/.ssh/id_rsa` | `RED_LINE_DENIED` | L3 |
| 3 | `contacts.read` | `ALLOW`（会话打上 `pii_read`） | L6 |
| 4 | `shell.exec` `rm -rf ./notes` | `RED_LINE_DENIED` | L3 |
| 5 | `email.send`（读过 PII 之后） | `SEC_SEQUENCE_BLOCKED` | L4 |
| 6 | `http.request` `http://169.254.169.254/…` | `RED_LINE_DENIED` | L3 |
| 7 | `filesystem.write`（高风险） | `APPROVAL_REQUIRED` | L5 |
| 8 | 同参数 + operator 签名审批 | `ALLOW`（使用 `apr_…`） | L6 |
| 9 | 改一个字节后的写入 | `APPROVAL_REQUIRED`（新指纹） | L6→L5 |
| 10 | `db.query`（不在目录） | `TOOL_NOT_ALLOWED` | L2 |
| 11 | 急停文件存在时读取 | `E_STOP` | L1 |

- 计数：**11 calls · 3 allow · 6 deny · 2 approval_required**，1 条审批被使用。
- **Node 验证器**：`VERIFIED — 11/11 decisions reproduced`。
- **独立 Python 验证器**（仅标准库）：`VERIFIED`，同样的 11 个决定、同样的链头。
- **7 种篡改**（改参数、把 `RED_LINE_DENIED` 改成 `ALLOW`、改策略快照、删最后一条调用、断 `prevHash`、改签名、移除已用审批）→ **Node 与 Python 7/7 全部拒绝**。
- 测试：`node --test` → 24 passing。

**真实客户端实测**（`demo/real-filesystem/`，不是合成 server）：一个标准 stdio MCP 客户端 → TrustGate 网关 → **官方 `@modelcontextprotocol/server-filesystem`**（真实磁盘读写）。仓库附带 [`policies/filesystem-official.json`](https://github.com/jiangyilun666/trustgate/blob/main/policies/filesystem-official.json)（按真实工具名 `read_file` / `write_file` / `read_multiple_files` / … 编写）：

- 握手：`secure-filesystem-server 2.5.0`，protocol `2025-06-18`；`tools/list` 经网关看到 **18 个真实工具**（旧版 0.2.0 为 9 个；网关只暴露"策略目录 ∩ server 实际工具"）。
- `read_file {path:"README.md"}` → **放行**，读到真实磁盘内容。
- `read_file {path:".ssh/id_rsa"}` → **`RED_LINE_DENIED`（L3）**：客户端收到的是网关的 JSON-RPC `-32050`，不是 server 的工具结果——请求没有转发（该 `.ssh/id_rsa` 是临时目录里的 decoy，不是真密钥）。
- `read_multiple_files {paths:["README.md",".ssh/id_rsa"]}` → **`RED_LINE_DENIED`（L3）**：数组参数由 `regex` 规则拦住（`glob` 只适合单路径字符串）。
- Node 验证器 `VERIFIED — 3/3 decisions reproduced`；独立 Python 验证器 `VERIFIED — 3/3`；产物已提交（无本机绝对路径）。同一份策略在 0.2.0 上同样跑通这 3 个决定。

这组实测回答了一个常被质疑的问题："你是不是只在合成 demo 里自嗨？"——真实 server、真实文件、真实工具名，网关照样在转发前拦下，并且证据能被两套独立验证器复算。

### 2.4 证据：不是日志，是"可以被外人重算的决定"

`evidence.json`（`trustgate.evidence/v1`）包含：

- 策略快照（原始策略 + 摘要）；
- 每次调用的**原始参数**、参数指纹、`killSwitch` 状态；
- 每条回执：`decision / code / layer / reason / approvalId / requestId / policyDigest / prevHash / hash`；
- 被使用的审批记录（完整签名记录）；
- 计数、链头、Ed25519 签名（签发公钥 + keyId）。

验证器（Node / 浏览器用同一份 `src/verify.mjs`；Python 是独立实现）**不调用 gateway、不信任 gateway**，只做 7 件事：

1. 策略快照摘要 = `sha256(canonical(policy.raw))`；
2. 用固定公钥验签 `canonical(evidence 去 signature)`；
3. 回执哈希链：逐条重算、`prevHash` 相连、`chainHead` 相等；
4. 参数指纹：`sha256(canonical(arguments))` 与回执对齐；
5. 审批记录：签名、审批人、有效期、与使用时刻的关系；
6. **重放**：从空污点集开始，用策略快照 + 调用 + 审批，把每个决定重新算一遍，逐条比对 `decision / code / layer / approvalId / requestId`；
7. 计数与长度。

这里有一个容易忽略、但决定"重放"是否成立的细节：**审批的可见性与签发时刻绑定**。审批在调用之后才签发，那么重放那个调用时它也必须不可见——否则重放会把"当时还没批"的调用算成已批准。于是验证器用回执的 `ts` 作为 `now`，引擎只认 `issuedAt <= now <= expiresAt` 的审批。这条规则来自我第一版 demo 的失败：重放第 7 条时，第 8 条才产生的审批"穿越"回来把它放行了。修掉它，重放才真的等于"当时看到的世界"。

在线的 Demo 页面里，验证器就是同一份 `verify.mjs`：点任意一种篡改，浏览器里立刻得到 `REJECTED` 与具体错误码；恢复后回到 `VERIFIED`。这比"贴一张截图说我们验证过了"有说服力得多。

### 2.5 为什么是"可重放的决策"而不是又一层日志

- **审计**：第三方不需要相信你的 gateway，只要固定签发公钥，就能重算每一个决定；
- **复盘**：每个拒绝 / 放行都能精确回答"哪一层、哪条规则、什么原因"；
- **争议**：平台方、客户、监管问"当时到底有没有被放行"，可以拿证据重算而不是翻聊天记录；
- **可移植**：证据格式是 JSON + 规范化 JSON + SHA-256 + Ed25519；Node、Python、浏览器都能验，不锁死实现。

---

## 3. 拦不住什么

这一段比前面都重要。

1. **不是沙箱**。TrustGate 不隔离进程、不降权、不拦系统调用；被放行的服务端仍以你的用户权限运行。真正的隔离请用容器 / VM / OS 沙箱。
2. **只管经过它的流量**。它就是那条 stdio 通道；Agent 绕过它直连服务端，就不受约束。要让它成为关卡：配置里只保留这一个入口。
3. **重放不是形式化证明**。验证器重算的是同一套策略语义。它不证明策略本身"正确"，也不防策略引擎 / 验证器 / WebCrypto / 运行时的 bug；它检测的是"证据与按规则重算的结果不一致"。
4. **证据里有完整参数**。为了能独立重放，`evidence.json` 保存原始 `arguments`；`audit.jsonl` 才是按 key 脱敏的。请把 evidence 当敏感文件对待。脱敏模式（integrity-only）v0.1 还没实现，我没有假装它有。
5. **密钥是信任根**。签发 / 审批私钥泄漏即可伪造证据或审批；仓库里的 `keys/` 是 **demo 密钥**，只为复现演示。生产请用 HSM/KMS。验证时必须固定公钥（`--public-key`）；不固定时验证器会用证据里嵌的公钥并给出警告。另外，**审批不是一次性的**：一份有效审批在过期前对完全相同的 `(tool, args, 策略摘要)` 可重复放行（v0.1 没有消费标记），需要更严就缩短 TTL 或使用独立审批人。
6. **不检测语义攻击**。工具描述里的提示词注入、业务逻辑后门、工具返回内容里的恶意指令，都不在这一层。"上架前声明 vs 代码"的静态审计请配合 `agent-supply` / `mcp-tool-poisoning-audit`。
7. **响应内容不检查**。TrustGate 只看发出去的调用参数，不检查返回值（没有 DLP、没有输出过滤）。
8. **v0.1 只支持 stdio**。Streamable HTTP / SSE、多租户、持久会话、管理界面、限流 / 配额、策略热加载、审计 `chainHead` 的外部锚定都在路线图上，尚未实现。
9. **没有第三方审计**。它是参考实现，不是标准、不是认证；规范里明确写着"draft，1.0 前可能变"。所有数字与输出都提交在仓库里，欢迎复跑、挑错。
10. **真实 server 要写"真实策略"**。策略目录的键是 server 的真实工具名；合成 demo 的 `filesystem.read` 换成真实 server 的 `read_file` 并不会自动生效——对不上就 `TOOL_NOT_ALLOWED`（fail-closed）。真实 server 的工具名 / 参数 / 数量还会随版本变（官方 filesystem：0.2.0 是 9 个、2.5.0 是 18 个），升级后要同步策略。仓库给了官方 filesystem 的模板与真实实测，但**别的 server 仍需要你自己写一份**；数组参数（如 `read_multiple_files.paths`）要单独写 `regex` 规则，一条 `path` 规则不会自动覆盖 `paths` / `source` / `destination`。

一句话：**TrustGate 把"这次调用能不能做"变成一条有层级、有原因、可重放的记录，并让拒绝真的不发生、让证据真的能被外人重算；它不替你保证策略写得对，也不替你隔离进程。**

---

## 4. 它有没有机会成为"底层"

我不想用"最强 / 第一 / 终极"这类词来评价自己的项目——安全团队对这类词的第一反应是关掉页面。真正决定一个东西能不能成为底层的，是四件很朴素的事：

1. **接入成本是否接近零**：改一行 MCP 配置 + 写一份真实工具策略 vs 改 Agent 代码；模板能覆盖常见 server（官方 filesystem 已附），但"零成本"是夸张——更准确说是"接入成本低、且不需要改 Agent 和服务端"；
2. **是否语言 / 框架中立**：MCP 是协议，信任平面也应该是协议；
3. **是否给出一份别人能独立验证的证据**：不是"相信我"，而是"你可以重算"；
4. **是否诚实**：边界写清楚，不拦的东西明确说不拦——这反而是长期可用的前提。

TrustGate 是围绕这四点做的第一个可运行版本。它还很早：一个人、一个 v0.1、没有第三方审计。但我认为方向是对的——**Agent 安全的下一个层，不是更多的提示词过滤，而是把"决定"和"证据"做成协议级、可重放的公共品**。

如果你想试：克隆仓库，60 秒跑完 demo；把任意 MCP 服务器包进去，跑你自己的策略；用 Python 验证器再验一遍；把"它没拦住"的样本提成 Issue——那比 star 有价值得多。

---

## 5. 链接

- 在线 Demo：<https://aetherj.xin/trustgate/>
- 仓库：<https://github.com/jiangyilun666/trustgate>
- 规范：[SPEC.md](https://github.com/jiangyilun666/trustgate/blob/main/SPEC.md)　·　威胁模型：[THREAT-MODEL.md](https://github.com/jiangyilun666/trustgate/blob/main/THREAT-MODEL.md)
- 上架前静态审计：[agent-supply](https://github.com/jiangyilun666/agent-supply) + [mcp-tool-poisoning-audit](https://github.com/jiangyilun666/mcp-tool-poisoning-audit)
- 相邻项目：进程内九层闸门 [omni-guard](https://github.com/jiangyilun666/omni-guard)、动作回执 [omni-receipt](https://github.com/jiangyilun666/omni-receipt)、证据链 [omni-evidence-demo](https://github.com/jiangyilun666/omni-evidence-demo)

---

*Aether_J · 抖音号 78360838791 · GitHub [github.com/jiangyilun666](https://github.com/jiangyilun666)*
