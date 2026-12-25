# Security Self-Assessment — `trustgate`

> **日期**：2026-12-21（UTC 基线） · **分支**：`main` · **扫描时提交**：`59d545c2f0bb`（短哈希）
> **工具**：semgrep 1.190.0 · gitleaks 8.30.1 · trivy 0.77.0 · osv-scanner 2.8.0 · pip-audit 2.10.1（适用时）
> **性质**：自动化自检，**不是第三方审计、渗透测试、认证或 LLM 红队**。聚合报告（14 个仓库）：https://github.com/jiangyilun666/jiangyilun666/blob/main/SECURITY-REPORT.md

## 结果摘要

| 检查 | 结果 |
| --- | --- |
| semgrep（`p/security-audit`） | 0 |
| gitleaks（完整历史 + 工作区，redacted） | 0 条（复扫） |
| trivy（vuln + misconfig） | 0 漏洞 / 0 配置错误 |
| osv-scanner（lockfile/manifest） | N/A——未发现 OSV 支持的 lockfile/manifest（exit 128） |
| pip-audit（Python，隔离 venv） | N/A（无 pyproject.toml） |

## 发现与处置

- semgrep 0 / gitleaks 0 / trivy 0。没有 lockfile，OSV 找不到包源（exit 128）；npm 依赖审计覆盖有限。

- **0.3.0→0.4.0 深挖（2026-12-22）**：`--guard` 从同一份 policy 确定性派生 guard config（`src/guard-policy.mjs`；policy 加 `guard.allowedRoots`），`evidence.guard.source="policy"`，验证器重新派生并拒绝漂移（`E_GUARD_POLICY_DRIFT`）；`--guard-config` 保留为显式 `source=file`。gateway 的 guard 时钟钉在 receipt 时间戳，带过期时间的 guard rule 可确定性重放。**Python 现在独立重算 guard 纯决策**：`verifiers/guard_eval.py` 实现 omni-guard 0.5.0 `evaluate`（固定顺序策略/红线/自动审批/风险映射/配置派生），`verifiers/verify.py` 用它逐调用重算 guard verdict 与 `receipt.guard` 比对，再组合最终决定；**72 条 conformance vectors**（`verifiers/guard-vectors.json`，vendored JS 内核生成，Node/Python 双方逐条比对）与 policy→guard 派生一致性测试钉住语义。仍不在 Python 重放范围内：guard approval 状态机、audit/preview、MCP server、value-taint tracker（TrustGate 中 guard 的 taint tracker 为空；L4 tag taint 仍由 TrustGate 负责）。Demo 已切到 `--guard`：11 决策不变，Node/Python 11/11，7/7 篡改。42 tests。guard 形式化范围仍是 omni-guard 有限域有界验证（92,160 策略状态 / 12,592 审批序列），不是任意 MCP server/policy 的通用证明；0.4.0 仍是 preview、未审计（0.4.0 追加共享 tag-taint/72 vectors/42 tests，见下）。
- **0.5.0（2026-12-25）**：可插拔安全中间件（plugin API v1，RFC-0001）：`--plugin`/`--plugin-config`；进程外 JSON-lines 插件，manifest + entryDigest 校验、`tools:read`/`args:read` 最小权限、默认 1500ms 超时、fail-closed、`tools.list` 隔离与 `tool.call` deny/approve；layer 7 `PLUGIN_BLOCKED`/`PLUGIN_FAILED`，base deny 优先且不调用插件；`evidence.plugins` + `receipt.plugins`；Node/Python 验证器重算 manifest/config 摘要并重放**记录的 verdict 组合**，不重新执行外部插件（部署信任）；48 tests；`trustgate-middleware` v0.1.0 发布。插件不是沙箱；config/args 会进入证据/插件，不要放 secret。
- **0.4.0 追加**：共享 tag-taint——policy tags → guard `ActionDef.tags`；`policy.sequence` → guard 规则（`after`/`denyTags` → labels/`appliesTo.tags`）；gateway/Node/Python 把 session taints 传给 guard `setSessionLabels`；guard 用同一序列引擎重算 L4 tag taint，base L4 仍权威；guard value-taint tracker 仍为空；自定义 tag 规则/session labels 不在 omni-guard 符号模型中（只测试覆盖）；72 conformance vectors；42 tests；omni-guard 0.5.0（报告 digest b62ab9d2…）。
- 追加：启用 guard 时 MCP 层新增只读元工具 `trustgate_guard_attestation`（网关本地应答、不转发、不计入证据，暴露版本/source/configDigest 与 attestation digest/计数/scope；未启用时不出现，直接调用 L2 `TOOL_NOT_ALLOWED`）；新增 15 组有界组合矩阵测试（guard 只收紧、base deny 优先、坏审批不放行）与 `agent-default`/`filesystem-official`/自定义 policy 的 JS↔Python 派生全覆盖一致性；42 tests。
- 2026-12-22 复扫：semgrep 0、gitleaks 0、trivy 0、OSV N/A（无 lockfile，exit 128）；Security scan、Scorecard、Pages 部署均 success。

## 覆盖范围与限制

- 覆盖范围：semgrep（`p/security-audit` 规则）、gitleaks（完整 Git 历史 + 工作区，redacted）、trivy（依赖漏洞 + 配置错误；未启用 secret 扫描器，避免与 gitleaks 重复）、osv-scanner（lockfile/manifest）、pip-audit（仅 Python 项目、隔离 venv）。
- **没有做**：DAST、模糊测试、LLM/prompt-injection 红队、人工逐行审计、依赖升级的运行时回归；**不是第三方审计、不是认证、不是渗透测试**。
- 依赖覆盖受 lockfile 限制：仅 `omni` 提交了锁文件；Python 仓库只有 `pyproject.toml`（`pip-audit` 审计隔离环境里解析出的依赖）；多个 JS 仓库没有 lockfile，OSV/Trivy 可能找不到包源——"扫描无发现"不等于"依赖干净"。
- 规则库/漏洞库（semgrep registry、OSV、Trivy DB）会随时间变化，工具版本固定而**漏洞库快照不固定**，重跑结果可能变化。
- gitleaks 历史扫描包含测试夹具/生成物；已审阅的 `.gitleaks.toml` 允许项仅限测试材料（不得加入真实密钥）。
- trivy 没有复现 `omni` 的 pnpm 依赖告警，而 OSV-Scanner 复现了——不同工具对 lockfile 的覆盖不同；本报告以 OSV 结果为准。


## 复现

```bash
# Linux x86_64：安装固定版本工具（SHA-256 校验）并复扫
bash security/reproduce.sh --install

# 其他系统：按 security/README.md 安装相同版本后
bash security/reproduce.sh
```

输出在 `security/out/`（gitignored）；CI 工作流 `.github/workflows/security.yml` 每周与 push 时运行同一脚本，原始结果保留 14 天。更细的工具矩阵与聚合结论见 [aggregate report](https://github.com/jiangyilun666/jiangyilun666/blob/main/SECURITY-REPORT.md)。

---

*本报告由扫描结果 + 人工 triage 生成；如果数字、路径或处置有误，请开 issue 或发邮件到 3688079239@qq.com。安全漏洞请按 [SECURITY.md](SECURITY.md) 私下报告，不要在公开 issue 贴利用细节。*
