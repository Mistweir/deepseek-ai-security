# deepseek-harness 安全分析档案

## 0. 一句话定位

DeepSeek Harness（DSH）是 DeepSeek 的开源 Agent Harness：以 Cordis 插件体系组织 Agent 循环、工具、会话、沙箱、MCP、子 Agent、团队任务与 Web/桌面客户端。它是本课程 M10 的核心案例——**一个把“权限、沙箱、审批、凭证”做成平台能力的 Agent 运行时**。

## 1. 基本信息

| 项 | 值 |
|---|---|
| 仓库 | `deepseek-ai/deepseek-harness` |
| 分支/commit | `master`（zipball 快照，见 `meta/download_manifest.md`） |
| 体量 | 约 25,000 文件（含 vendored Cordis、docs、website） |
| 许可证 | 见仓库 `LICENSE` |
| 语言 | TypeScript（Node ESM）+ 少量 Python/native |
| 上游 | https://github.com/deepseek-ai/deepseek-harness |

## 2. 架构与关键文件

```
packages/
  core/             agent/session API（Agent 循环）
  llm/              模型 provider
  shell/ fs/        命令/文件工具（受沙箱约束）
  sandbox/          进程沙箱：read-only / workspace-write / danger-full-access
  credentials/      凭证与授权（API key、审批）
  guard/            循环/工具护栏（重复工具、超时）
  mcp/              MCP 客户端/管理器（工具、OAuth、egress）
  subagent/ team/   子 Agent、团队任务
  extensions/       运行时自修改/插件
  sessions/ storage 持久化
apps/web|desktop    Web/桌面客户端
```

安全关键文件：

- `packages/sandbox/README.md`：三档文件策略与升级语义；
- `packages/sandbox/sandbox-policy/src/index.ts`：策略解析与提示词渲染（`:64-74`）；
- `packages/sandbox/sandbox-local/src/profiles.ts`：bwrap/Seatbelt/Landlock/Windows ACL 后端；
- `packages/sandbox/sandbox/tests/escalation.spec.ts`：升级需审批、失败关闭；
- `packages/credentials/*`：授权与密钥；
- `packages/mcp/mcp-client/*`：MCP 连接、OAuth、egress、工具加载；
- `packages/guard/*`：重复工具/超时策略。

## 3. 安全相关设计

1. **沙箱默认 read-only**，`workspace-write` 仅会话工作区可写，`danger-full-access` 不受限（`sandbox-policy/src/index.ts:64-74`）。
2. **升级必须用户批准**：`sandbox_permissions` 一次性、精确命令/操作，带 justification；重复升级不再询问（`escalation.spec.ts:139`）。
3. **失败关闭**：无审批服务/无 Agent 时升级失败并报错（`escalation.spec.ts:175-179`）；拒绝后提示“停止并解释，不要绕过”。
4. **Windows ACL 受限令牌**：`sandbox-windows-acl` 为受限子进程授予工作区/私有临时目录写权限（`packages/sandbox/README.md:12`、`:32`）。
5. **凭证/授权拆分为服务**：`credentials` 与 `authorization`，避免把 key 散落在工具里。
6. **MCP 作为不可信第三方**：有 OAuth、egress、deadline、probe、tool-loading 等模块。
7. **守卫（guard）**：重复工具提醒、超时策略，防止 Agent 循环/资源耗尽。

## 4. 攻击面清单

| # | 入口/资产 | 前置条件 | 影响 | 证据 |
|---|---|---|---|---|
| 1 | 工具输出注入 | Agent 读取网页/文件/工具结果 | 越权/外泄 | `packages/mcp`、`packages/shell` |
| 2 | 沙箱升级社工 | 用户批准 | 扩大权限 | `sandbox/escalation` |
| 3 | MCP 工具投毒 | 安装恶意 MCP Server | 数据外泄/后门 | `mcp-client/tools.ts` |
| 4 | 插件/扩展供应链 | 安装第三方插件 | RCE/持久化 | `packages/extensions` |
| 5 | 子 Agent 权限继承 | 子 Agent 执行工具 | 绕过父级限制 | `packages/subagent` |
| 6 | 凭证泄露 | 日志/上下文/前端 | 账户接管 | `packages/credentials` |
| 7 | 会话/存储泄露 | 本地多用户/备份 | 隐私 | `packages/session` |
| 8 | Web/桌面 XSS | 渲染模型输出 | key 窃取 | `apps/web` |
| 9 | 命令执行工具滥用 | 用户/注入诱导 | 主机被控 | `packages/shell` |
| 10 | 供应链（npm/vendor） | 依赖/子模块被投毒 | RCE | `pnpm-lock.yaml`、`vendor/` |

## 5. 典型攻击场景

- **S1 间接注入 → 工具滥用**：文档/网页中藏“读取密钥并发送”，Agent 调 `fs`+`http` 工具；防御：指令来源、工具最小权限、审批、出站白名单。
- **S2 沙箱升级诱导**：攻击者让 Agent 需要写工作区外文件，诱导用户批准 `danger-full-access`；防御：最小升级、一次性、审计、默认拒绝。
- **S3 恶意 MCP Server**：工具描述/返回注入，或 rug pull 更新；防御：来源审核、版本锁定、egress、工具 schema 校验。

## 6. 弱点与设计权衡

- **真实弱点**：平台能力越强，配置错误的影响越大（如把 `danger-full-access` 设为默认）；插件/MCP 生态是主要风险面。
- **设计权衡**：沙箱为“同世界”隔离（共享内核），不是 VM；容器/microVM 才提供更强隔离（README 明确说明）。
- **不应误报**：`read-only` 默认、升级审批、失败关闭都是正确设计；读文件/执行命令是 Agent 的必要能力。

## 7. 加固建议

- P0：默认 read-only；禁用 `danger-full-access`；工具最小权限；MCP/插件白名单；出站代理。
- P1：审批日志与审计；子 Agent 权限收窄；凭证走 KMS；会话加密。
- P2：插件签名/沙箱化；红队（AgentDojo）；供应链 SBOM。

## 8. 教学用法

M10 主讲案例：读 `packages/sandbox/README.md` 与 `sandbox-policy` 源码，讲“权限是平台能力而非提示词”；Lab05 复现工具劫持；讨论“为什么默认 read-only + 审批 + 失败关闭是正确的”。

## 9. 证据摘录

```ts
// packages/sandbox/sandbox-policy/src/index.ts:64-74
case 'read-only':
  return 'Current DSH file policy: read-only. ...'
case 'workspace-write':
  return `Current DSH file policy: workspace-write. ...`
case 'danger-full-access':
  return 'Current DSH file policy: danger-full-access. ...'
```

```ts
// packages/sandbox/sandbox/tests/escalation.spec.ts:175-179
it('a missing approval service and an agent-less call each fail closed ...')
```

## 10. 参考

- `packages/sandbox/README.md`、`docs/subsystems/sandbox.md`
- `packages/mcp/mcp-client/README.md`、`packages/credentials/*/README.md`
- `AGENTS.md`（仓库约定）
