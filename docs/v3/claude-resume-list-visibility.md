# AA 创建的 Claude Code 会话在终端 `claude --resume` 里的可见性

> **2026-12-15 修订**：本文早先版本结论为「改用 ACP 创建会话即可让会话出现在 `claude --resume` 列表」，**该结论已推翻**。经使用现行官方适配器 `@agentclientprotocol/claude-agent-acp@0.117.1` 复测，ACP 路径**同样不可见**。早先之所以可见，是已废弃包 `@zed-industries/claude-code-acp@0.16.2` 的落盘行为恰好没写 `entrypoint` 字段造成的副作用，不能作为产品依赖。

## 结论

**默认不可见。** 通过 AA 新建的 Claude Code 会话不会出现在终端 `claude --resume` 的列表里，但：

- 原生 transcript 完整存在（`~/.claude/projects/<cwd 编码>/<uuid>.jsonl`）
- `claude --resume <session-id>` 按 id 恢复**正常工作**，上下文完整
- **换 ACP 也一样不可见**（见 §2 实测）

## 一、根因：Claude Code 按 `entrypoint` 过滤列表

会话 transcript 的每条记录带 `entrypoint` 字段，取值由 CLI 按**调用方式**决定：

| 创建方式 | 落盘的 `entrypoint` | 在 `--resume` 列表 |
| --- | --- | --- |
| 终端交互式 `claude` | `cli` | ✅ 可见 |
| AA 原生适配器（`claude-agent-sdk` + `sessionId`） | `sdk-ts` | ❌ 被过滤 |
| `claude -p` | `sdk-cli` | ❌ 被过滤 |
| **现行官方 ACP 适配器 0.117.1** | **`sdk-ts`** | ❌ **被过滤** |
| 已废弃 zed 适配器 0.16.2 | **字段缺失** | ✅ 可见（副作用，不可依赖） |

过滤集合是 `{sdk-cli, sdk-ts, sdk-py}`。这已由上游 issue 的逆向分析与本地实测双重确认：

- [anthropics/claude-code#84421](https://github.com/anthropics/claude-code/issues/84421)：明确点名 Zed/ACP 线程被隐藏（`Session <id> filtered from /resume: entrypoint=sdk-ts`），且 `claude --resume <id>` 可用
- [anthropics/claude-code#42311](https://github.com/anthropics/claude-code/issues/42311)：v2.1.90 起 picker 不再显示 `claude -p` 与 SDK 会话，且**文档从未说明**
- [agentclientprotocol/claude-agent-acp#1580](https://github.com/agentclientprotocol/claude-agent-acp/issues/1580)：ACP 维护者确认「**没有内置列表能在每台机器上看到某项目的全部会话**」
- SDK 侧语义（`@anthropic-ai/claude-agent-sdk` 的 `ListSessionsOptions`）：`includeProgrammatic` 默认 `true`（SDK 消费者能看到自己的会话），而 **IDE 的 picker 传 `false` 以与终端 `/resume` 对齐**

## 二、为什么「换 ACP」解决不了（实测）

在 Claude Code **2.1.181** 上，用现行官方适配器 `@agentclientprotocol/claude-agent-acp@0.117.1` 走原始 ACP 协议建会话：

```
initialize → sessionCapabilities: { additionalDirectories, close, delete, fork,
             list, options, resume, status, systemPrompt, title }
session/new → 61a6df75-…（configOptions: model, effort, fast, ultracode, mode）
session/prompt → 正常回复
```

transcript 落盘结果：

```
user     | ep=sdk-ts | Remember this code: …
assistant| ep=sdk-ts | ACK-…
```

同目录 `claude --resume` → **No conversations found in this project**。

### 环境变量覆盖也无效（实测）

试图用 `CLAUDE_CODE_ENTRYPOINT=cli` 注入给适配器进程：

```
落盘值 → sdk-cli（CLI 按调用方式自行覆盖了传入值）
picker → 仍然 No conversations found
```

注意 `sdk-cli` **同样在过滤集合内**，所以这条路彻底走不通。`claude -p` 加同样环境变量也是 `sdk-cli`。

## 三、可用的方案

### 方案 1（推荐）：产品侧自建会话目录，不依赖 CLI picker

- 用 SDK 的 `listSessions({ dir })`（ACP 适配器内部也是它）或 ACP 的 `session/list` 枚举会话。
- **实测 ACP `session/list` 能列出 `sdk-ts` 会话**（含标题与时间），即它是终端 picker 的**超集**：

```
session/list → count = 1
  - 7ae1bfd1-… | "ACP2-OFFICIAL-111" | 2026-12-15T03:17:54Z
```

- 恢复用 session id（`claude --resume <id>` 或 ACP `session/load` / `session/resume`）。
- 配合 UI 提示：「该会话由 Agents Anywhere 创建，终端 `claude --resume` 默认不列出；可用 `claude --resume <id>` 打开」。

### 方案 2：落盘后归一化 `entrypoint`（不推荐）

社区验证过把首条记录的 `entrypoint` 改成 `cli` 即可让会话出现（[#89077](https://github.com/anthropics/claude-code/issues/89077)、[yepanywhere#70](https://github.com/kzahel/yepanywhere/issues/70)）。但这篡改 Claude Code 私有格式、只认首条记录、且会被上游改规则打脸。

### 方案 3：向 Claude Code 提 feature request

参考 Codex 的做法：`thread/list` 有 `sourceKinds` 参数，`codex resume --include-non-interactive` 是官方开关（[openai/codex#15339](https://github.com/openai/codex/pull/15339)）。Claude Code 目前无对应开关（#84421 仍 open）。

## 四、附带发现：官方 ACP 适配器能力远超前代

实测 `sessionCapabilities` 含 `list`、`resume`、`fork`、`delete`、`close`、`title`、`options`、`status`，`configOptions` 含 **model / effort / fast / ultracode / mode**。

即：早前「ACP 会丢掉 steer / rewind / 斜杠命令 / effort」的结论建立在**已废弃的 0.16.2** 上，不可作为选型依据；升级到现行版本后需重新评估（`rewind` 在 v1 仍无标准方法，见 [claude-agent-acp#1048](https://github.com/agentclientprotocol/claude-agent-acp/issues/1048)）。

另外 `@zed-industries/claude-code-acp` 已被 npm 标记 deprecated：

> This package has been renamed to `@agentclientprotocol/claude-agent-acp`.

## 五、复现脚本

- `.local-dev/probe/raw-acp2.mjs`：原始 ACP 客户端（initialize → session/new → session/prompt），用于检查落盘 `entrypoint`
- `.local-dev/probe/acp-session.mjs`：经 AA connector 注册自定义 ACP Agent 并建会话
