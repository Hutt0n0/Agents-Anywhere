# 用自定义 `CLAUDE_CODE_ENTRYPOINT` 让 AA 会话在终端可见（已验证可行）

**结论：可行，且不需要修改任何 SDK / 适配器代码。** 只需让 AA 启动的 `claude` 子进程带上一个**非 `sdk-*` 的自定义 `CLAUDE_CODE_ENTRYPOINT`**（例如 `agents-anywhere`），会话就会出现在 `claude --resume` 列表里，终端可按 id 正常 resume。

- 验证日期：2026-12-15
- 环境：Claude Code 2.1.181、`@agentclientprotocol/claude-agent-acp@0.117.1`、`connector-v3` 3.0.0-beta.7

## 一、机制

Claude Code 给 transcript 每条记录写 `entrypoint`，`claude --resume` 的列表过滤条件是：**`entrypoint` ∈ `{sdk-cli, sdk-ts, sdk-py}` 的会话隐藏**（其余值、或字段缺失，都显示）。

- SDK 的行为（源码）：`if (!env.CLAUDE_CODE_ENTRYPOINT) env.CLAUDE_CODE_ENTRYPOINT = "sdk-ts"` —— **只在未设置时填默认值，不覆盖外部传入的值**。
- 因此给子进程设一个**自定义值**即可绕过过滤。

### 关键陷阱：`cli` 不行

| 设置值 | 实际落盘 | picker |
| --- | --- | --- |
| 未设置 | `sdk-ts` | ❌ 隐藏 |
| `cli` | **`sdk-cli`**（被 CLI 改写） | ❌ 隐藏 |
| `agents-anywhere` | `agents-anywhere` | ✅ **显示** |
| `claude-desktop` | `claude-desktop` | ✅ **显示** |

即：**必须用非 SDK、也非 `cli` 的自定义值**；CLI 会把 `cli` 在非交互场景下归一化成 `sdk-cli`。

## 二、实测证据

### 2.1 受控 A/B（同脚本、同环境，只换适配器版本）

| 适配器 | `entrypoint` | picker |
| --- | --- | --- |
| `@zed-industries/claude-code-acp@0.16.2`（已废弃） | 字段缺失 | ✅ `❯ Remember this code: AB-OLD-1…` |
| `@agentclientprotocol/claude-agent-acp@0.117.1` | `sdk-ts` | ❌ `No conversations found` |

结论：0.16.2 之所以「能看见」，是老 SDK 不写该字段的**副作用**，不可依赖。

### 2.2 自定义 entrypoint 直接驱动官方适配器

```
CLAUDE_CODE_ENTRYPOINT=agents-anywhere → 落盘 agents-anywhere → picker ❯ EP-CUSTOM-1 code ✓
CLAUDE_CODE_ENTRYPOINT=claude-desktop  → 落盘 claude-desktop  → picker ❯ EP-DESKTOP-1 code ✓
```

### 2.3 完整产品路径（AA connector 带该环境变量）

```
connector 启动时 export CLAUDE_CODE_ENTRYPOINT=agents-anywhere
→ AA 建会话 claude:1dd1cb80-…
→ 落盘 entrypoint: ['agents-anywhere']
→ claude --resume 列表: ❯ Remember this code: AA-EP-777… 5 seconds ago ✓
→ 终端 claude -p --resume 1dd1cb80-… "之前让我记的 code 是什么"
   → AA-EP-777 ✓（上下文完整）
```

### 2.4 环境变量能到达子进程

`@anywhere-labs/aap` 的 `sanitizeChildEnv` 是**极简黑名单**：

```js
export function sanitizeChildEnv(base = process.env, overlay) {
    const env = { ...base, ...(overlay ?? {}) };
    delete env.ELECTRON_RUN_AS_NODE;
    return env;
}
```

只删 `ELECTRON_RUN_AS_NODE`，其余全部透传 —— 所以自定义 `CLAUDE_CODE_ENTRYPOINT` 能到达 `claude`，**无需改 SDK 或适配器**。

## 三、为什么「改 SDK 代码」是过度方案

用户原设想是改 0.117.1 依赖的 SDK 源码。实测表明不必：

- SDK 只在变量**未设置**时填 `sdk-ts`，不会覆盖外部值；
- 所以只要在**启动 connector 的进程环境**里设好该变量（或在 agent 的 `env` 里设置），效果等同于改 SDK；
- 不 fork 依赖的好处：随上游升级不用维护补丁。

成本对比：

| 方案 | 维护成本 | 风险 |
| --- | --- | --- |
| 设环境变量（推荐） | 零 | 依赖 `entrypoint` 语义稳定（未文档化） |
| fork SDK / patch dist | 每次升级需重打补丁 | 同上 + 补丁漂移 |

## 四、剩余风险（上线前必须评估）

1. **未文档化的内部契约**：`entrypoint` 的取值集合与过滤规则都不在 Claude Code 公开文档里（上游 issue [#84421](https://github.com/anthropics/claude-code/issues/84421) 是逆向 + 观察得出）。上游随时可能变更。
2. **行为副作用**：社区报告（[agent-orchestrator#8342](https://github.com/OrchestratorInc/agent-orchestrator/pull/8342)）指出，非 SDK 的 client name 可能让 Claude 启用 artifact 类工具（约每会话 +10K tokens）并影响遥测归类。本次测试未观测到功能异常，但**未测量 token 成本差异**，需专门对比。
3. **`claude-desktop` 这类"冒名"值不推荐**：虽然能进「attended 会话」白名单（顺带修复 idle compaction 不触发的问题，[#1518](https://github.com/agentclientprotocol/claude-agent-acp/issues/1518)），但语义上是伪装成另一客户端，可能触发桌面端专属行为。**建议用中性自定义值**（如 `agents-anywhere`）。
4. **`entrypoint` 只影响列表可见性**，不影响 `claude --resume <id>` —— 那条路本来就通。

## 五、落地建议（未实施，仅方案）

1. Connector 启动时（或 agent spec 的 `env`）设置 `CLAUDE_CODE_ENTRYPOINT=agents-anywhere`，默认开启；提供开关以便上游变更时快速回退。
2. 用**能力/配置**表达，而不是硬编码：若检测到 `entrypoint` 过滤规则变化（例如列表里又看不到），自动回退到「产品内自建会话目录」路径。
3. 加一条回归测试：建会话 → 断言 transcript 首条 `entrypoint` 不是 `sdk-*` → 断言 `claude --resume` 列表包含该 id。
4. 补一次 token 成本对比（设置 vs 不设置），确认无显著回归。

## 五·补：Claude Code 2.1.347 复验（2026-12-15）

`entrypoint` 语义未文档化，故在**升级后的最新版**上重做了全套验证。本机 Claude Code 由 2.1.181 升级到 **2.1.347**（npm 全局目录 `/usr/local` 需 sudo，改用 `npm install -g --prefix ~/.local` 装到 `~/.local/bin/claude`，这正是 Connector 的 `CLAUDE_INSTALL_FOLDERS` 回退目录；也可用 `CLAUDE_CODE_EXECUTABLE` 显式指定）。

| 验证项 | 2.1.181 | **2.1.347** |
| --- | --- | --- |
| 默认（不设变量）落盘值 | `sdk-ts` | **`sdk-ts`**（不变） |
| `CLAUDE_CODE_ENTRYPOINT=agents-anywhere` 落盘值 | `agents-anywhere` | **`agents-anywhere`**（被保留，不变） |
| 默认会话出现在 picker | ❌ 否 | ❌ 否（文案变为 "No sessions in this project yet"） |
| 自定义值会话出现在 picker | ✅ 是 | ✅ **是** |
| AA 完整路径（connector 带该变量） | ✅ 落盘 `agents-anywhere`、picker 可见、终端 resume 正常 | ✅ **同上**（`program: ~/.local/bin/claude`、`version: 2.1.347`） |

2.1.347 上的实测原始结果：

```
A 默认       → entrypoint: ['sdk-ts']            → picker: No sessions in this project yet
B 自定义值   → entrypoint: ['agents-anywhere']   → picker: ❯ V2-CUSTOM-1 code
AA 完整路径  → entrypoint: ['agents-anywhere']   → picker: ❯ AA-V2-347   6 seconds ago
              终端 claude -p --resume <id> → 回答 AA-V2-347（上下文完整）
```

**结论：方案在最新版上依然成立，机制未变。** 但注意这是**两个版本的一致观测**，不等于上游承诺；仍需保留「检测到规则变化就回退到自建会话目录」的兜底。

## 六、落地实现（已完成）

改动位于 `connector-v3/src/runtime/agents/agent-process.ts`：

- 新增导出常量 `CLAUDE_CODE_ENTRYPOINT = "agents-anywhere"` 与 `claudeChildEnv(env)`；
- Claude 启动分支由 `const env = resolvedEnv` 改为 `const env = claudeChildEnv(resolvedEnv)`，仅在 `CLAUDE_CODE_ENTRYPOINT` 为空时注入该标签；
- 用户显式设置的任何值（含 `sdk-ts`）都原样保留，不做覆盖；
- 该标签只加在 Claude 子进程上，不污染 Codex / Antigravity / WorkBuddy 等其它 Agent 的环境。

回归测试：`connector-v3/tests/s3a-aap-hub-and-agents.test.ts` 新增
「claudeChildEnv tags sessions as agents-anywhere so claude --resume keeps listing them」，
覆盖四种情形：未设置时注入、不修改入参、显式值优先、空白值按未设置处理。

验证记录（Claude Code 2.1.181 与 2.1.347 均通过）：

```
未设置任何环境变量（纯代码路径）
  → 落盘 entrypoint: ['agents-anywhere']
  → claude --resume: ❯ Remember this code: FIX-OK-1. … 7 seconds ago   ✓

显式 CLAUDE_CODE_ENTRYPOINT=sdk-ts
  → 落盘 entrypoint: ['sdk-ts']（用户选择被尊重）                       ✓

connector-v3 全量：213 tests / 210 pass / 3 skipped（Windows 专用）/ 0 fail
```

## 六、复现脚本

- `.local-dev/probe/ep-probe.mjs`：以指定 `CLAUDE_CODE_ENTRYPOINT` 通过 ACP 建会话并打印 session id
- `.local-dev/probe/ab-probe.mjs`：受控 A/B（同一脚本只换适配器包路径）
- `.local-dev/probe/hybrid.mjs` / `hybrid-conflict.mjs`：ACP→AA 混合交接验证
