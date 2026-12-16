# 公开 ACP 生态对 Claude Code 的适配现状（调研）

> 调研日期：2026-12-15。方法：GitHub / npm 注册表 / ACP 官方规范站 / 适配器源码 tarball / 本机实测（Claude Code 2.1.181）。

## 一、核心结论

1. **Claude Code 的 ACP 适配器事实上只有一个官方实现**：`@agentclientprotocol/claude-agent-acp`（当前 0.117.1，Apache-2.0，活跃维护）。其余是它的 fork、旧名或其它语言重写。
2. **旧包 `@zed-industries/claude-code-acp` 已被 npm 标记 deprecated**（"renamed to @agentclientprotocol/claude-agent-acp"），最后版本停在 0.16.2。我们此前验证用的就是它。
3. **「会话不出现在 `claude --resume` 列表」是整个生态的已知问题，适配器侧无法解决**：
   - 官方适配器内部同样用 `@anthropic-ai/claude-agent-sdk`，落盘 `entrypoint: sdk-ts`
   - 上游 issue 已明确记录（见 §四）
   - ACP 维护者亦确认「没有内置列表能看到某项目的全部会话」
4. **没有 ACP 适配器用 pty 驱动交互式 TUI**（那才会产生 `entrypoint: cli`），所以生态里没有"让会话天然可见"的取巧路径。

## 二、适配器清单

| 名称 | 地址 | 语言 | 维护状态 | 驱动方式 | 落盘 entrypoint |
| --- | --- | --- | --- | --- | --- |
| **claude-agent-acp**（官方） | [agentclientprotocol/claude-agent-acp](https://github.com/agentclientprotocol/claude-agent-acp) | TypeScript | 活跃（2862★，2026-12 仍在发版） | SDK `query()` | `sdk-ts` |
| claude-code-acp（旧名） | [zed-industries/claude-code-acp](https://github.com/zed-industries/claude-code-acp) | TypeScript | **deprecated**，止于 0.16.2 | SDK `query()` | 实测字段缺失 |
| claude-code-acp-ts（过渡发布名） | npm `claude-code-acp-ts` | TypeScript | 0.99.3（2026-11） | SDK | `sdk-ts` |
| acp-adapter（Go 多后端） | [beyond5959/acp-adapter](https://github.com/beyond5959/acp-adapter) | Go | v0.3.8（2026-04） | spawn `claude -p --output-format stream-json` | `sdk-cli` |
| claude-code-acp（Python） | [yazelin/claude-code-acp-py](https://github.com/yazelin/claude-code-acp-py) | Python | v0.5.1（2026-03），停滞 | Python `claude-agent-sdk` | `sdk-py` |
| 各类 fork | claude-agent-acp-plus / nuwax fork 等 | TypeScript | 跟随上游 | SDK | `sdk-ts` |

**未找到**：`cc-acp` / `acp-claude` 独立仓库；Rust 重写的 Claude Code ACP 适配器；pty 驱动 TUI 的适配器。

## 三、ACP 协议层的能力（对产品选型有用）

- `session/list`（v1 可选能力 `sessionCapabilities.list`，`2026-03-09` 稳定；**v2 起声明 session 能力即必须支持**）用于枚举历史会话，支持 `cwd` 过滤与游标分页。
- `session/load`（`loadSession`）**必须回放全部历史**；`session/resume` **必须不回放**，只恢复上下文。
- `session/delete`、`session/set_title`、`session_info_update`、`session/close`、`session/options` 等配套方法齐备。
- 协议**不规定**历史存储位置/格式，也**没有** `entrypoint` 或"会话来源"概念；唯一扩展通道是 `_meta`（reverse-DNS 前缀）。
- 实测官方适配器的 `sessionCapabilities`：`additionalDirectories, close, delete, fork, list, options, resume, status, systemPrompt, title`；`configOptions`：`model, effort, fast, ultracode, mode`。

**关键**：官方适配器 `listSessions()` **不传 `includeProgrammatic`**，而 SDK 该参数默认 `true` —— 所以 **ACP `session/list` 是终端 picker 的超集**（实测能列出 `sdk-ts` 会话）。这是产品侧自建会话目录的正当依据。

## 四、同类问题的上游记录

| 来源 | 要点 |
| --- | --- |
| [anthropics/claude-code#84421](https://github.com/anthropics/claude-code/issues/84421) | 明确点名 SDK/ACP 会话被 picker 隐藏；`claude --resume <id>` 可用；指出"伪造 entrypoint 会连带切换 telemetry 与 agent 注册" |
| [anthropics/claude-code#42311](https://github.com/anthropics/claude-code/issues/42311) | v2.1.90 起 picker 不再显示 `claude -p` 与 SDK 会话，文档从未说明 |
| [agentclientprotocol/claude-agent-acp#1580](https://github.com/agentclientprotocol/claude-agent-acp/issues/1580) | ACP 维护者确认「没有内置列表能跨机看到某项目全部会话」 |
| [anthropics/claude-code#89077](https://github.com/anthropics/claude-code/issues/89077) | 逆向给出过滤谓词与集合 `{sdk-cli, sdk-ts, sdk-py}`；改 `entrypoint` 为 `cli` 的 workaround 已验证但"fragile" |
| [kzahel/yepanywhere#70](https://github.com/kzahel/yepanywhere/issues/70) | 过滤只看**首条**元数据记录；CLI 建的会话被产品 resume 后仍保留 `cli`，故仍可见 |
| [anthropics/claude-code#104989](https://github.com/anthropics/claude-code/issues/104989) | `claude -p` 会话在交互式续聊并重命名后依然被隐藏 |
| [claude-agent-acp#1048](https://github.com/agentclientprotocol/claude-agent-acp/issues/1048) | ACP 无 `rewind` 标准方法，Zed 的重整能力对外部 ACP Agent 全部隐藏 |
| [claude-agent-acp#1518](https://github.com/agentclientprotocol/claude-agent-acp/issues/1518) | `sdk-ts` 不在"attended 会话"白名单，idle compaction 不触发（实测 138 次中断 0 次压缩，成本上升） |

## 五、其它 Agent 的对照（判断这是不是"通病"）

| Agent | 是否有来源标记 | 是否默认隐藏非交互会话 | 有无官方开关 |
| --- | --- | --- | --- |
| **Claude Code** | `entrypoint`（sdk-cli/sdk-ts/sdk-py/cli/…） | **是** | **无**（feature request 仍 open） |
| **OpenAI Codex** | `ThreadSourceKind`（cli/vscode/exec/appServer/subAgent/unknown） | **是**（`thread/list` 省略 sourceKinds 视为仅交互式） | **有**：`codex resume --include-non-interactive`（[openai/codex#15339](https://github.com/openai/codex/pull/15339)） |
| Goose / Gemini / OpenCode / Qwen | 未见来源标记 | 未找到相关报告 | — |

**结论：这是"程序化创建的会话是否算作用户历史"的产品设计分歧，不是某个产品的 bug。** Codex 把它做成了显式 API 参数，Claude Code 做成了静默过滤。

## 六、对产品的建议

1. **不要指望"换 ACP"能解决可见性**——实测现行官方适配器落盘 `sdk-ts`，与环境变量覆盖（注入 `cli` 会变成 `sdk-cli`）一样都在过滤集合内。
2. **产品内自建会话目录**（ACP `session/list` 或 SDK `listSessions`），把"终端 picker 可见性"降级为能力差异，在 UI 给出 `claude --resume <id>` 的替代入口。
3. **不要改写 transcript 的 `entrypoint`**（私有格式、只认首条、易被上游改规则打脸）。
4. **升级到 `@agentclientprotocol/claude-agent-acp@0.117.1`** 以获取 `session/list`、`resume`、`fork`、`delete`、`title`、config options 等能力；此前"ACP 丢五项能力"的结论基于已废弃的 0.16.2，需重新评估。
5. 若要让会话在终端可见，唯一干净路径是推动上游提供开关（参考 Codex 的 `--include-non-interactive`）。
