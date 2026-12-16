# Claude Code 会话接管与终端 resume 记录一致性验证

**结论：通过。** 通过 Agents Anywhere 接管一个已存在的 Claude Code 会话并对话后，用户回到终端 `claude -r <session-id>` 能完整看到这些操作记录，上下文连续、无断层、无分叉。

- 验证时间：2026-12-15
- 被测版本：`connector-v3` 3.0.0-beta.7、Claude Code 2.1.181、`@anywhere-labs/aap-adapter-claude` 0.1.0
- 接入方式：ACP / 原生 AAP 适配器（`resume: <native_session_id>`）

## 一、接管路径的关键实现

适配器在接管**已存在**会话时，走的不是新建会话，而是续接同一个原生会话（`.local-dev/probe/claude-adapter/package/dist/src/adapter.js:1142`）：

```js
...(st.exists ? { resume: st.nativeId ?? st.id } : { sessionId: st.id })
```

因此 AA 发送的消息由 `@anthropic-ai/claude-agent-sdk` 写入 Claude Code **自己的** transcript（`<config>/projects/<encoded-cwd>/<session-uuid>.jsonl`），与终端 CLI 共用同一份会话存储。

## 二、实测步骤与证据

测试用可写的 `CLAUDE_CONFIG_DIR`（复制的凭据，测完已删除），保证 AA 与终端 `claude` 读写同一会话库。

| 步骤 | 操作 | 证据 |
| --- | --- | --- |
| 1 | 终端创建基线会话，标记 `BASE-TERMINAL-111` | 生成 `d88cd3c8-….jsonl`，11 行 |
| 2 | AA 接管该会话（`claude:d88cd3c8-…`） | AAP `get_snapshot` 返回 1 个 turn，内容即基线 prompt → **历史被正确加载** |
| 3 | AA 发送 `AA-TAKEOVER-222` | `send` 返回 `outcome: started`，turn 2 完成 |
| 4 | 检查原生 transcript | 文件 11 → **16 行**，`AA-TAKEOVER-222` 命中 2 次，**同一 session id，未分叉** |
| 5 | 终端 `claude -r d88cd3c8-… -p "列出你在这个会话里见过的所有 marker"` | 回答 **`BASE-TERMINAL-111, AA-TAKEOVER-222`** → AA 的记录在 resume 上下文里 |
| 6 | 再次检查 | 同一文件增长到 23 行（终端 resume 也写回同一文件） |

最终 transcript 的真实交错记录：

```
user      | Remember this code: BASE-TERMINAL-111. Reply DONE-BASE.     ← 终端创建
assistant | DONE-BASE
user      | Remember this code: AA-TAKEOVER-222. …                     ← ★ AA 接管后发送
assistant | ACK-AA-TAKEOVER-222                                         ← ★ AA 收到的回复
user      | List every 'Remember this code' marker …                    ← 终端 resume 发送
assistant | BASE-TERMINAL-111, AA-TAKEOVER-222                          ← ★ 终端看见了 AA 的记录
```

## 三、附带确认的行为

- **双向一致**：终端写入的轮次，AA 在 Agent 进程重启（`agents restart claude`）重新水合后也能读到（AA 侧 turns 由 2 → 3）。
- **无分叉**：AA 与终端始终写同一个 `<session-uuid>.jsonl`，没有生成 fork 副本。
- **会话 id 稳定**：AA 的 AAP 会话 id 始终是 `claude:<原生 uuid>`，接管前后不变。

## 四、注意事项（不影响上述结论）

- AA 的内存水合是**快照式**的：会话在被接管或进程启动时水合一次，之后**不会**热监听 transcript 文件变化。因此终端在 AA 会话打开期间新写入的轮次，需要重启该 Agent 进程（或重新打开会话触发重新水合）后才会出现在 AA 里。反向（AA → 终端）没有这个问题，因为终端 resume 时总是重新读文件。
- 若 Claude Code 跑在**不可写**的配置目录下（例如受限沙箱），新轮次无法落盘，此时"终端 resume 看不到"属于环境问题而非产品缺陷——本次验证已通过可写目录排除该干扰。
