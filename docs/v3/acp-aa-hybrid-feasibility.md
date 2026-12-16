# 可行性验证：ACP 建会话 → AA 接管（混合方案）

**结论：技术上可行，但不解决原始问题，且有 4 个必须处理的工程缺口。**

- 验证日期：2026-12-15
- 环境：Claude Code 2.1.181、`@agentclientprotocol/claude-agent-acp@0.117.1`、`connector-v3` 3.0.0-beta.7
- 方法：原始 ACP 客户端建会话并跑首个任务 → AA（原生 AAP 适配器）按同一 session id 接管

## 一、方案定义

用户在 AA 里发起新会话时：
1. 先用 ACP 创建会话并投递用户的首条 prompt，跑完首个任务；
2. 待该轮结束（或 ACP 进程关闭）后，AA 以**同一个 session id** 接管；
3. 之后所有操作都走 AA（原生 AAP 适配器）。

## 二、实测结果：核心链路成立

### 2.1 ACP 建会话并跑首个任务 ✓

```
session/new   → 52ed5caa-5935-4e7a-b052-c56b267cbdb4
session/prompt → "Remember this code: HYBRID-ACP-1. Reply with exactly DONE-1."
              → DONE-1
```

### 2.2 AA 按同一 id 接管，上下文完整 ✓

AA 发送「列出之前让你记的所有 code」，模型回答引用了 ACP 阶段的标记：

```
Codes you asked me to remember so far:
1. HYBRID-ACP-1        ← ACP 阶段写入的
2. HYBRID-AA-2         ← AA 阶段写入的
```

### 2.3 transcript 连续、无损坏 ✓

同一个 `<uuid>.jsonl` 文件内，两个写入方的轮次按序共存（50 行，逐行 JSON 解析 0 失败）：

```
user      | Remember this code: HYBRID-ACP-1 …        ep=sdk-ts   ← ACP
assistant | DONE-1                                     ep=sdk-ts
user      | List every code … remember HYBRID-AA-2 …    ep=sdk-ts   ← AA
assistant | 1. HYBRID-ACP-1  2. HYBRID-AA-2  DONE-2     ep=sdk-ts
```

## 三、缺口 1（最关键）：不解决原始的可见性问题

混合方案的会话，`entrypoint` 仍是 `sdk-ts`（ACP 与 AA 都走 Claude Agent SDK），所以在终端：

```
$ claude --resume
Resume session
No conversations found in this project.
```

**这个方案无法让会话出现在 `claude --resume` 列表里。** 如果方案的目的是解决可见性，这条路不通（详见 [claude-resume-list-visibility.md](claude-resume-list-visibility.md)）。

## 四、缺口 2：AA 的会话列表有发现延迟

- ACP 建完会话后，AA 的 `getSessions` **不含**该会话，`refreshSessions` 也不含。
- **但重启 claude agent（重新水合）后就能看到**：列表从 55 → 57 条，两条 ACP 会话都在，且带自动生成的标题：

```
claude:52ed5caa-… | "HYBRID-ACP-1 code"
claude:d2d670fe-… | "CONFLICT-ACP-1 reminder"
```

即：**只是时效性问题**。要做到「无感」，需要在 ACP 阶段结束后触发 AA 侧对单个 agent 的会话重扫描（而不是重启进程）。

## 五、缺口 3：无写入冲突保护（本次未损坏，但属未定义行为）

- 让 ACP 进程**保持存活**，AA 同时向同一会话 `send`：**AA 侧无报错**，`outcome: started`，且真的写入了 transcript。
- 本次 transcript 未损坏，两轮都在。
- 风险：Claude Code 有 writer registry（`session <id> already has an active writer`），但本场景未触发。**两个进程同时写同一 JSONL 属未定义行为**，不能依赖"看起来没坏"。
- 工程要求：接管前**必须确保 ACP 进程已退出**（或至少其该会话的 query 已关闭），并做等待/重试，不能"投递即接管"。

## 六、缺口 4：接管可能注入一行多余轮次

第一次测试中出现：

```
user      | Continue from where you left off.
assistant | No response requested.
```

第二次测试（AA 在 ACP 进程仍存活时写入）**没有**出现。说明它与 ACP 进程的关闭时机有关，不是必然发生，但**一旦出现会污染用户体验**（用户在时间线里看到一句莫名其妙的话）。

需在实现中定位触发条件并规避（例如接管前确认上一轮已正常 `end_turn`、不要在上游会话仍 open 时关闭 stdin）。

## 七、结论与建议

### 可行性判定

| 维度 | 结论 |
| --- | --- |
| 会话能在 ACP 侧创建并跑完首任务 | ✅ 可行 |
| AA 能接管同一 session id 并延续上下文 | ✅ 可行 |
| transcript 一致性 | ✅ 可行（顺序无关，但需单写者） |
| 解决终端 `--resume` 可见性 | ❌ **不能** |
| 「无感」体验 | ⚠️ 需额外工程（发现延迟 + 多余轮次 + 单写者约束） |

### 如果目标是「让用户能在终端看到会话」

**这个方案无效**。唯一干净路径见 [claude-resume-list-visibility.md](claude-resume-list-visibility.md)：产品内自建会话目录（ACP `session/list`），或推动上游加开关。

### 如果目标是「能力配合」——需要重新定义收益

因为现行 ACP 适配器的能力已接近原生（实测 `sessionCapabilities` 含 list/resume/fork/delete/close/title/options，`configOptions` 含 model/effort/fast/ultracode/mode），**ACP 首轮并不比 AA 首轮多出什么**。反而 AA 侧有 `steer`、`rewind`、`run_command` 等 ACP 路径缺失的能力。

所以混合方案目前**没有明确的收益点**，却引入 4 个缺口。建议：

1. **不要为了「可见性」做这个混合方案**（无效）。
2. 若未来 ACP 侧出现 AA 没有的能力（例如某些 Agent 只有 ACP 通道），再做混合，且按以下约束实现：
   - 严格单写者：ACP 会话关闭后再接管，接管前轮询确认 writer 释放；
   - 接管后立即触发该 agent 的会话重扫描，保证列表立刻可见；
   - 监控并规避「Continue from where you left off.」注入；
   - 把 `entrypoint` 差异作为能力差异呈现给用户，而不是承诺终端可见。

## 八、复现脚本

- `.local-dev/probe/hybrid.mjs`：ACP 建会话 + 首任务 → 关 ACP → AA 接管并验证上下文
- `.local-dev/probe/hybrid-conflict.mjs`：ACP 进程存活时 AA 并发写入的冲突/完整性检查
