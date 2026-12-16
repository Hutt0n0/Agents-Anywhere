# 测试执行报告 · 批次 2（L4 单用户主路径 + L5 故障注入）

**日期**：2026-12-16　**分支**：`chore/v3/self-hosting-and-security`　**基线**：`5b417c4d`

## 一、结论

批次 2 通过。**L5 故障注入 15/15 全部 PASS**，系统在每个组件被拔掉时都优雅降级并自愈；**L4 功能回归 27/27 PASS**，10 个功能域在真实部署上验证可用，单用户模式的开关**没有误伤自己的主路径**。

同时通过一个只读覆盖审计发现 **5 个「部署默认态零覆盖」缺口**，已补其中最关键的一批（7 个新测试）。

**本轮未发现新的 P0/P1 缺陷。**

## 二、L5 故障注入（15/15 PASS）

栈：`caddy + control + web + router + postgres + redis`，全部真实容器。

| 注入 | 断言 | 结果 |
|---|---|---|
| **Redis 停机** | `/auth/me` 仍可用（黑名单降级为仅版本校验） | ✅ 200 |
| | 连续 5 次请求**零 5xx** | ✅ 0 个 |
| | control 进程不崩溃 | ✅ 仍 Up |
| | Redis 恢复后自愈 | ✅ 200 |
| **PostgreSQL 停机** | 请求返回明确错误而非挂死 | ✅ 500（见观察 O-1） |
| | control 不进入崩溃循环 | ✅ 仍 Up |
| | PG 恢复后自愈 | ✅ 200 |
| **Router 停机** | `/mesh` 明确失败 | ✅ 502 |
| | **控制面 API 不受影响** | ✅ 200 |
| | Router 恢复后可用 | ✅ 426 |
| **超大请求体**（12 MB） | 被拒 | ✅ 413 |
| **深层嵌套 JSON**（5000 层） | 4xx 而非 500 | ✅ 400 |
| **6 个并发刷新同一 refresh token** | 恰好 1 个成功（原子性） | ✅ 200×1 / 共 6 |
| **4 个并发设备码轮询** | 恰好 1 个成功（单次消费） | ✅ 200×1 / 共 4 |

### 观察项

- **O-1（P3）**：PostgreSQL 不可用时返回 **500** 而非 **503**。语义上「依赖不可用」应该是 503（Service Unavailable，配合 `Retry-After`），500 表示「服务端 bug」，会误导客户端与监控。建议在 DB 异常上映射到 503。
- **O-2**：`/healthz` 在 PG 停机时仍返回 200。这是**正确的**——`/healthz` 是存活探针，`/readyz` 才是就绪探针（后者已按安全要求从公网下线）。此处无需改动。

## 三、L4 单用户主路径功能回归（27/27 PASS）

同样的真实栈 + 真实管理员账号。

| 域 | 验证项 | 结果 |
|---|---|---|
| **认证** | `/auth/me`、匿名 `/auth/config`、错误密码 401、无令牌 401 | ✅ 4/4 |
| **设备** | `/admin/devices`、`/devices/{id}`、`/auth/router-token`、不存在设备 404 | ✅ 4/4 |
| **设置** | `/admin/settings`、`/admin/users` | ✅ 2/2 |
| **会话与助手** | `/assistant/conversations`、`/assistant/encryption`、**SSE 握手** `/assistant/events` | ✅ 3/3 |
| **文件与云盘** | `/drive/entries`、`/drive/quota` | ✅ 2/2 |
| **模型凭据** | 读取可用、未配置时写入被拒 | ✅ 2/2 |
| **推送** | 未配置时注册被拒 | ✅ 1/1 |
| **MCP** | `/mcp/grants`、仅允许 DELETE（GET→405）、MCP 令牌不能调用户面 API | ✅ 3/3 |
| **单用户模式** | 分享端点 403、匿名注册 403 | ✅ 2/2 |
| **登出与失效** | 新令牌可用、登出、**登出后同一令牌立即 401**、其他会话不受影响 | ✅ 4/4 |

**关键结论**：`registration_open=false` + `device_sharing_enabled=false` 的部署下，**自己的设备/会话/文件/设置/MCP 全部正常工作**，只有分享与注册被拦——单用户模式没有误伤主路径。

## 四、端到端：真实 Connector 上线（新增验证）

批次 1 遗留的「Connector 真实接续」已在批次 2 补齐，用**非交互设备码流程**跑通：

```
aa-connector login start --server https://localhost --access-level full
  → user_code=YT6T-6F5P
POST /api/control/auth/device/claim {"user_code":"YT6T-6F5P"}  → 200 {"ok":true}
aa-connector login poll --wait                                  → status=approved, logged_in=true
aa-connector serve --rpc --port 18566                           → {"event":"ready",...}
aa-connector online --mode normal                               → online=true
```

实测结果：

| 检查 | 结果 |
|---|---|
| Connector 通过设备码登录为 `admin@local.test`（full 权限） | ✅ |
| 设备上线，`device_id=3d7076e8-...`，`connection=online` | ✅ |
| 服务器侧 `/admin/devices` 看到该设备（名称、归属正确） | ✅ 1 台 |
| 数据库 `devices` 表有对应行（`mode_hint=normal`） | ✅ |
| **`allow_cloud_mcp=false`**（Cloud MCP 默认关闭修复在真实部署生效） | ✅ |
| **ready 行不含 `admin_token`**（ready 行脱敏修复在真实部署生效） | ✅ |

**两个安全修复在真实部署上得到独立验证**，不只是单元测试。

### 环境坑（写入计划，避免误判为产品缺陷）

- `AA_CONNECTOR_SECRET_BACKEND=memory` **只适用于单进程测试**。`login` 与 `serve` 是两个进程，memory 后端下守护进程读不到令牌，注册时会报 `401 missing Bearer authorization header`。多进程 E2E 必须用 `AA_CONNECTOR_SECRET_BACKEND=plaintext` + 隔离 data-dir（不碰钥匙串）。
- 上一行所属的坑还导致：`online` 报 `not_running` 时不要急着怀疑产品——先确认 `serve` 守护进程在跑且用了同一个 data-dir。
- Caddy 内部 CA 需要 `NODE_EXTRA_CA_CERTS=<root.crt>` 才能被 Node 信任；**不要**用 `NODE_TLS_REJECT_UNAUTHORIZED=0`（本项目明令禁止）。

## 五、覆盖审计发现的 5 个缺口（已补 1 批）

只读审计（不跑测试）发现：**共享 fixture 把「部署默认关闭」的开关全打开了**，导致真实自托管用户会撞到的路径从没被测过。

| # | 缺口 | 严重度判断 | 本轮处置 |
|---|---|---|---|
| 1 | **推送未配置时的 503**（`push_not_configured`）——部署默认就是三路全空，真实用户必然撞到 | 高 | ✅ **已补测试** |
| 2 | **预览关闭态**（`previews_unavailable`）——部署默认 `enabled=False`，而 fixture 全开 | 高 | ✅ **已补测试** |
| 3 | 终端长输出截断（`max_chars` / `MAX_OUTPUT_CHARS`）零覆盖 | 中 | 待补 |
| 4 | S3 真实预签名零覆盖（测试全部用替身返回假 URL） | 中 | 待补 |
| 5 | `aamcp_` 令牌隔离只测了 3 条实现中的 1 条 | 中 | 待补 |

**补充说明**：审计判断 conftest 里 `registration_open=True` / `device_sharing_enabled=True` **不构成主路径盲区**——这两个值在服务端只有 4 个读取点，且全在分享/注册边界上，主路径根本不读它们。真正的风险是 `previews` 与 `push`，已在本轮补上。

### 新增测试（`server-v3/tests/test_deployment_default_state.py`，7 个）

从**部署默认配置**（而不是全开的 fixture）构造 app，断言真实用户会看到的答案：

- `test_deployment_defaults_are_the_closed_ones` — 默认值本身（防止有人把默认改回开启）
- `test_auth_config_reports_the_closed_capabilities` — `/auth/config` 报 `registration_open=false`、`device_sharing_enabled=false`、`needs_bootstrap=false`
- `test_sharing_endpoints_answer_capability_level_for_anonymous_callers` — 未认证也返回 403 `sharing_disabled`（而非 401）
- `test_push_registration_fails_loudly_when_nothing_is_configured` — `/push/subscription` 与 `/push/token` 均 503 `push_not_configured`
- `test_push_config_endpoint_reports_nothing_configured` — `/push/config` 不谎报「一切就绪」
- `test_previews_answer_unavailable_while_the_capability_is_off` — `POST /previews` → `previews_unavailable`
- `test_admin_settings_can_toggle_the_registration_switch` — 开关双向可用

## 六、测试结果

| 子系统 | 批次前 | 现在 |
|---|---|---|
| server-v3 | 280 | **287 passed** / ruff 干净 / 契约一致 |

（connector / web / desktop / v2 本批次未改动，沿用批次 1 结果：253 / 914 / 106 / 基线一致。）

## 七、待办（批次 3 候选）

1. **补齐剩余 3 个覆盖缺口**：终端长输出截断、S3 真实预签名、`aamcp_` 三条隔离路径
2. **O-1**：PG 不可用从 500 改为 503
3. **批次 3（L3 剩余场景）**：E2E-2 升级部署（旧库 → 新镜像）、E2E-3 混合版本（旧 Connector + 新 Server）
4. **批次 4**：L6 长稳 + 变异抽查复核 + 总报告
