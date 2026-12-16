# 自托管缺陷修复记录（server-v3 / web-v3 / connector-v3）

> 范围：按用户要求只处理**服务端、Web 端、Connector**（含 orches-cli）；桌面端与移动端未纳入。
> 依据：[自托管可用性缺陷清单](self-hosting-defect-audit.md)。每条修复都有实证输出与回归测试。

## 一、修复总览

| 编号 | 缺陷 | 严重度 | 模块 | 验证方式 |
| --- | --- | --- | --- | --- |
| B1 | Docker 默认部署「添加设备」生成的 CLI 命令是空 `--server` | 高 | web-v3 | 单测 6 例 + 真值复现 |
| B3 | Go `orches login --server <裸域名>` 必然 400 | 高 | connector-v3 + orches-cli | 真实 Go CLI 前后对照 |
| M7 | Go CLI 错误泄漏截断的原始 JSON、退出码 1 | 中 | orches-cli | 真实 CLI 输出 |
| M6 | `AA_SERVER_URL` 提示在守护进程运行时是死路 | 中 | connector-v3 | live 模式 A/B 实测 |
| L7 | 纯路径 `--server /api/control` 被当成主机 `https://api/control` | 低 | connector-v3 | 单测 |
| L6 | dsh 智能体 `website` 返回 `""` 而非 `null`（`??` 不穿透空串） | 低 | connector-v3 | 单测 |
| L16 | `DEFAULT_CLOUD_SERVER_URL` 死再导出 | 低 | connector-v3 | typecheck |
| B7 | OIDC 异常时 `/auth/config` 每次卡 10s、返回 200 全 null、无信号 | 高 | server-v3 | 挂起 IdP 实测 3.02s→0.00s |
| M8 | `PUBLIC_ORIGIN` 为空时绝对 URL 取自请求 `Host` 头 | 中（安全） | server-v3 | 伪造 Host 实测被忽略 |
| M9 | 默认信任全部私网 → `X-Forwarded-For` 可绕过限流 | 中（安全） | server-v3 | 默认值收窄 |
| L1 | CORS 空值 = 全放开 + 回传凭据 | 低（安全） | server-v3 | 三种配置实测 |
| M13 | `tls_ask_secret` 为空时 tls-ask fail-open | 中（安全） | server-v3 | 改为 fail-closed |
| M10 | 推送未配置时注册接口仍返回 200 成功 | 中 | server-v3 | 改为 503 |
| M12 | 停用 Tokens 后存量连接仍返回明文密钥、断开时仍向旧站点 revoke | 中 | server-v3 | 与 README 承诺对齐 |
| L2 | `NotConfiguredError` 默认 code 是死代码 | 低 | server-v3 | 改为强制显式 code |
| L3 | 只设 `TOKENS_CLIENT_ID` 被接受（`configured=false` 但 client_id 非空） | 低 | server-v3 | 启动报错 |

## 二、关键修复说明

### B1 · 空 `--server`（web-v3）

新增 `resolveCliServerOrigin()`：绝对地址原样保留并剥掉 `/api/control` 后缀；相对路径（Docker 默认的 `/api/control`）用 `window.location.origin` 补全；拿不到 http(s) origin（如桌面壳 `aa-workbench://web`）时返回空，调用方退化为裸 `login` 让 CLI 自己索要地址。

复用了 orches 落地页已有的兜底逻辑，现在三处调用点（添加设备、orches 教程、设置页服务器地址）**同源**。

### B3 + M7 · Go CLI（connector-v3 / orches-cli）

RPC 边界原本有**两道**要求带 scheme 的校验（`z.string().url()` + handler 正则），而 `normalizeCliServerUrl` 恰恰专门支持裸域名——Node CLI 先规范化所以没事，Go CLI 原样透传就被拒。

- 放宽 schema 为 `z.string()`，把规范化与校验收敛到 handler 内的 `normalizeCliServerUrl` 单一权威
- 空结果 → `server_url_required`；非 http(s) → `invalid_server_url`
- Go 侧新增 `localAdminError()`：正确解析 AAP 信封 `{"error":{code,message,details}}`（原来读顶层 `message` 为空 → 回退成截断的原始 JSON），按 `details.reason` 映射成稳定退出码 + `Next:` 提示

实测对照：

```
修复前  orches login --server aa.example.test
        Error: LocalAdmin/login_start failed (HTTP 400): {"error":{"code":"invalid_argument",... "message":"   ← 截断
修复后  Error: Could not reach the server.
        Next: Check the --server address, that the host is running, and your network or proxy settings.
```

### B7 · OIDC（server-v3）

- 发现失败加**负缓存**（15s），不再每次请求都重试
- discovery 单独用 3s 超时（原用客户端默认 10s）
- `OidcPublicConfig` 新增 `discovery_ok`，`/auth/config` 如实告知 IdP 不可达（`oauth_enabled` 仍为 true，因为部署确实配了 OIDC）

实测（IdP 接受连接但永不响应）：

```
修复前  10.01s / 10.00s / 10.00s，均 200 全 null，无任何信号
修复后   3.02s /  0.00s /  0.00s，discovery_ok=false
```

### M8 / L1 / M9 / M13 · 四个安全项（server-v3）

| 项 | 修复前 | 修复后 |
| --- | --- | --- |
| M8 `PUBLIC_ORIGIN` 空 | 设备流链接取自 `Host` → 可被改写 | 启动即报错；`deps` 层再兜一层拒绝 |
| L1 CORS 空 | `*` + `allow_credentials:true` | 空 = 不装中间件（同源）；显式 `*` 时不回传凭据 |
| M9 XFF | 内置默认信任 `10/8`、`172.16/12`、`192.168/16` | 默认仅回环；Docker compose 显式保留私网（因其代理是兄弟容器） |
| M13 tls-ask | 无 secret 时跳过鉴权 | 无 secret 时 403 `plugin_secret_unconfigured` |

`.env.example` 补充了 XFF 的安全含义说明。

### M10 / M12 · 静默失效（server-v3）

- 推送令牌/订阅注册：对应投递路由禁用时返回 503 `push_not_configured`，不再「注册成功但永远收不到」
- 停用 Tokens 的部署：`_tokens_view` 不再返回存量明文密钥与旧厂商站点；`delete_tokens` 不再向旧站点发 revoke
  - 保留合法多站点行为：**仍启用时**以用户实际连接的站点为准（有测试守护）

### M1 · 未修复（需产品决策）

「服务端未配 Tokens Anywhere 时，桌面端本地 device flow 也被禁用」——`tests/tokens-unconfigured.test.ts:72` 有明确注释说明这是**有意设计**（"The deployment opted out, so even the desktop device flow waits for explicit configuration."），但与 `tokens.ts:141` 的注释直接矛盾。

这属于产品策略而非明确缺陷，**未擅自改动**，留待确认。

## 三、验证结果

| 子系统 | 检查 | 结果 |
| --- | --- | --- |
| server-v3 | `ruff check aa_control tests` | ✅ All checks passed |
| server-v3 | `pytest -q` | ✅ **110 passed**（105 + 5 新增加固测试） |
| server-v3 | `export_contracts.py --check` | ✅ 契约一致（已重新生成 openapi） |
| web-v3 | `yarn test` | ✅ **808 passed / 99 files**（803 + 5 新增） |
| web-v3 | `yarn typecheck` | ✅ |
| web-v3 | `yarn contracts:check` | ✅ 7 clients up to date |
| connector-v3 | `MESHCALL_STRICT=1 yarn check` | ✅ **213 tests / 210 pass / 0 fail / 3 skipped** |
| orches-cli | `go vet` / `go test` / `go build` | ✅ 全通过 |

新增回归测试：
- `server-v3/tests/test_self_hosting_hardening.py`（5 例）：空 `PUBLIC_ORIGIN` 拒绝启动、CORS 默认拒绝且 `*` 无凭据、绝对链接忽略伪造 Host、tls-ask fail-closed、OIDC 失败上报且被缓存
- `web-v3/tests/cli-commands.test.ts`（+5 例）：相对地址补全 origin、桌面壳 origin 退化、绝不产出空 `--server`
- `connector-v3/tests/cli-login-and-pair.test.ts`：纯路径规范化返回空

## 四、未处理项

- **M1**（见上，产品决策）
- **M16**（官方 npm 发布流水线缺 `homepage`/`repository`/`bugs` 注入）：属 CI 工作流归属，且用户限定范围为三端，未改 `release-v3.yml`
- **M15 / L14 / L15 / L8 / L9 / L10 / L11 / L12 / L13 / L17**：桌面端、移动端或纯文案/死键清理，不在本次范围
- **M18 移动端**（Android 明文、自签证书）：不在范围

## 五、注意事项

- `AA_CONTROL_PUBLIC_ORIGIN` 留空现在**拒绝启动**，属破坏性变更，已写入 CHANGELOG「升级须知」
- CORS 默认收紧后，若部署有独立域名的 Web 前端，必须显式设置 `AA_CONTROL_CORS_ORIGINS`（Docker compose 已默认设置）
- connector-v3 与 server-v3 的生成契约均已重新生成并提交
