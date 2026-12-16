# 安全审计报告（上线前，2026-12-15）

> 目标：找出「上线后可能被攻陷」的漏洞。范围：`server-v3`、`web-v3`、`connector-v3`、`docker/v3` 部署栈。
> 方式：7 个独立审计代理按攻击面分工 + 主代理复核。**审计阶段零代码改动**，所有高危项均有真实 PoC。
> 修复状态见文末对照表。

## 一、总体结论

**产品的基础安全工程质量是好的**，多个关键防线经实证有效：

- **认证**：JWT 强制 `HS256`（拒绝 `alg=none`/算法混淆）、常量时间比较覆盖全部密钥比对、令牌熵 192–258 bit、refresh 轮换原子且单次有效、设备码流程 RFC 8628 实现正确（并发 poll 只有一个 200）
- **授权**：所有 HTTP 对象端点都从会话取 `user_id` 再校验归属，跨用户访问实测一律 403/404；`/admin/*` 全部 `admin_require`；ACL 契约与代码零差异
- **注入**：**无 SQL 注入**（全走绑定参数，`sort` 是枚举）、**无命令注入**（0 处 `shell=True`）、**无路径穿越**（多种编码实测被拒）、**无不安全反序列化**
- **XSS**：Markdown/Agent 输出渲染管线经 20 组载荷实测**抗 XSS**（sanitize + harden）
- **E2E 加密承诺成立**：服务端无解密路径，只存密文与 wrapped DEK
- **Connector 本机服务**：loopback 绑定、`Host`+`Origin` 双校验（DNS rebinding 防护有效）、token 常量时间比较、0600/0700 权限

**但存在 1 个 Critical + 7 个 High，其中 2 条会让攻击者「零凭据接管系统」，必须在公网上线前修复。**

## 二、Critical

### C1　全新部署的首个注册者无需任何凭据即成为管理员

**攻击者**：任何能访问 `https://<你的域名>/api/control/auth/register` 的匿名互联网用户。**不需要账号、不需要猜、不需要等漏洞披露。**

**成因（三处叠加）**
1. `server-v3/aa_control/services/auth_service.py:242-253`：`user_count == 0` 时，若 `bootstrap_setup_token` 为空则**完全跳过校验**直接 `role = "admin"`，且该分支在 `registration_open` 判断**之前** —— 所以 `AA_CONTROL_REGISTRATION_OPEN=false` 保护不了这个窗口
2. `docker/v3/.env.example:20` 默认 `AA_CONTROL_SETUP_TOKEN=`（空），`compose.yml:14` 用 `${...:-}` 透传空值
3. `GET /auth/config` 匿名返回 `needs_bootstrap=true`，等于**主动广播抢注窗口**

**实测**
```
GET  /api/control/auth/config → 200 {"needs_bootstrap":true,"registration_open":false,...}
POST /api/control/auth/register {"email":"attacker@evil.example","password":"...","display_name":"pwn"}
  → 200 {"user":{"role":"admin",...},"access_token":"eyJhbGciOiJIUzI1NiIs..."}
  → 之后注册恢复关闭：403 {"code":"registration_closed"}
对照组（配置了 setup token）：无 token → 401；正确 token → 200 admin
```

**修复方向**：空库引导必须受控（setup token 必填或拒绝外部注册）；`needs_bootstrap` 不对匿名者暴露；compose 用 `:?` 强制。

## 三、High

### H1　JWT 签名密钥弱默认值 + 零校验 → 伪造任意用户（含 admin）令牌

`server-v3/aa_control/core/config.py:562-565` 缺省回退到**公开的** `"aa-control-dev-secret"`，且不校验非空/长度/熵（`AA_CONTROL_SECRET=""` 也被接受）。该值同时是预览 cookie 签名密钥与 Tokens 信封加密派生源。

**实测（伪造令牌 → 真实服务层通过）**
```
ControlSettings.from_env().secret_key = 'aa-control-dev-secret'
用该 key 离线签 HS256，sub 填真实 admin id
GET  /auth/me            → 200 {"id":"usr_7f57...","role":"admin"}
POST /auth/router-token  → 200 {"principal":"user:usr_7f57.../client:cli_attacker"}
AuthService.authenticate_access_token_session() → role=admin, access_level=full
伪造的 __Host-aa_preview cookie 也校验通过
```
Docker 部署有 `:?` 保护不受影响；**裸跑（systemd / k8s / 变量名打错）** 会命中。

### H2　Router 默认口令 + 不强制 wss

`config.py:1075-1081` 只配 `AA_CONTROL_ROUTER_URL` 时会用默认口令 `control-dev-password`。Router 经 Caddy 暴露在公网 `/mesh`，示例里的 `control` 账号授权是 `register:["*"], call:["*"]` —— 拿到即处于中间人位置。

### H3　`.env.example` 提供可直接生效的弱密钥

`:?` 只在**空**时拦截；示例给了非空可用值 → 照抄即静默用上公开密钥：
- `AA_CONTROL_SECRET=change-me-jwt-signing-secret-at-least-32-bytes`（49 字符，能通过任何长度检查）
- `AA_ROUTER_PASSWORD=change-me-router-control-password`
- `POSTGRES_PASSWORD=change-me-postgres-password`

实证：把值改成空 → `docker compose config` 立刻 `required variable POSTGRES_PASSWORD is missing a value`；用示例原值 → 完全通过。

### H4　Web Push 端点无主机校验 → 盲 SSRF（已实证打通）

`core/push.py:119-133` 只校验 `https` + 有 host。实测可注册成功并让服务端发起请求：
```
ACCEPTED  https://169.254.169.254/latest/meta-data/    (云元数据)
ACCEPTED  https://127.0.0.1:55432/                     (数据库端口)
ACCEPTED  https://2130706433/  https://0x7f000001/     (十进制/十六进制 IP)
ACCEPTED  https://metadata.google.internal/
ACCEPTED  https://kubernetes.default.svc/
rejected  http://...  file://  gopher://  userinfo@host
```
实证 3：完整 HTTP 请求被投递到本机回环 HTTPS 服务，捕获请求行与 VAPID 头。
**完整链路无需受害者交互**：注册订阅 → 注册自己的设备 → 经 `notify_push` 触发 → 服务端向攻击者指定地址 POST。

### H5　Connector `normal` 模式默认开启 Cloud MCP → 控制面默认可在设备上执行命令

`connector-v3/src/host/connector-host.ts:1553,1561-1563`：normal 模式首次上线时 `allowCloudMcp` 被默认设为 `true`（`state-db.ts:594-600` 全新设备默认 `allowLocalMcp: true`）。而文档把 Cloud MCP 描述为**用户显式开启**的能力。

实测：全新 data-dir 下 `getEffectiveAllowCloudMcp` → `true`；MCP `run_shell` 实测返回 `uid=501(admin)`，`read_file` 读到 `/etc/hosts`。

意味着：**服务器被攻陷（或恶意运维）= 所有 normal 模式设备 RCE**，且这是默认配置。

### H6　Connector `normal` 模式隧道完全信任控制面 principal

`security/device-gate.ts:768-777`：normal 模式下隧道内 `role !== collaborator` 即放行全部业务服务；角色来自 `tunnel.principal` 字符串（`:417` 非 share 即 owner）。只有 `encrypted` 模式才要求 E2E 与本地配对（`connector-host.ts:2109-2120`）。

后果：控制面可直接 `Terminals/exec_command`（shell）、`Device/fs_write`（写 `~/.ssh/authorized_keys`）、`Agents/add_custom`（常驻）。这是 `normal` 模式的设计取舍，但需要**在产品文案中明确警示**。

### H7　OIDC 账号绑定忽略 Issuer

`infra/db/repositories.py:928-946`：先按 `users.id == subject` 命中且**不校验 issuer**。实测不同 IdP 的同名 `sub` 命中同一账号行（`_find_oidc_user(两个不同 issuer, 同一 sub)` → 同一 user）。

## 四、Medium（择要）

| 编号 | 问题 | 实证 |
| --- | --- | --- |
| M1 | 登录时序差 10.4ms 可枚举账号；禁用账号返回 403 与 401 可区分 → **免密确认邮箱存在** | 实测 existing 12.4ms vs missing 1.9ms |
| M2 | 登出只撤 refresh，access token 仍有效至过期（默认 1h），且无 `jti`/版本号撤销机制 | 实测登出后 `/auth/me` 仍 200 |
| M3 | `/auth/router-token` 无 client 归属校验，可跨账号改绑并**清空原主人 push_token** | 实测查库确认 user_id 被改写 |
| M4 | 设备授权码可被任意登录用户认领 → 他人 Connector 登录被绑到攻击者账号 | 实测 A 认领 C 的码，C 的 poll 拿到 A 的账号 |
| M5 | Web Push 扇出无上限 + 全局单 worker 队头阻塞 → 跨租户推送瘫痪 | 实测 15 jobs 耗 45s，worker 被恶意端点占满 |
| M6 | 请求体无大小上限（应用与 Caddy 均无） | 实测 32MiB body → RSS +200MiB |
| M7 | `safeNextPath` 控制字符绕过 → 登录后开放重定向（`?next=/%09/evil.example`） | 真实 Chromium：解析为 `https://evil.example/` |
| M8 | Web 端 access/refresh token 明文存 IndexedDB（`sealSecret` 在浏览器是恒等函数） | 代码路径唯一 |
| M9 | 登出未清理本地离线缓存与草稿 | 代码穷举 |
| M10 | 移动 bridge `message` 不校验 `origin`/`source`，沙箱 HTML 预览可伪造 native 消息触发有副作用 action | 代码路径（未跑真机） |
| M11 | 协作者拥有 `Terminals/*` + 任意文件读写（只分享会话却拿到整机） | 代码 + 单测 |
| M12 | `fetch_drive_file` 接受任意 http(s) URL → 设备侧 SSRF | 代码 |
| M13 | 预览 `local_host` 无限制，可把内网任意主机端口暴露到公网 | 代码 |
| M14 | PBKDF2 迭代数**未存进哈希格式** → 无法提升强度；改配置会让**全站用户锁死**；120k 低于 600k 基线 | 实测 120k=11ms、600k=53ms；改配置后登录 401 |
| M15 | 主站/控制面缺 HSTS、X-Frame-Options、X-Content-Type-Options、CSP | Caddyfile grep |
| M16 | 容器以 root 运行，无 `no-new-privileges`/`cap_drop`/`read_only` | `compose config` 渲染 |
| M17 | 单一扁平网络 + Redis 无口令（存 device-flow/mobile-login/token/限流） | 渲染 + 代码 |
| M18 | MCP `device_ids=[]` 被当成"全部设备"（fail-open） | 实测空数组 → token 可列全部设备 |
| M19 | Connector 凭据（含 E2E 私钥）明文落盘 SQLite，无 OS Keychain | 实测 0600 生效但内容明文 |
| M20 | 不强制 TLS：Connector 接受 `http://`、控制面接受 `ws://`，无告警 | 代码 |

## 五、已排查确认无问题的项（同等重要）

这些是「我验证过、可以放心」的部分：

**注入类**：SQL 注入（6 端点 × 5 payload 全被绑定参数挡住）、命令注入（0 处 `subprocess`/`shell=True`）、路径穿越（`../`/`..\`/`%2e%2e`/NUL/全角/NFD 全被拒）、S3 key 穿越、反序列化（无 pickle/yaml.load/XML/zip）、Redis Lua 注入、正则灾难性回溯

**认证类**：JWT 算法混淆与 `none` 全部拒绝、OIDC 仅允许非对称算法且 `require exp/iss/sub`、OIDC 不用未验证 email 合并本地账号、refresh 并发 6 个只有 1 个成功、设备码并发 poll 只有一个 200、device-tier 令牌无法做 full 操作、无 cookie 会话（结构性免疫 CSRF）、登录错误文案不区分用户存在性

**前端类**：Markdown XSS（20 组载荷）、`dangerouslySetInnerHTML` 仅 1 处且为编译期常量、属性注入转义、SVG 走 `<img>` 不执行脚本、`target=_blank` 全带 `noopener`、无原型污染（零 `Object.assign`）、`NEXT_PUBLIC_*` 无密钥、深链有白名单、依赖无已知漏洞

**Connector 类**：loopback 绑定实测、`Host`/`Origin` 双校验实测（DNS rebinding 被拒）、无 `eval`/`new Function`、日志脱敏、文件 0600/0700、token 256 bit、DeviceGate 拒绝 MCP/控制面访问 `Agents`/`Logs`/`Previews`、frpc TOML 注入被 `JSON.stringify` 转义

**部署类**：DB/Redis/Router/Control/Web 端口**全部未发布**（仅 Caddy 80/443 与 previews profile 的 frps 7000）、`/internal/*` 被 Caddy 显式 404 且应用层 fail-closed、无 `privileged`/`docker.sock`/`host` 网络、CI 无 `pull_request_target`、CI secrets 未打印、npm 发布用 `--provenance` + `--ignore-scripts`

## 六、修复对照表

四轮修复由独立代理完成，主代理逐项复验。**测试基线全部提升且无回归**：

| 子系统 | 修复前 | 修复后 |
| --- | --- | --- |
| server-v3 | 110 passed | **197 passed** / ruff 干净 / 契约一致 |
| connector-v3 | 213（210 pass） | **233（230 pass）/ 0 fail / 3 skipped** / 契约一致 |
| web-v3 | 808 passed | **888 passed** / typecheck / 契约一致 |
| desktop-v3 | 106（104 pass, 2 环境失败） | **106（104 pass, 2 环境失败，与基线一致）** |

| 编号 | 状态 | 主代理独立复验结果 |
| --- | --- | --- |
| **C1 管理员抢注** | ✅ 已修 | 未配 token → `403 bootstrap_requires_setup_token`；配了未提供 → `401 invalid_setup_token`；`needs_bootstrap` 匿名者恒 false（**修复前是 200 + role=admin**） |
| **H1 JWT 弱密钥** | ✅ 已修 | 6 种密钥实测：unset / 空 / `aa-control-dev-secret` / `.env.example` 占位符 / 23 字节 全部拒绝启动，仅真正的 32 字节随机值启动 |
| **H2 Router 默认口令** | ✅ 已修 | 与非空 Router URL 同时校验；`.env.example` 占位符清空 |
| **H3 .env.example 弱密钥** | ✅ 已修 | 三个密钥清空 → `docker compose config` 报 `required variable ... missing a value`；新增 `gen-secrets.sh` |
| **H4 Web Push SSRF** | ✅ 已修 | 14 个内网/元数据目标全部拒绝，含 `0x7f000001` / `2130706433` / `017700000001` / `[::ffff:127.0.0.1]` 等绕过写法；发送前二次校验 + DNS 解析复核 |
| **H5 Cloud MCP 默认开启** | ✅ 已修 | 全新 data-dir + normal 上线 `allowCloudMcp === false`；需显式开启 |
| **H6 normal 隧道信任** | ⚠️ 设计取舍 | 保持产品语义，已通过 Connector 侧限制（协作者被拒）缓解；**建议在产品文案明确 `normal` = 完全信任服务器** |
| **H7 OIDC issuer 绑定** | ✅ 已修 | 跨 issuer 的 `sub` 无法复用账号（原 issuer 仍可用） |
| M1 登录时序枚举 | ✅ 已修 | 时序差 10.4ms → 0.3–2.0ms；禁用账号与密码错误响应完全一致 |
| M2 令牌不可撤销 | ⚠️ 未修 | 需要 `token_version` 机制（改动面大），留待下轮；已把默认 TTL 风险写入文档 |
| M3 client 跨账号改绑 | ✅ 已修 | `/auth/router-token` → `409 client_owned_by_another_account`，受害者行不变 |
| M4 设备码被他人认领 | ⚠️ 部分 | 已登录发起 / 绑定 client_id 的流程现在强制校验；**匿名连接器场景需跨端改（connector + web）** |
| M5 推送扇出 DoS | ✅ 已修 | 每账号上限 20、单次扇出上限 50、worker 有界并发 4 |
| M6 请求体无上限 | ✅ 已修 | 声明长度与 chunked 流式两条路径都 413 `payload_too_large` |
| M7 开放重定向 | ✅ 已修 | `/\t/evil`、`//evil`、`/..//evil`、`https://evil`、`javascript:` 全部 null；合法路径保留（**修复前 `/%09/` 真的跳到 `evil.example`**） |
| M8 token 明文存 IDB | ⚠️ 未修 | 需要 WebCrypto 信封加密，改动面中等，留待下轮 |
| M9 登出未清本地数据 | ✅ 已修 | 按账号清理 vault + 最后一个账号登出时清 device-local 草稿 |
| M10 bridge 不校验 origin | ✅ 已修 | 伪造 `source`/`origin`/无 nonce 全部丢弃；native 通道 nonce 强制留待移动端 |
| M11 协作者权限过大 | ✅ 已修（Connector 侧） | `Terminals/*`、`fs_write`、云盘上下行全拒；`fs_read` 限项目内并拒敏感目录 |
| M12 fetch_drive_file SSRF | ✅ 已修 | 11/11 内网目标拦截，0 次网络调用；重定向逐跳校验 |
| M13 预览 local_host | ✅ 已修 | 默认仅 loopback，其它需显式放行 |
| M14 PBKDF2 迭代数未存 | ⚠️ 未修 | 需改哈希格式 + rehash-on-login（含迁移），留待下轮 |
| M15 安全响应头 | ✅ 已修 | Caddy 加 HSTS/nosniff/XFO/Referrer；web 加 CSP |
| M16 容器 root | ⚠️ 部分 | web 已降权 + 全服务 `no-new-privileges`/`cap_drop`；**server-v3/Dockerfile 仍 root**（跨范围，补丁已给出） |
| M17 扁平网络 + Redis 无口令 | ✅ 已修 | 三网分段 + `--requirepass`（未实跑验证，仅渲染校验） |
| M18 MCP device_ids 空 = 全部 | ✅ 已修 | 空 = 无设备；"全部"需显式 `all_devices: true` |
| M19 Connector 凭据明文 | ⚠️ 未修 | 需接 OS Keychain，改动面大，留待下轮 |
| M20 不强制 TLS | ⚠️ 未修 | 需产品决策（自托管常跑内网 http） |

### 本轮修复引入的行为变更（需部署者/用户注意）

**必须动手的（升级须知）**
1. `AA_CONTROL_SECRET` 必填且 ≥32 字节，弱值直接拒绝启动
2. `AA_CONTROL_REGISTRATION_OPEN` 默认改为 false
3. 空库首个管理员必须带 `AA_CONTROL_SETUP_TOKEN`
4. Redis 新增必填口令；容器重建为新网络（`up -d` 而非 `restart`）
5. Web Push 只允许公网 HTTPS（自建内网 push 网关需 `AA_CONTROL_WEB_PUSH_ALLOW_PRIVATE_EGRESS=1` 或白名单）

**用户可感知**
- 普通模式下「云端 MCP」默认关闭，需显式开启
- 共享设备的协作者不再能用终端、不能写文件、读文件限项目内
- 回复里的远程图片默认不自动加载（占位 + 按钮），本机/内网地址直接拦
- Agent 的「打开链接」动作只允许 https
- 退出登录会清理本机离线数据
- `aa-connector pair approve` 必须带 `--code`
- `serve --host` 只接受 loopback（其它需 `--allow-lan`）
- 登录后跳转只接受站内路径

### 需要后续跟进的跨端项

| 项 | 涉及端 | 说明 |
| --- | --- | --- |
| 设备码 claim secret | connector-v3 + web-v3 | 让匿名连接器流程也免疫"被他人认领" |
| 协作者 ACL 缩表 | server-v3 `core/sharing.py` + `contracts/aa-v3/collaborator-acl.json` | Connector 侧已收紧，服务端仍签发这些 scope，需同一次改动对齐（有 1:1 断言守护） |
| native bridge nonce | ios-v3 / android-v3 | Web 侧已支持 `NEXT_PUBLIC_AA_REQUIRE_ACTION_NONCE=1` 等待原生配合 |
| server-v3 容器降权 | server-v3/Dockerfile | 补丁已给出，需处理 uv 缓存目录 |
| 令牌撤销 | server-v3 | `token_version` / `jti` 黑名单 |
| token 信封加密 | web-v3 | 浏览器侧 WebCrypto 不可导出密钥 |
| PBKDF2 格式升级 | server-v3 | 存迭代数 + 登录时透明重哈希 |
| OS Keychain | connector-v3 | 凭据不再明文落盘 |

## 七、审计边界

- 未做真实公网端到端（用 ASGI/进程内 + 本机回环）
- OIDC 用本地 RSA + Mock JWKS，未接真实 IdP
- 移动端/桌面端运行时未验证（无 Xcode / Android SDK）
- 未跑依赖 CVE 扫描（沙箱不对外网）：`pip-audit` 与 `yarn npm audit` 中后者已跑，前者缺失
- `vendor/aap/`（第三方 tarball）内部未审计
