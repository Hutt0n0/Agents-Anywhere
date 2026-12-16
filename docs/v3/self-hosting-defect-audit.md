# 自托管可用性缺陷清单（2026-12-15）

> 目的：找出「移除内置官方地址后，自托管用户必然报错或功能静默失效」的代码路径。
> 方式：6 个独立审计代理（web-v3 / desktop / connector+orches / server-v3 / 移动端 / dsh+v2 前端）+ 主代理亲自复核。
> **本文档只登记缺陷，不含任何代码改动。**

## 一、缺陷范式（为什么会有这一类问题）

本次「移除官方域名」把大量配置默认值改成了空串。凡是**下游代码仍假设该值非空**的地方，就出现三类失效：

1. **`??` 不穿透空串**：`x ?? cfg.url` 里 `cfg.url === ""` 时不会回退，`""` 被当作「用户显式传入的空值」，进而在校验处抛错
2. **判据与取址不同源**：UI 显隐用一个来源（常带 env / 已存配置回退），实际请求用另一个来源（不带回退）→ **按钮看得见，点了必错**
3. **空值被静默降级成别的错误**：空地址拼出相对 URL（`"/api/v2/health"`），最终报「网络不通」，把「没配置」伪装成「网络问题」

## 二、阻断 / 高严重度（自托管主流程走不通）

### B1 · Docker 标准部署下「添加设备」给出的 CLI 登录命令是空值 ⚠️ 主代理已复现

- **症状**：Web 里复制到的命令是 `aa-connector login --server `（尾随空格、值为空），粘贴执行必然 `invalid_usage` 退出 2
- **触发**：`NEXT_PUBLIC_AA_CONTROL_URL=/api/control`（`docker/v3/web.Dockerfile:5`、`compose.yml:157`、`compose.cluster.yml:261` 的**默认值**），或干脆不设（`normalizeServerUrl` 回落到同一值）
- **链路**：`lib/api/control-http.ts:70-79`（`normalizeServerUrl` 回落 `"/api/control"`）→ 存入 `account.serverUrl` → `components/workbench/register-device-dialog.tsx:280` → `lib/cli-commands.ts:12-14` 把 `/api/control` 后缀剥成 `""`，但仍走「有地址」分支
- **实证**：
  ```
  formatCliLoginCommand("aa-connector", "/api/control") -> "aa-connector login --server "   ⚠️ 空值
  cli.js login --server ""  ->  Error [invalid_usage]: Server URL required.   exit 2
  ```
- **关系**：非本次引入（HEAD 同样），但本次删掉「官方 host 省略 --server」豁免后，**每条命令都必须带 --server**，该缺陷从边角变成默认路径必踩
- **修法**：相对地址分支用 `window.location.origin` 补全（`orches-cli-landing.tsx:349-357` 已有同款兜底）；拿不到 origin 时退化为裸 `login`

### B2 · 用环境变量命名服务器的桌面端部署，点「登录已配置的服务」必错（判据读 env，取址不读）⚠️ 主代理已复现

- **症状**：点登录页唯一的 Cloud 按钮，得到「无法连接服务器，请检查地址和网络」——而真实原因是「没有地址」
- **触发**：用 `WORKBENCH_API_ORIGIN` / `AGENTS_ANYWHERE_API` 配置自建服务器（`desktop-workbench/README.md:108-110` 明确承诺支持）
- **链路**：显隐判据 `electron/main.ts:179-189` `activeDesktopServer()` **会**读 env；实际取址 `electron/main.ts:765` 传 `undefined`，而 `electron/desktop-server.ts:43-56` 的 `resolveDesktopServer(undefined)` **不查 env** → 返回空存根 → `checkDesktopServer` 请求相对 URL `/api/v2/health` → `TypeError` → 包装成 `serverUnavailable`
- **实证**：
  ```
  main.ts:765 传入值 = undefined
  resolveDesktopServer 结果 = {"serverUrl":"","apiNamespace":"/api/v2","oauthWebOrigin":""}   ← env 被忽略
  将会请求的 URL = "/api/v2/health"   相对 ❌ 必然失败
  ```
- **关系**：**本次引入**（`cloud.serverUrl` 变空后不再有可用的兜底）
- **修法**：handler 复用 `activeDesktopServer()`（或把 env 回退下沉进 `resolveDesktopServer`），让判据与取址同源

### B3 · Go `orches login --server <裸主机名>` 必然 400，且输出截断的原始 JSON ⚠️ 主代理已复现

- **症状**：`orches login --server aa.company.com` → `Error: LocalAdmin/login_start failed (HTTP 400): {"error":{"code":"invalid_argument",... "message":"`（JSON 在 200 字符处硬截断），exit 1
- **触发**：`--server` 传裸主机名或 `host/path`（自托管用户最自然的写法）；`--server` 现在是必填
- **根因**：RPC 边界**两道**拦截都要求带 scheme——`services/local-admin-service.ts:661` `z.string().url()`、`:670` `if (!/^https?:\/\//iu.test(server_url)) throw`；而 `common/paths.ts:274-300` 的 `normalizeCliServerUrl` 恰恰**专门支持**裸主机名（`aa.company.com` → `https://aa.company.com`）。Node CLI 先规范化（`cli-runner.ts:1037-1038`）所以安全；Go CLI 原样透传（`orches-cli/internal/cli/app.go:325,330`）→ 被拒
- **关系**：非本次引入（schema 与 normalizer 本来就不一致），但本次让 `--server` 成为首启必经步骤，把它放大成主路径
- **修法**：`login_start` 去掉 `.url()` 前置校验（交给内部 `normalizeCliServerUrl`）；或 Go 侧在调用前做等价规范化

### B4 · DSH 插件主按钮「登录 Agents Anywhere Cloud」未配置时仍可点，点击必然报错

- **症状**：全新安装后点面板最显眼的主按钮，红字报「未配置服务器地址…」，没有任何可填地址的入口被打开
- **链路**：`dsh-bridge-next/src/client/features/onboarding/section.tsx:47-55`（按钮只判 busy/desktop 状态，**不判 `apiBaseUrl`**）→ Host 侧 `src/host/onboarding/manager.ts:320-324` 必然抛 `NO_SERVER_CONFIGURED`（`CLOUD_API_BASE_URL = ''`）
- **实证**：渲染真实组件得到 `[{disabled:false, text:'登录 Agents Anywhere Cloud'}, …]`；Host 实测抛「未配置服务器地址…」
- **为何测试没抓到**：`scripts/check-client.ts:88-96` 唯一快照硬编码了 `apiBaseUrl: 'http://127.0.0.1:8000'`
- **关系**：**本次引入**
- **修法**：以 `snapshot.settings.apiBaseUrl` 为判据——空时主按钮改为「填入服务器地址」并直接展开自填表单

### B5 · Android v3 无法连接局域网明文 http 自托管服务器（iOS 可以）

- **症状**：Android 用户填 `http://192.168.1.50:8080/...` → `CLEARTEXT communication not permitted`，UI 只显示通用「无法连接服务器」
- **证据**：`android-v3/app/src/main/res/xml/network_security_config.xml:5-10` 只放行 `127.0.0.1`/`localhost`/`10.0.2.2`，`base-config cleartextTrafficPermitted="false"`，全工程无 `usesCleartextTraffic`、无 debug 覆盖；对照 iOS v3 `Info.plist:43,45-87` 为 `10/8`、`192.168/16`、`172.16/12` 等逐段开了 ATS 例外
- **关系**：非本次引入，但本次删掉内置 https 官方地址后，**局域网 http 成为小规模自托管最常见形态**
- **修法**：与 iOS 的 ATS 例外表对齐，为私网段放开明文

### B6 · 自签证书 / 私有 CA 在两端都不可用

- **症状**：`https://192.168.1.50:8443` 自签证书 → 握手失败，自托管只剩「公网域名 + 公信证书」一条路
- **证据**：iOS v3 全工程无 `didReceive challenge` / `SecTrust`（无自定义信任评估）；Android v3 NSC 无 `<trust-anchors>`，Android 7+ 默认不信任用户 CA
- **关系**：非本次引入；本次使自托管成为唯一场景，影响面变大
- **修法**：把「必须公信证书」写进部署前置条件（`docker/v3` 用 Caddy 自动签发属合规路径）；或做成对提供 TOFU/指纹校验

### B7 · 纯 OIDC 部署下 IdP 异常时，登录全不可用且无任何错误信号

- **症状**：`AA_CONTROL_AUTH_MODE=oidc` + issuer 不可达或路径写错 → `/auth/config` **每次阻塞 10 秒**后返回 `200`，五个 OIDC 端点全为 `null`；`/auth/login`、`/auth/register` 一律 403，没有任何响应说明「身份提供方不可用」
- **证据**：`infra/oidc.py:107-122`（失败只吞异常继续返回）、`:304-351`（discovery 失败无负缓存）、`:91`（timeout 10s）；实测连续三次 `10.01s / 10.00s / 10.00s`
- **关系**：非本次引入；本次把 OIDC 默认全关，配 OIDC 成为必经路径
- **修法**：discovery 失败返回 `503 {"code":"oidc_unavailable"}`（或加 `oidc.discovery_ok=false`），超时降到 2s 并做短时负缓存

## 三、中严重度（部分场景必错 / 静默失效）

| # | 缺陷 | 证据 | 关系 |
| --- | --- | --- | --- |
| M1 | 服务端未配 Tokens Anywhere 时，桌面端**本地 device flow 也被一并禁用**（与代码自身注释矛盾），三个入口一起消失 | `web-v3/lib/assistant/tokens.ts:152` `canConnect: configured && …` vs 上方注释「device flow needs no server config」 | 本次引入 |
| M2 | `cloud.serverUrl` 写成带尾斜杠 / `/api/v2` 后缀时，配置的 `cloud.oauthWebOrigin` 被静默丢弃，登录浏览器打开 API 主机（通常 404） | `desktop-workbench/electron/desktop-server.ts:61-62` 拿**未规范化原文**与规范化后的 `origin` 比较 | 本次新暴露 |
| M3 | 连接对象存在但 `serverUrl` 为空时，`desktopDownloadUrl()` 对任何下载抛 `TypeError: Invalid URL`（`new URL(value, "")`） | `renderer/src/features/desktop/server-connection.ts:21-30` | 本次引入 |
| M4 | 桌面端更新弹窗「立即更新」在 `updates.downloadUrls` 置空后必然 `downloadNotConfigured`，而按钮照常渲染、文案说「请稍后再试」（实际永远不会好） | `desktop-updates.ts:118-127`；v3 同构 `desktop-v3/src/main/update-service.ts:883-890`；按钮 `desktop-update-provider.tsx:95-100` | 本次引入（有意设计+文案问题） |
| M5 | 手机连接引导的「下载移动端 App」步骤在 `downloadPageUrl` 为空时成**空壳**：标题要求下载，页面里没有任何下载链接 | `web-next/src/components/pages/mobile-signin-panel.tsx:246-253` + 守卫 `:350-353`；实测 `anchors rendered: []` | 本次引入 |
| M6 | 首启错误提示里的 `AA_SERVER_URL` 在**守护进程在运行**时是死路：提示让你设 env，但 live 模式由守护进程读它自己的 env，CLI 进程的 env 不参与 | `connector-host.ts:1146-1153` vs `offline-ops.ts:266-272`；A/B 实测（守护进程无 env 时，CLI 设了 env 仍 exit 2；改 `--server` 则越过校验） | 本次引入（文案） |
| M7 | Go CLI 所有 LocalAdmin 错误一律泄漏原始 JSON、exit 1、无 `Next:` 提示（Node CLI 会分类成 `server_unreachable` 等） | `orches-cli/internal/mcp/local_admin.go:153-165`（错误串**硬截断 200 字符**）→ `app.go:207-240` 落到 `code="error"` | 部分（本次新增的友好映射只覆盖 1 个 reason） |
| M8 | `AA_CONTROL_PUBLIC_ORIGIN` 为空时，绝对 URL 回退到请求 `Host`：设备流 `verification_uri`、MCP OAuth `issuer`/`resource`、分享链接都可被 Host 头改写 | `api/deps.py:186-190`；实测 `Host: attacker.example.test` → `verification_uri: https://attacker.example.test/claim` | 非本次 |
| M9 | 默认信任全部私网（含 `10/8`、`172.16/12`、`192.168/16`）→ `X-Forwarded-For` 可伪造，按 IP 限流被绕过 | `main.py:7`、`compose.yml:27`；实测固定 XFF 第 31 次 429，**轮换 XFF 40/40 全 401 无 429** | 非本次 |
| M10 | 推送未配置时，`PUT /push/token`、`/push/subscription` 仍返回 `200 {"ok":true}`（同时 `GET /push/config` 说 `disabled`）→ 注册「成功」但永远没有推送 | `api/push.py:73-80`、`services/push_service.py:72-140`、`infra/push/dispatcher.py:94-110` 落到 `LoggingPushProvider` 丢弃 | 非本次 |
| M11 | 部分配置策略不一致：S3 缺 bucket → **静默禁用**云盘（无日志）；APNs/JPush/WebPush 缺任一项 → **启动直接 ValueError 起不来**。且同一份 env 在裸跑与 compose 下行为相反（compose 里 `S3_BUCKET` 默认 `aa-drive` 非空） | `core/config.py:700-720` vs `:790-816`；compose `:51-56` | 非本次 |
| M12 | 升级后存量 managed-key 行：`configured=false` 但仍返回**明文 key** 与旧厂商站点；`DELETE` 仍向旧站点发起 revoke（与本次 README「绝不发起 revocation」直接冲突） | `services/assistant_service.py:586-620`、`:796-822`；`server-v3/README.md:37`；实测 spy 记录到 `("revoke","https://tokens-anywhere.com")` | **本次引入**（空默认+存量数据组合） |
| M13 | `AA_CONTROL_PREVIEW_TLS_ASK_SECRET` 为空时 `/internal/previews/tls-ask` **fail-open**（同族 `verify-code`/`check` 是 fail-closed 403），匿名可探测预览子域是否活跃并触发证书签发路径 | `api/previews.py:165-186`；实测空密钥 → 404（已处理），有密钥 → 403 | 非本次 |
| M14 | v2 iOS 配对页「下载桌面应用」：部署方填无 scheme 值（如 `example.com/download`）时按钮**显示**但 `openURL` 对相对 URL 无动作 → 点击零反馈。v3 已做 scheme+host 校验，v2 没有 | `ios/.../PairDeviceSheet.swift:166-170` + `Domain/LaunchConfiguration.swift:17-24`；Swift 实测 `URL(string:"example.com/download")` → 非 nil 相对 URL | **本次引入** |
| M15 | v2 Android 地址规范化与 Web/v3 不一致：`host:port` 被强制成 `http`（应为 https）；反代子路径被直接拒绝（`https://example.com/aa` → null） | `android/.../ApiUrls.kt:86,101`；JDK 复刻实测：`example.com:8443 → http://…`、`https://example.com/aa → null`。对照 Web `control-http.ts:85`（裸主机补 https、保留任意路径） | 非本次（本次暴露面变大） |
| M16 | 官方 npm 发布流水线丢失包元数据：`pack-npm.mjs` 改为 env 注入且默认空，但 `release-v3.yml:651` 打包步骤**没有任何 env 块**，全仓库从未设置这三个变量 → 官方包 `homepage`/`repository`/`bugs` 全部缺失 | 实跑打包对照（不设 env → 三字段 null；设 env → 全部出现） | **本次引入** |

## 四、低严重度 / 清理项

| # | 缺陷 | 位置 |
| --- | --- | --- |
| L1 | `CORS_ORIGINS` 空值/未设置 = **全放开 + 回显任意 Origin + `allow_credentials:true`**（显式列表则是全拒绝，语义反了） | `core/config.py:577-578` `... or ("*",)` |
| L2 | 「未配置」返回码四套不一致：tokens `503 tokens_not_configured` / drive `503 drive_not_configured` / previews `403 previews_unavailable` / push `200 ok` / oidc `200 全 null`；`NotConfiguredError` 类默认 `code="not_configured"` 从未被使用（唯一使用点覆写掉了） | `core/errors.py:59-63`、各 service |
| L3 | 只设 `AA_CONTROL_TOKENS_CLIENT_ID` 被接受：`configured=false` 但 `client_id` 非空，只看 client_id 的旧客户端会误判 | `core/config.py:259-261,284-290` |
| L4 | 默认 `AA_CONTROL_PUBLIC_ORIGIN=http://127.0.0.1:8080` → 设备流验证链接与 MCP issuer 指向 localhost | `core/config.py:555` |
| L5 | 预览启用但缺 FRP 插件密钥：创建接口正常，鉴权网关恒 403，**启动无告警** | `api/previews.py:39-47`、`services/preview_service.py:109-112` |
| L6 | dsh 智能体的 `website` 从 URL 改成 `""` 而非 `null`（`??` 不穿透空串）；当前 UI 都用真值判断故无断链 | `agent-catalog.ts:158` + `agents-service.ts:787` |
| L7 | `normalizeCliServerUrl("/api/control")` → `https://api/control`（纯路径被当主机），报错只说 `fetch failed` | `common/paths.ts:281-298` |
| L8 | 未配置时配对/移动端登录地址回退成内部协议地址 `aa-workbench://web` | `pair-device-dialog.tsx:90-102`、`mobile-signin-panel.tsx:57-70` |
| L9 | `connection?.serverUrl ?? NEXT_PUBLIC_...` 空串不穿透（仅影响 localStorage 键） | `use-project-sidebar-preferences.ts:11`、`session-tool-sidebar-state.tsx:24` |
| L10 | 设置页「服务器」未配置时显示空白 | `settings-panel.tsx:80` |
| L11 | 纯空白 `serverUrl` 提交得到「未配置」而非「地址无效」 | `host/onboarding/manager.ts:324` |
| L12 | DSH 新报错未进 en 目录，英文用户见中文 | `src/client/locales.ts` |
| L13 | `snapshot.message` 与实际 settings 不同步（有生效配置时仍显示「未配置」）；当前 stage 不渲染故不可见 | `manager.ts:111-113` |
| L14 | v2/v3 iOS 共用 URL scheme `agents-anywhere`，双装时 OAuth 回调可能进错 App | 两端 Info.plist |
| L15 | v2 iOS 删支持链接后无可配置替代（v3 有 `AASupportURL`）；部署注入口径也不同（xcconfig vs 硬编码 plist） | `ios/.../Info.plist:24-27` vs `ios-v3/Config/Base.xcconfig:11` |
| L16 | `DEFAULT_CLOUD_SERVER_URL` 在 `cli-interactive.ts:16,35` 是死再导出 | connector-v3 |
| L17 | 死 i18n key：dsh `下载 Agents Anywhere 桌面端`、web-next/渲染层 `viewOnGithub`；无引用字段 `androidDownloadUrl`/`iosDownloadUrl`/`landingPageUrl`（新增的 `NEXT_PUBLIC_*_ANDROID_DOWNLOAD_URL` 实际是空转变量） | 多处 |

## 五、优先修复建议

**第一批（自托管开箱即用，必踩）**
1. B2（桌面 env 部署登录必错）— 一行，且已有实证
2. B3（Go CLI 裸主机名被拒）— 收窄 schema 校验
3. B1（CLI 命令空 `--server`）— 相对地址补全 origin
4. B4（DSH 主按钮）— 加 `apiBaseUrl` 判据
5. M5 / M4（空壳步骤、必错的「立即更新」）— 空值隐藏入口

**第二批（部署形态受限）**
6. B5 / B6（Android 明文、自签证书）— 这是「局域网小规模自托管」的硬门槛
7. B7（OIDC 10s 静默降级）
8. M1（Tokens 未配置连带禁用桌面 device flow）

**第三批（安全）**
9. M8（Host 头注入绝对 URL）— 建议 `PUBLIC_ORIGIN` 为空即 fail-fast
10. M9（XFF 绕过限流）— 收窄默认信任网段
11. L1（CORS 空值全放开）、M13（tls-ask fail-open）

**第四批（一致性与清理）**
12. M2 / M12 / M11 / L2（契约与策略统一）、M16（发布元数据）、其余 L 项

## 六、本次改动的正确部分（核对通过）

为避免只报坏消息，以下都实测确认**做得对**：

- `DEFAULT_CLOUD_SERVER_URL` 的两个真实消费点都用 `||` 而非 `??`，`""` 能正确穿透到 `server_url_required`
- Node CLI 首启：`exit 2` + 可操作提示；`--server ""` / `"   "` 也正确归为「未提供」
- `server_url_required` 的 `details` 能跨 MeshCall RPC 保留（`server-session.js:438-441`）
- `aa.invalid` redirect URI **不是缺陷**：它只用于 DCR 注册与授权码关联的字符串比对，从不被浏览器导航（server 侧只做精确等值，`mcp_service.py:1827-1833`）
- server-v3 tokens 空配置语义正确：读接口 `configured=false` 不报错、写接口 `503`、未配置时零出站请求
- desktop-v3 的 `normalizeControlUrl("")` 显式返回 `""` 不抛错、`originOf("")` 返回 null、`controlProxyTarget` 抛错被转成结构化 `400 bad_proxy`（不会崩）
- desktop-v3 更新链路对全空配置安全：只请求 `/healthz`，不发 feed/GitHub 请求
- 两桌面端的配置清理彻底：`config.json` 官方地址、`homepage`、publish URL 全部处理；移动端 plist/manifest/xcconfig/gradle 中官方域名 **0 残留**
- 空值安全性在移动端基本做对：`URL(string: "")` → nil、`ControlHTTPClient("")` 抛错、Help 入口全守卫、无强解包

## 七、覆盖边界

- 未在真机/模拟器验证移动端（本机无 Xcode、无 Android SDK），F1/F2/F5/F6 等为静态推断
- 未做真实 OIDC 全链路（用本地假 discovery 验证两态）
- 未跑真实自托管 OAuth 端到端（桌面端缺陷的「点下去浏览器打开什么」由 `createDesktopOAuthRequest()` 真实产出推断）
- 未真实 `npm publish`，只本地跑打包脚本对比产物
- 未验证 Windows 平台差异
