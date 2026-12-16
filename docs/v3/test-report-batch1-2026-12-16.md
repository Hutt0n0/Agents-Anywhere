# 测试执行报告 · 批次 1（L0/L1/L2 + 真实部署 E2E）

**日期**：2026-12-16　**分支**：`chore/v3/self-hosting-and-security`　**基线 commit**：`6618bc5a`

## 一、结论

批次 1 完成。**真实部署 E2E 抓到 3 个 P0 缺陷**——全部属于「按出厂模板默认部署，控制面根本起不来」，而单元测试与契约校验**全部是绿的**。这验证了测试计划里把 L3 放在最高优先级、并强调「最可能的故障不是代码逻辑错，而是升级/开箱时配置问题」的判断。

三个 P0 已全部修复并**在真实栈上复验通过**。

## 二、P0 缺陷（E2E 发现，已修）

### P0-1　出厂模板里 `AA_TOKENS_CLIENT_ID` 有默认值，撞上新校验 → 启动崩溃循环

- **现象**：`docker compose up` 后 control 容器反复重启，日志 `ValueError: Tokens Anywhere client_id was set without a site`
- **根因**：上一轮安全修复把「有 client_id 无 site」改成**启动期致命错误**（本意是防止前端误判能力已启用），而 `docker/v3/.env.example:66` 一直带着 `AA_TOKENS_CLIENT_ID=aa-web`。两者相撞，任何照模板部署的人都会中招。
- **修复**：
  - `server-v3/aa_control/core/config.py`：改为**告警 + 清空 client_id**（能力保持关闭、不再误导客户端），不阻断启动。
  - `docker/v3/.env.example`：该值清空。
- **复验**：真实栈 control 稳定 healthy，零启动失败。
- **守护测试**：`test_a_leftover_client_id_without_a_site_stays_disabled_instead_of_blocking_boot`、`test_a_client_id_alone_is_reported_as_disabled_through_the_assistant_env`

### P0-2　`gen-secrets.sh` 生成的 `MESHCALL_ROUTER_AUTH` 被 Compose 吃掉美元符 → router 崩溃循环

- **现象**：router 反复重启，`ERROR meshcall-router error="MESHCALL_ROUTER_AUTH: unsupported password hash; use hash-password"`；control 随后报 `Could not connect: [Errno -2] Name or service not known`（router 不在运行，DNS 解析不到）。
- **根因（两层）**：
  1. `MESHCALL_ROUTER_AUTH` 是 JSON，里面的 pbkdf2 摘要形如 `pbkdf2-sha256$600000$<salt>$<key>`，含 `$`；
  2. **Docker Compose 会对 `.env` 里的 `$name` 做变量插值**，于是 salt 与 key 被当成变量名展开成空串，router 收到 `pbkdf2-sha256$600000$$` → 报不支持的哈希。
  - 早期症状其实一直在日志里刷：`The "e8a380..." variable is not set. Defaulting to a blank string.`——被淹没在 compose 警告里没引起注意。
- **修复**：`docker/v3/gen-secrets.sh` 写 `.env` 时把字面量 `$` 转义为 `$$`（附注释说明原因）。
- **复验**：router 正常启动并打印 `{"kind":"router.ready","protocol":"meshcall/1",...}`。
- **守护测试**（新增 `server-v3/tests/test_deploy_secrets_generator.py`，5 个）：
  - 任何生成值都不得留下未转义的 `$`
  - `MESHCALL_ROUTER_AUTH` 按 Compose 规则反转义后必须是合法 JSON，且摘要为 `pbkdf2-sha256$<≥600000>$<32hex>$<64hex>`
  - `docker compose config` 能用生成出的 `.env` 渲染通过
  - compose 必须把单用户开关透传给 control

### P0-3　`AA_CONTROL_DEVICE_SHARING_ENABLED` 未在 compose 透传 → 「开回分享」的开关在 Docker 部署下失效

- **现象**：`.env` 里设 `AA_CONTROL_DEVICE_SHARING_ENABLED=true` 对容器无效（compose 没有该 key），文档承诺的逃生开关形同虚设。
- **修复**：`compose.yml` 与 `compose.cluster.yml` 补 `${AA_CONTROL_DEVICE_SHARING_ENABLED:-false}` 透传；`.env.example` 补该项与说明。
- **守护测试**：`test_compose_passes_the_single_owner_switch_to_the_control_plane`

## 三、其他修复（测试发现的 P2/P3）

| 项 | 来源 | 修复 |
|---|---|---|
| preview `next_path` 用字符串前缀黑名单，与 web-v3 的解析器做法不一致，且无负向测试 | t2-web | 新增 `safe_preview_next_path()`：拒绝控制字符、反斜杠、`.`/`..` 段，再用 URL 解析器确认仍是同源路径；补 2 个负向测试（16 种绕过写法） |
| desktop-v3 的 `cli-installer` 用例在 Electron 宿主下必失败（继承 `ELECTRON_RUN_AS_NODE=1`） | t2-web | 测试改为用净化后的 env 调用 shim；**Electron 宿主下 106/106 全绿** |
| `consent.ts` 注释仍写「空列表=授全部设备」，与 M18 修复后的语义相反 | t2-v2 | 注释改为描述现行「空=无设备，仅显式 `all_devices` 才扩大」并说明为何仍要求显式选择 |
| 测试计划里 desktop 基线写错（写成 2 个环境失败、原因也不对） | t2-web | 已改为实测事实，并补充「必须设 `GOPROXY` 镜像」的环境要求 |

## 四、真实部署 E2E 断言结果（E2E-1 全新部署）

栈：`caddy + control + web + router + postgres + redis`，`AA_DOMAIN=localhost`（Caddy 内部 CA）。

| # | 断言 | 结果 |
|---|---|---|
| 1 | 全部容器 healthy | ✅ control/web/postgres/redis healthy，router ready |
| 2 | `GET /` → 200 | ✅ |
| 3 | `/auth/config` 报 `registration_open=false`、`device_sharing_enabled=false` | ✅ |
| 4 | 分享端点 → 403 `sharing_disabled` | ✅ |
| 5 | `/readyz` 已下线 → 404 | ✅ |
| 6 | `/internal/*` 被屏蔽 → 404 | ✅ |
| 7 | 安全响应头（HSTS / XFO DENY / nosniff / CSP） | ✅ 全部存在 |
| 8 | `/mesh` 可达（426 Upgrade Required） | ✅ |
| 9 | control → router:8765 可连通 | ✅ |
| 10 | 匿名注册（无 setup token）→ 401 `invalid_setup_token` | ✅ |
| 11 | 带正确 setup token → 200 且 `role=admin` | ✅ |
| 12 | 建号后匿名注册 → 403 `registration_closed` | ✅ |

**未做强断言的项**：Connector 真实上线（需要浏览器 OAuth 交互或设备码流程）；留待批次 3 用真实 CLI 补齐。

## 五、四端套件结果（修复后）

| 子系统 | 批次前 | 现在 | 说明 |
|---|---|---|---|
| server-v3 | 271 | **280 passed** | +9（secrets 生成器 5 / preview next_path 2 / tokens 2）；ruff 干净；契约一致 |
| connector-v3 | 253 | **253（250 pass / 0 fail / 3 skipped）** | 契约一致 |
| web-v3 | 914 | **914 passed**（107 files） | typecheck / 契约一致 |
| desktop-v3 | 104 pass + 2 环境失败 | **106/106 全绿** | 需 `ELECTRON_RUN_AS_NODE` 已修 + `GOPROXY` 镜像 |
| v2 线（server/connector/web-next/desktop-workbench） | — | **1206+4DB权限 / 1720 / 576-577 / 187** | 与历史基线完全一致，无回归 |
| 契约一致性 | — | **七端全通过** | connector / server / web / desktop / iOS / Android / 版本号 |

## 六、安全回归审计结论

三份独立审计（server / connector / web）覆盖 16+9+10 类已修漏洞：

- **server-v3**：16/16 有守护，安全测试 **163 条**，占全套 60%
- **connector-v3**：9/9 有守护，另加 4 条附加项
- **web-v3**：10/10 有守护，且逐条确认修复代码已接线到生产调用点（非死代码）

**变异抽查 4 项，全部成功击杀**：

| 变异 | 变红测试 | 恢复 |
|---|---|---|
| 跳过 `validate_control_secret` 全部校验 | 7 failed（6 个参数化弱密钥 + 1） | 字节级还原，复跑 271 全绿 |
| 去掉分享 router 依赖 | 1 failed（7 端点断言） | 同上 |
| 回退 `resolveAllowCollaboratorsFromEnv` 默认值 | 4 failed（SOLO-1..4） | sha256 一致，复跑全绿 |

**断言削弱审计**：0 个测试被删除，0 个新增 skip/only/xfail；唯一断言数下降的文件已核实是「从正例断言改为禁止复现断言」（收紧）。

## 七、缺陷清单（未修，需决策）

| 编号 | 级别 | 问题 | 说明 |
|---|---|---|---|
| D-1 | **P1（需决策）** | iOS/Android 的 `AuthConfigResponse` 未加 `device_sharing_enabled`，单用户部署下移动端仍显示分享入口，点下去才吃 403 | 不崩溃、不越权。修需改 Swift/Kotlin，本环境无 Xcode/Android SDK 无法验证。**建议**：接受现状（服务端已兜底）或单开任务 |
| D-2 | P2 | MCP `all_devices` 服务端有、六端无任何客户端发送 → 该「显式全集」路径不可达 | 不构成安全风险（空列表已=无设备，同意页强制显式选择）；属协议悬空字段 |
| D-3 | P3（观察） | 主域响应头被重复发送两次（`referrer-policy`/`x-frame-options`/`x-content-type-options`） | 其中 `x-nextjs-prerender` 也被复制，说明是 Next 渲染缓存路径的产物，非我们双向配置导致。安全无影响，仅多几个字节 |
| D-4 | P3（观察） | `alembic.ini` 的 `sqlalchemy.url` 硬编码指向开发库，仅靠环境变量覆盖 | 忘记设 `AA_CONTROL_DB_URL` 时，任何 `alembic` 调用会直接改开发库。建议列入加固 |
| D-5 | P3（观察） | `test_preview_tls_ask_fails_closed_without_a_secret` 用 `inspect.getsource` 做源码级断言 | 弱于行为级验证，重构会误报 |

## 八、环境要点（写入计划，避免重复踩坑）

1. **测试库名必须含子串 `test`**：`server-v3` 与 `server` 的 conftest 都强制断言，用 `aa_t_server` 这类名字会得到「172 passed / 99 errors」的**假红**。
2. **Go 工具链**：`orches-cli/go.mod` 要求 go 1.24，本机 1.23，需 `GOTOOLCHAIN=auto` 下载；默认 `proxy.golang.org` 在本网络不可达 → 跑 desktop-v3 或任何触发 `go build` 的用例前 `export GOPROXY=https://goproxy.cn,direct`。
3. **改 compose 的密码后必须 `down -v`**：只 `up -d` 会出现 `password authentication failed for user "aa"`（卷里还是旧口令）——这是操作问题，不要误判为产品缺陷。
4. **Connector 一律注入 `AA_CONNECTOR_SECRET_BACKEND=memory`**，避免写真实系统钥匙串。
