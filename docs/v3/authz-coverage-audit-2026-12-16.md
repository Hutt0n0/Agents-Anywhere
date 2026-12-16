# 鉴权覆盖排查总报告（2026-12-16）

**问题**：鉴权机制是否覆盖所有接口？
**方法**：4 个代理按**攻击面**切分并行排查，穷举所有入口 + 逐个匿名/错权限实证 + 交付守护测试。
**结论**：**结构上已完整覆盖**——白名单之外没有任何一条接口允许匿名访问。但**授权深度**有 1 个 P1、1 个 P2 和若干 P3。

---

## 一、直接回答

| 层 | 结论 | 证据 |
|---|---|---|
| **鉴权覆盖（有没有守）** | ✅ **完整** | server-v3 126 条路由、connector-v3 144 个方法 × 17 类身份、web/desktop 桥接面——**白名单外匿名返回 2xx 的数量 = 0** |
| **跨用户越权（守得对不对）** | ⚠️ **基本正确** | 30+ 项 IDOR 抽样全部 403/404；但发现 2 处**未校验资源归属** |
| **凭证边界（自己的秘密守得住吗）** | ❌ **有真实缺陷** | 连接器可被业务面读取**自身凭据库**（含 E2EE 私钥、admin_token） |
| **边缘配置（部署层有没有漏洞）** | ⚠️ 1 处 | `/api/control/readyz` 绕过 Caddy 封锁，暴露依赖状态 |

---

## 二、覆盖范围与方法

### server-v3 HTTP 面
- **126 条路由**（122 app 端点 + 4 框架），与 `generated/openapi.json` **双向零差异**
- 鉴权分类：PUBLIC 29 / INLINE-GUARD 8 / ADMIN 22 / USER 23 / FULL-SESSION 20 / OWN-SESSION 7 / DRIVE 17
- 6 种身份逐一实证：匿名、无效令牌、member、**真 device-tier 令牌**、**真 `aamcp_` 令牌**、管理员
- **关键结论**：白名单之外，匿名返回 2xx 的路由数 = **0**；22 条管理员路由对 member 全部 403

### server-v3 边缘面
- `/internal/*` 6 个入口：无 secret / 错 secret / 正确 secret 三态全部实证；**未配置时 fail-closed**（403 `plugin_secret_unconfigured`）
- MeshCall `aa.v3.Control` 18 个方法 × 9 种畸形 principal，全部拒绝且**业务层零接触**
- OAuth 决策端点：匿名 401、device-tier 403、MCP 令牌 403；**B 无法代 A 批准**（塞 A 的 device_ids → 404）
- 预览凭据链：auth-code 单次消费、跨 subdomain 无效、陌生人取他人 preview_id → 403

### connector-v3
- **9 个服务 / 144 个方法 × 17 类调用方 = 2448 次实证调用**，与期望**零偏差**
- 四条重点不变式未回退：Cloud MCP 默认关、协作者全拒（normal+encrypted）、owner 能力不丢、MCP 无法调 Logs/Previews/Agents

### 客户端桥接面
- web-v3 移动 bridge：伪造 source/origin/无 nonce/重放/批量夹带**全部被拒**
- desktop-v3 IPC：83 个通道**全部经统一守卫**（要求帧 URL 精确等于 `app://aa`），子帧不加载 preload
- `app://` 协议：16 种路径穿越写法全部拒绝
- orches 本地管理面：无 token → 403、伪造 token → 401

---

## 三、发现的缺陷

### P1｜连接器可被业务面读走自身凭据库（**真实提权**）

**机制**：`fs_read` / `fs_stat` / `fs_list` 对 data-dir **没有限制**。`device-gate.ts:1076` 的 `dataDirRoots` 只传给 `collaboratorPathDenialReason`——**只对协作者生效**。

**实证**（本机试用环境，真实调用）：
```
read_file(path="<dataDir>/local-admin.json") → 200，内容含 admin_token
```
```
可读的敏感文件：
  local-admin.json      419B  → admin_token（本机管理全权限）
  local-router-auth.json 870B → router 口令
  local-mcp.json        281B  → 本机 MCP token
  state.db           172KB   → 设备 E2EE 私钥、OAuth 令牌
```

**为什么 0600 无效**：读取以连接器**自身用户身份**进行，权限位挡不住。

**影响链**：持有 owner 客户端凭据（如丢失的笔记本、被攻陷的 Web 会话拿到 router token）→ `fs_read` 读 `state.db` 拿走 E2EE 私钥 + `local-admin.json` 拿 admin_token → 从「**在线期间操作这台设备**」升级为「**长期冒用设备身份 / 本机管理权限**」。

**修法（明确）**：对**非本机调用方**拒绝 data-dir 及其下文件的 `fs_*` 访问。

### P2｜`serve --rpc` 的 ready 行仍带隧道凭据

`local_tunnel.credential`（`mtun_…`，24h、业务全权限）出现在 stdout。该凭据可直接 `Terminals/exec_command` 执行任意命令、`fs_read` 上述文件 → 拿到 admin_token → **等价 LocalAdmin**。

我此前加固时移除了 `admin_token`，但保留了这个凭据（当时判断「Desktop 需要它」）。现在看：它带来的权限与 admin_token 基本等价，**保留 stdout 输出不合理**。

**修法**：改为写 0600 文件（与 `local-admin.json` 同模式），stdout 只输出路径。

### P3-1｜`/api/control/readyz` 绕过 Caddy 封锁（**两个代理独立复现**）

`Caddyfile:40` 明确写了「公网域名不得访问」，但 `handle_path /api/control/*`（:44）会剥前缀，把 `/api/control/readyz` 转成后端 `/readyz` → **绕过**。

匿名可读：`{"ok":false,"checks":{"postgres":true,"redis":false,"meshcall_routers":true},"push":{...}}`

**修法（明确）**：三份 Caddyfile 各加一条 `handle /api/control/readyz { respond 404 }`。

### P3-2｜`revoke_tunnel` owner 分支不校验隧道归属

`tunnel_service.py:155` 直接 `revoke_tunnel(tunnel_id)`，不校验隧道属于该设备（**协作者分支反而有校验**）。实测 A 可撤销 B 的隧道。需知道随机 `tunnel_id`，属低概率 DoS。**修法明确**：校验隧道归属。

### P3-3｜`POST /drive/uploads` 的 `source_device_id` 不校验归属

填别人的 `device_id` → 201，且台账里回填**对方设备名**（跨账号元数据泄漏）。修法明确：校验 `device.user_id == caller.user_id`。

### P3-4｜`/docs`、`/redoc`、`/openapi.json` 在生产公开

FastAPI 默认未关闭，无配置开关。schema 本身不秘密，但可交互文档是多余攻击面。

### 其他 P3/P4

| 项 | 说明 |
|---|---|
| mobile bridge `harness_origin` 自声明 | bridge 不验证嵌入方，安全性**外包给 CSP** `frame-ancestors 'none'`；若反代剥掉 CSP，信任崩塌 |
| 403 vs 404 存在性预言机 | 跨用户访问已存在资源 → 403，不存在 → 404。id 随机不可枚举，实际不可利用 |
| `DriveCaller.is_admin` 死字段 | 全仓无读取方（fail-closed 是好事，但误导） |
| desktop `/api/remote` 不含 RFC1918 | 仅 XSS 后有意义 |
| tls-ask 的 secret 走 query string | 可能进 access log |
| `orches` 同 OS 用户可读 0600 文件 | 设计边界（OS 用户），非缺陷；但表述应改为「同用户即可」 |

---

## 四、新增守护测试（长期资产）

| 端 | 文件 | 测试数 | 守护什么 |
|---|---|---|---|
| server-v3 | `test_authz_route_coverage.py` | 13 | **反射枚举全部路由**，白名单外必须有鉴权依赖 + 真实请求双验证 + 白名单双向防漂移 |
| server-v3 | `test_authz_surface_coverage.py` | 68 | 边缘面 7 个面 + 2 个结构性守卫（未鉴权路由必须显式白名单、契约新增方法必须入矩阵） |
| connector-v3 | `authz-matrix.test.ts` | 29 | 17 场景 × 144 方法全矩阵 + 4 条不变式 |
| web-v3 | `security-bridge-attack-surface.test.ts`、`security-redirect-bypass.test.ts` | 57 | bridge 伪造面、重定向绕过面 |
| desktop-v3 | `trust-boundary.test.ts` | 12 | IPC 守卫不变式、协议穿越 |
| orches-cli | `store_test.go`、`local_admin_test.go` | 12 | 本地管理面鉴权 |

**全部经「故意破坏 → 确认变红 → 恢复」验证有效。** 例如注入一条无鉴权路由，server 侧**三条独立防线同时报警**；破坏协作者默认拒绝，connector 侧 5 个测试变红。

---

## 五、测试结果

| 子系统 | 排查前 | 现在 |
|---|---|---|
| server-v3 | 308 | **389 passed**（+81）|
| connector-v3 | 260 | **289（286 pass / 0 fail / 3 skipped）**（+29）|
| web-v3 | 914 | **971 passed**（+57）|
| desktop-v3 | 106 | **118/118**（+12）|
| orches-cli | — | go vet / test(-race) 全通过（+12）|

**产品代码改动：0 行**（所有代理都遵守「只报告不改产品逻辑」的约束）。

---

## 六、一个重要的环境经验

**多个代理共用同一个 Redis test db 会导致随机假红**：`flushdb()` 会中途清空彼此的限流桶/在线状态计数器，表现为每次失败集合都不同的 flaky（实测 4→6→14 个失败）。切到独立 db index 后 0 失败。

**后续给每个 agent 分配独立 Redis db index**（本机 0–15 可用）。

---

## 七、建议的修复优先级

| 优先 | 项 | 理由 |
|---|---|---|
| **1** | **P1 连接器 data-dir 读取** | 唯一真实提权路径，能把「临时操作」升级为「长期身份窃取」 |
| **2** | **P2 ready 行隧道凭据** | 权限等价 admin_token，改法简单（写文件而非 stdout） |
| **3** | **P3-1 readyz 绕过** | 改 Caddy 三行，零风险 |
| **4** | P3-2 / P3-3 归属校验 | 各约 10 行，消除跨租户面 |
| **5** | P3-4 关闭 /docs | 加一个配置项 |
| 6 | 其余 P3/P4 | 纵深加固，可延后 |
