# server-v3 授权模型安全审计（IDOR / 权限提升 / 跨租户泄漏）

- 审计对象：`server-v3/`（自托管控制面，FastAPI + Python 3.12），工作树当前状态
- 审计方式：源码审查 + 双用户实证（真实 PG 一次性测试库 `aa_sec_authz_test` + `httpx.ASGITransport` 进程内驱动真实 app）
- 未修改任何产品源码，未 git add / commit
- 证据数据目录：本文件同目录（探针脚本已按约定删除）

---

## 一、发现（按严重度排序）

### F1 设备授权码登录（RFC 8628）认领无绑定：可把他人 Connector/CLI 的登录绑到攻击者账号

- **严重度**：中（前置条件为获知对方 `user_code`；一旦满足即造成跨租户数据流入攻击者账号）
- **谁能利用**：任何已注册的恶意用户（威胁模型 #1），持有一个 `full` 会话
- **证据（文件:行号）**
  - `server-v3/aa_control/api/auth.py:139-146`（`GET /auth/device/preview`）与 `:148-158`（`POST /auth/device/claim`）只要求 `require_full_user`，与"流程发起方"无任何绑定
  - `server-v3/aa_control/services/auth_service.py:413-446` `preview_device_flow`：任意 full 用户可用任意 `user_code` 探测在途流程，返回 `access_level/client_label/platform`
  - `server-v3/aa_control/services/auth_service.py:447-523` `claim_device_flow`：任意 full 用户可认领任意 pending `user_code`，认领者即成为该设备流程的账号
- **PoC（真实请求/响应）**

  C 启动 CLI 登录（模拟 C 的 Connector）：
  ```
  POST /auth/device/start  {"access_level":"device","client_label":"carol-cli","platform":"desktop"}
  → 200 {"device_code":"aadc_k2K1...","user_code":"7FXR-6BVS", ...}
  ```
  A（攻击者，已有账号）读取并认领 C 的流程：
  ```
  GET  /auth/device/preview?user_code=7FXR-6BVS          (A 的 Bearer)
  → 200 {"user_code":"7FXR-6BVS","access_level":"device","client_label":"carol-cli","platform":"desktop","status":"pending"}

  POST /auth/device/claim  {"user_code":"7FXR-6BVS"}      (A 的 Bearer)
  → 200 {"ok":true,"access_level":"device"}
  ```
  C 的 Connector 正常 poll，拿到的却是 **A 的账号**：
  ```
  POST /auth/device/poll  {"device_code":"aadc_k2K1..."}
  → 200 {"user":{"id":"usr_0853d37d...","email":"a-716ed460@example.test","display_name":"A", ...}, "access_token":"..."}
  ```
  探针判定：`claimed=200; C's CLI token issued for user usr_0853d37d...(A) -> HIJACKED`
- **是否已实证**：是
- **修复建议**
  1. `poll` 已返回 `user`，Connector 在落账号前必须显式提示"此设备将登录到 `email`，是否继续"；这是最小成本的阻断点（属于 connector-v3 改动）。
  2. `preview` 不应对非发起方披露 `client_label/platform`，或直接去掉该接口对本人的价值不大的字段。
  3. `claim` 增加按 IP 的限速（当前仅 `device-flow-claim:{user.id}` 30/min），缩短 `user_code` TTL（当前 600s）。
  4. 产品层面在确认页展示"设备已在等待，若你未曾发起请拒绝"，并允许设备端取消。

### F2 MCP OAuth 授权：`device_ids` 为空被解释为"该用户全部设备"（fail-open）

- **严重度**：中（授权语义 fail-open，非跨用户，但一个 MCP 第三方客户端可在用户未选任何设备时获得全部设备访问）
- **谁能利用**：诱导用户授权的第三方 MCP 客户端；或用户在授权页不勾选设备时（威胁模型 #1 的社工面）
- **证据（文件:行号）**
  - `server-v3/aa_control/services/mcp_service.py:856`：`allowed_ids = set(grant.device_ids) if grant.device_ids else None` —— 空列表退化为 `None`，即"不限制"
  - `server-v3/aa_control/services/mcp_service.py:649-668` `approve_authorization`：只对**显式给出**的 `device_ids` 做归属与模式校验，空列表原样存库
- **PoC（真实请求/响应）**
  ```
  POST /oauth/authorize {"scopes":["devices:read"],"device_ids":[], ...}   (A 的 Bearer)
  → 200 {"code":"..."}  → POST /oauth/token → 200 token(scope=devices:read)

  POST /mcp  {"method":"tools/call","params":{"name":"list_devices","arguments":{}}}
  → 200 {"devices":[{"id":"dev_2207ebe51bf95b0fd6564c69","name":"dev-a",...}], "total":1}
  ```
  对照：显式 `device_ids:[dev_a]` 时，访问他人设备被正确拒绝：
  ```
  POST /mcp tools/call read_file {"device_id":"<B's dev>","path":"/etc/passwd"}
  → error {"code":-32003,"message":"device dev_4386b9e8... is outside this MCP grant scope"}
  ```
- **是否已实证**：是
- **修复建议**：空集合语义改为"零设备"或直接拒绝授权（要求至少选择 1 台）；若确实需要"全部"，用显式通配（如 `device_ids" = ["*"]`）并在授权页明示"将访问全部设备"。

### F3 隧道撤销缺少"隧道归属该设备"校验（跨租户 IDOR / DoS）

- **严重度**：低–中（需先获知对方 `tunnel_id`；`tunnel_id` 为 `tun_` + 8 字节随机 hex，不对外泄露，故实际可利用性受限于信息获取）
- **谁能利用**：任意已注册用户（威胁模型 #1）
- **证据（文件:行号）**
  - `server-v3/aa_control/services/tunnel_service.py:120-144` `revoke_tunnel`：**owner 分支**（`device.user_id == user_id`）直接执行 `self._routers.revoke_tunnel(tunnel_id)`，没有任何"该 tunnel_id 属于本设备"的校验
  - 对照：**collaborator 分支**（`:136-142`）会先 `remove_share_tunnel(...)` 校验隧道归属，说明作者意识到了归属问题但只覆盖了协作者路径
- **PoC（服务层真实调用，principal 由 MeshCall Router 上游校验；探针以等价 `token_principal` 注入）**
  ```
  A: open_tunnel(dev_A)                       → tunnel_A = tun_3d1dddc778085284
  B: open_tunnel(dev_B)                       → tunnel_B = tun_17a1339f6dc77aa8

  A: revoke_tunnel(device_id=dev_A, tunnel_id=tun_17a1339f6dc77aa8)   ← 用 B 的隧道 id
  → RevokeTunnelResponse(ok=True, revoked=True, device_notified=True)
  → FakeRouterPool.revoked_tunnels: ['tun_17a1339f6dc77aa8']   cross_tenant = True
  ```
  反向同样成立（B 用自己设备撤销 A 的隧道 → `router_revoked=['tun_3d1dddc778085284']`）。
- **是否已实证**：是（服务层；Router 的 principal 校验由 meshcall-router 负责，不在本次可跑范围内）
- **修复建议**：owner 分支也校验隧道归属——在 Redis 记录 `tunnel_id → device_id/owner`（`gated tunnel` 映射，`record_share_tunnel` 已有类似结构可扩），撤销前比对；或让 Router 支持"仅允许设备 owner 撤销本设备隧道"的校验。

### F4 协作者可经控制面中继调用 `aa.v3.DeviceAdmin`（与 ACL 契约 `forbidden_services` 不一致）

- **严重度**：低
- **谁能利用**：某台设备的协作者（威胁模型 #2）
- **证据（文件:行号）**
  - `server-v3/aa_control/services/device_service.py:480-485` `ping_device` 使用 `_require_accessible_device`（`:687-701`，owner **或** active share 均通过），随后 `call_device_admin(device_id, "ping")`
  - `contracts/aa-v3/collaborator-acl.json` 的 `forbidden_services` 明确列出 `aa.v3.DeviceAdmin`，语义是"协作者不得调用 DeviceAdmin"
- **PoC**
  ```
  C（协作者）: ping_device(shared_dev_A)
  → ALLOWED  DeviceAdminPingResponse(ok=True, device_id='dev_cd8ff..., uptime_seconds=10)
  ```
  对照：协作者直连隧道拿到的 scope 确实不含 DeviceAdmin（正确）：
  ```
  open_tunnel → service_methods = {aap.v1.Agents, aap.v1.Sessions, aa.v3.Device, aa.v3.Agents, aa.v3.Terminals, aa.v3.Previews}
  has_device_admin=False, has_logs=False
  ```
- **是否已实证**：是
- **修复建议**：`ping_device` 改为 `_require_owned_device`；若确需协作者探测在线状态，用 presence 数据（`GET /devices/{id}` 已含 `presence`）而非 DeviceAdmin 中继。若产品决定允许，则更新 `collaborator-acl.json` 注明"控制面中继不适用范围"以免两处语义漂移。

### F5 协作者对被共享加密设备发起 SAS 配对，且 `pairing_reveal/status` 无速率限制

- **严重度**：低
- **谁能利用**：加密设备的协作者（威胁模型 #2）
- **证据（文件:行号）**
  - `server-v3/aa_control/services/device_service.py:514-568` `pairing_start`：仅 share 路径限速 5/min（`:532`），并以 `role="collaborator"` 中继到 `DeviceAdmin/pairing_start`
  - `server-v3/aa_control/services/device_service.py:570-585` `pairing_reveal`、`:586-601` `pairing_status`：**无任何限速**，且不校验 `pairing_id` 与调用者的绑定（只按 device 做 accessible 校验）
- **PoC**
  ```
  C: pairing_start(shared_enc_dev, pairing_id=pid-enc)   → ALLOWED status='awaiting_allow'
  C: pairing_reveal(shared_enc_dev, pid-enc)             → ALLOWED status='awaiting_approval', d_pub/nonce_d 回传
  C: pairing_status(shared_enc_dev, pid-enc)             → ALLOWED status='pending_reveal'
  ```
- **是否已实证**：是（"是否因此能实际完成 E2E 握手拿到明文能力"取决于 connector-v3 的 SAS 校验，**未验证**）
- **修复建议**：`pairing_reveal/status` 与 `pairing_start` 同源限速；`pairing_id` 记录发起者（`share_id/user_id`）并在后续步骤校验；契约中明确协作者配对流程与 DeviceAdmin 的关系。

### F6 登出只撤销 refresh token，access token 到期前仍然有效（默认 1 小时）

- **严重度**：低
- **谁能利用**：获得"已登出用户" access token 的人（威胁模型 #3：已登出成员）
- **证据（文件:行号）**
  - `server-v3/aa_control/services/auth_service.py:346-348` `logout` 仅 `revoke_refresh_token`
  - `server-v3/aa_control/core/config.py:505` `access_token_ttl_seconds: int = 3600`
  - `server-v3/aa_control/services/auth_service.py:878-912` 自签 JWT 校验只验签名与 `exp`，无吊销名单
- **PoC**
  ```
  POST /auth/logout {"refresh_token":"..."}     → 200 {"ok":true}
  GET  /auth/me                                  → 200 {"id":"usr_729de5...","email":"a-..."}    ← 仍然有效
  POST /auth/refresh {"refresh_token":"..."}     → 401 refresh token is invalid or expired      ← refresh 已失效
  ```
- **是否已实证**：是
- **修复建议**：logout 时把该 token 的 `jti`（或 sha256）写入 Redis 吊销集合，TTL = 剩余有效期，`authenticate_access_token_session` 校验；或把 access TTL 降到 10–15 分钟并依赖 refresh 轮换。

### F7 device-tier 令牌可执行设备删除等破坏性操作（垂直权限偏宽）

- **严重度**：低
- **谁能利用**：持有 `device` tier token 者（CLI/Connector 登录产物），例如被窃取时权限比预期大
- **证据（文件:行号）**
  - `server-v3/aa_control/api/devices.py:64-75` `DELETE /devices/{device_id}` 使用 `current_user`（两种 tier 均通过）
  - 对照：`server-v3/aa_control/api/shares.py:26`、`:37` 等破坏性/管理性端点使用 `require_full_user`
- **PoC**
  ```
  B 用 device-tier token: DELETE /devices/<B's own dev>   → 200 {"ok":true}
  （同一 token 访问 owner-only 端点被正确拒绝：GET /devices/{id}/shares → 403 full_access_required）
  ```
- **是否已实证**：是
- **修复建议**：`DELETE /devices/{id}`（以及 `PATCH`）改 `require_full_user`；device-tier 令牌只保留"自己的 presence/push/业务读写"。

### F8（OIDC 模式，未验证）角色以 IdP claim 为准，管理员本地降权可能被上游覆盖

- **严重度**：低 / 信息
- **证据（文件:行号）**：`server-v3/aa_control/services/auth_service.py:990-1000`（`role_override=user.role if prefer_synced_profile else identity.role`）、`:941-950`（`upsert_oidc_user(role=identity.role, ...)`）
- **是否已实证**：**否**（需要真实 OIDC IdP + userinfo，本次未搭）
- **修复建议**：OIDC 模式下禁用/隐藏本地角色编辑，或本地角色优先（`prefer_synced_profile` 恒真）。审计时请按部署模式确认。

---

## 二、端点授权矩阵（`aa_control/api/*.py` 全部带对象 ID 的路由）

图例：**有** = 存在对象归属校验；**N/A** = 无对象 ID；括号内为校验出处。

### devices.py

| 路由 | 归属校验 | 出处 | 实证 |
| --- | --- | --- | --- |
| `POST /devices/register` | N/A（服务端生成 ID；客户端指定重复即 409） | `infra/db/repositories.py:1095-1105` | 实测 A→B 的 device_id 注册 → **409 device_id_conflict**；A 的 secret 仍有效 |
| `GET /devices/{device_id}` | 有（owner 或 active share，协作者得 shared 视图） | `api/devices.py:38-45` → `services/device_service.py:264-278` | A 读 B 设备 → **403** |
| `PATCH /devices/{device_id}` | 有（仅 owner） | `api/devices.py:48-61` → `device_service.py:195-197` | A 改 B 设备 → **403**；协作者改共享设备 → **403** |
| `DELETE /devices/{device_id}` | 有（仅 owner） | `api/devices.py:64-75` → `device_service.py:436-438` | A 删 B 设备 → **403**；协作者删共享设备 → **403** |
| `POST /devices/router-token` | 有（device_id + device_secret 凭据配对） | `services/auth_service.py:1348+` | 伪造 secret → **401**；混用他人 device_id → **401** |

### shares.py（`device_shares`）

| 路由 | 归属校验 | 出处 | 实证 |
| --- | --- | --- | --- |
| `GET /devices/{id}/shares` | 有（仅 owner） | `services/share_service.py:93-96` | A 读 B 的 share 列表 → **403**；协作者 → **403** |
| `POST /devices/{id}/shares/invites` | 有（仅 owner） | `share_service.py:122` | A 在 B 设备建邀请 → **403**；协作者 → **403** |
| `DELETE /devices/{id}/shares/invites/{invite_id}` | 有（owner + `invite.device_id` 绑定） | `share_service.py:183-186`、`repositories.py:3299-3301` | 代码核对（未单独打点） |
| `DELETE /devices/{id}/shares/me` | 有（guest 自身 + device 匹配） | `share_service.py:337-343` | 协作者退出 → 200；重复退出 → 404 |
| `DELETE /devices/{id}/shares/{share_id}` | 有（owner + `share.device_id`/`owner_user_id` 绑定） | `share_service.py:317-320` | 协作者删 owner 的 share → **403** |
| `GET /shares/invites/{token}` | 有（token 能力 + 受邀邮箱绑定） | `share_service.py:456-487` | B 用 C 的邀请 → **403 invite_email_mismatch** |
| `POST /shares/invites/{token}/accept` | 同上 | `share_service.py:246-300` | 同上 → **403** |

### previews.py（端口预览）

| 路由 | 归属校验 | 出处 | 实证 |
| --- | --- | --- | --- |
| `GET /previews` | N/A（按当前用户） | `preview_service.py:261-263` | B 看不到 A 的槽位（`previews:[]`） |
| `POST /previews` | 有（`device_id` 必须属于调用者） | `preview_service.py:198-202` | A 在 B 设备建预览 → **403**；协作者建 → **403** |
| `PATCH /previews/{preview_id}` | 有（仅 owner） | `preview_service.py:265-273`、`:633-639` | B 改 A 的预览 → **403** |
| `DELETE /previews/{preview_id}` | 有（仅 owner） | `preview_service.py:305-310` | B 删 A 的预览 → **403** |
| `POST /previews/{preview_id}/auth-code` | 有（owner **或** active share —— 设计允许协作者） | `preview_service.py:327-334`、`:641-651` | 协作者 → **200**（符合 ACL `aa.v3.Previews`）；陌生人 B → **403** |
| `POST /internal/previews/verify-code` | 有（共享密钥，fail-closed） | `api/previews.py:122-130`、`:39-48` | 无/错密钥 → **403**；正确密钥 + 错 code → 401 |
| `GET /internal/previews/check` | 有（共享密钥） | `api/previews.py:197-214` | 错 host → 404 invalid_preview_host |
| `GET /internal/previews/tls-ask` | 有（密钥 + 限速，fail-closed） | `api/previews.py:164-194` | 无密钥 → **403** |
| `POST /internal/frps/handler[/{secret}]` | 有（共享密钥） | `api/previews.py:222-248` | 无/错密钥 → **403** |
| `GET /__aa/auth` | 有（共享密钥 + code） | `api/previews.py:133-161` | 无密钥 → **403** |
| `GET /admin/previews`、`DELETE /admin/previews/{id}`、`GET/PUT /admin/previews/policies[/{user_id}]` | 有（admin） | `api/previews.py:256-301` | 非 admin → **403 admin_required** |

### drive.py（云盘）

| 路由 | 归属校验 | 出处 | 实证 |
| --- | --- | --- | --- |
| `GET /drive/files/{file_id}` | 有（owner） | `drive_service.py:641`、`:1087-1093` | B 读 A 文件 → **403** |
| `GET /drive/files/{file_id}/download-url` | 有（owner） | `drive_service.py:654` | B → **403** |
| `PATCH /drive/files/{file_id}` | 有（owner） | `drive_service.py:676` | B → **403** |
| `DELETE /drive/files/{file_id}` | 有（owner） | `drive_service.py:676`/`:1087` | B → **403** |
| `POST /drive/files/{file_id}/complete` | 有（owner） | `drive_service.py:515` | B → **403** |
| `POST /drive/uploads/{file_id}/progress` | 有（owner） | `drive_service.py:263` | B → **403** |
| `DELETE /drive/transfers/{file_id}` | 有（Redis 按 user 分键） | `drive_service.py:323` | B → `{"ok":false}`（无副作用） |
| `PATCH /drive/folders/{folder_id}` | 有（owner） | `drive_service.py:922` | B → **403** |
| `DELETE /drive/folders/{folder_id}` | 有（owner） | `drive_service.py:965` | B → **403** |
| `GET /drive/entries`、`/drive/files`、`/drive/resolve`、`/drive/quota`、`/drive/transfers` | N/A（按 `caller.user_id` 查询） | `drive_service.py` 全篇 `caller.user_id` | B 列表为空、B resolve A 的路径 → **404** |
| `GET/PUT/DELETE /admin/drive/policies/{user_id}` | 有（admin） | `api/drive.py:279-308` | 非 admin → **403** |

### assistant.py / providers.py / push.py / mcp.py / admin.py

| 路由 | 归属校验 | 出处 | 实证 |
| --- | --- | --- | --- |
| `GET/PUT/DELETE /assistant/conversations/{conversation_id}` | 有（`(user_id, conversation_id)` 复合键） | `assistant_service.py:175-190`、`:337-345` | B 读 A → **404**；B 用同一 id PUT **只写到自己名下**（A 的记录 `alice-private` 原样保留，B 的列表仍为空），B DELETE 同理只删自己的 |
| `GET/PUT /assistant/encryption`、`DELETE /assistant/encryption` | 有（按当前用户，full） | `api/assistant.py:139-178` | device-tier 被拒（`full_access_required`） |
| `GET/PUT/DELETE /assistant/tokens*` | 有（按当前用户 + first-party） | `api/assistant.py:186-230`、`deps.py:127-141` | 代码核对 |
| `PUT/DELETE /providers/{provider_id}` | 有（按 `user_id` 命名空间） | `assistant_service.py:1042-1050`、`:1268-1280` | B 删 `openai` 只影响 B，A 的记录不受影响 |
| `PUT/DELETE /push/subscription?client_id=` | 有（`user_id + client_id`） | `push_service.py` | B 删 A 的 client_id → `{"removed":false}` |
| `PUT/DELETE /push/token?client_id=`、`/push/live-activity?activity_id=` | 有（按 user） | `push_service.py` | B 删 A 的 activity → `{"removed":false}` |
| `DELETE /mcp/grants/{grant_id}` | 有（`user_id` 作为 WHERE 条件） | `mcp_service.py:745-748` | B 撤销 → `{"ok":false}` |
| `POST /mcp`（全部 21 个 tool） | 有（`grant.device_ids` + `device.user_id`，见 F2 的空集合语义） | `mcp_service.py:856`、`:1807-1825` | 越界设备 → `-32003 outside this MCP grant scope`；`list_sessions` 传他人 `device_ids` → 空结果 |
| `GET/POST /oauth/*` | 有（PKCE + full session + 限速） | `api/mcp.py:76-164` | 验证通过 |
| `/admin/{service,settings,users*,devices*,audit-logs,analytics*,drive/policies*}` | 有（逐端点 `require_admin_user`） | `api/admin.py` 全篇 | 17 个端点全部 **403 admin_required**；真实 admin 访问 → 200（说明是角色判定而非 404） |

---

## 三、汇总表

| 编号 | 标题 | 严重度 | 利用者 | 已实证 |
| --- | --- | --- | --- | --- |
| F1 | 设备授权码可被他人认领，Connector 登录被绑到攻击者账号 | 中 | 任意已注册用户（需获知 user_code） | 是 |
| F2 | MCP 授权 `device_ids=[]` 等价"全部设备"（fail-open） | 中 | 第三方 MCP 客户端 / 用户误操作 | 是 |
| F3 | 隧道撤销缺归属校验，可跨租户撤销任意 tunnel_id | 低–中 | 任意已注册用户（需获知 tunnel_id） | 是（服务层） |
| F4 | 协作者可经中继调用 `aa.v3.DeviceAdmin/ping`，与 ACL 契约冲突 | 低 | 设备协作者 | 是 |
| F5 | 协作者可发起 SAS 配对，`pairing_reveal/status` 无限速、pairing_id 无绑定 | 低 | 设备协作者 | 是（配对是否真能完成未验证） |
| F6 | 登出后 access token 仍有效至过期（默认 1h） | 低 | 持已登出用户 token 者 | 是 |
| F7 | device-tier 令牌可删除设备 | 低 | device-tier token 持有/窃取者 | 是 |
| F8 | OIDC 模式角色以 IdP 为准，本地降权可能被覆盖 | 低/信息 | — | 否 |

---

## 四、已排查、确认无问题

1. **水平越权（对象级）**：devices / shares / previews / drive(文件+文件夹+传输+进度) / assistant conversations / providers / push 订阅 / MCP grants —— 全部以会话中的 `user.id` 为准并做归属校验，实测跨用户访问均 403/404/空结果，**未发现可读写他人数据的路径**。
2. **列表/批量端点**：`/drive/files`、`/drive/entries`、`/previews`、`/assistant/conversations`、`/providers`、`/mcp/grants`、fanout `list_sessions(_once)`、MCP `list_devices/list_sessions` —— 均带 user 过滤，实测对方数据不可见。
3. **管理员边界**：`/admin/*` 全部端点逐一手测，非 admin 一律 403；body 里塞 `role`/`user_id` 无效（A 自我提权、给 B 提权均 403）；admin 服务层另有"不能改自己角色/禁自己""不能降权最后一个管理员"保护（`admin_service.py:449-462`）。
4. **水平 vs 垂直混用**：全量 grep `api/*.py`，无任何端点把请求参数里的 `user_id` 当作操作主体（唯一的 `user_id` 路径参数都出现在 `/admin/*` 且先过 admin 校验）。
5. **设备 ID 冲突/接管**：`POST /devices/register` 指定他人 `device_id` → 409，原设备 secret 不受影响；`device_id + secret` 必须配对（混用 → 401）；删除设备后 secret 立即失效。
6. **设备端 principal 越界**：`presence` 上报与 `notify_push` 都校验 `device_id == 认证设备`（实测 403）。
7. **客户端 principal 越界**：`get_device/rename/delete/ping/pairing_*/set_color/check_update` 对他人设备全部 PermissionDenied；`list_sessions(device_ids=[他人设备])` 返回空（`fanout_service.py:138-153` 先按用户取设备再求交集）。
8. **MCP 工具面**：21 个 tool 的 device 参数统一经 `_require_mcp_normal_online_device`（grant scope + owner + 非加密 + 在线），加密设备一律拒绝。
9. **设备共享 ACL 一致性**：`COLLABORATOR_TUNNEL_SERVICE_METHODS`（`core/sharing.py:11-90`）与 `contracts/aa-v3/collaborator-acl.json` **逐方法比对完全一致**（0 差异）；实际开协作者隧道时服务端请求的 `service_methods` 与契约完全相等，且不含 `aa.v3.Logs`/`aa.v3.DeviceAdmin`/`aa.v3.LocalAdmin`。注：真正下发给 Router 的 `TunnelScope` 还会与 Router 注册表中该设备实际注册的服务求交集（`infra/router_pool.py:508-525`），只会更窄不会更宽；但控制面自身不做逐方法拦截，执行点在 Router / Connector（见"未验证 1、2"）。
10. **协作者越权（owner-only 操作）**：改名、改设置、删设备、看/建/撤 share、删会话级 owner 操作全部 403；`aa.v3.Device.update_settings`、`aap.v1.Sessions.delete` 等 forbidden 方法不在授权列表内。
11. **共享撤销时效**：撤销后协作者立即失去 `GET /devices/{id}`、建预览、开隧道能力（403），服务端同时 `pop_share_tunnels` + `routers.revoke_tunnel` + `DeviceAdmin/revoke_collaborator_clients`。
12. **内部网关端点**：`/internal/previews/*`、`/internal/frps/*`、`/__aa/auth` 全部 fail-closed（未配置或错密钥 → 403），tls-ask 还叠加限速。
13. **预览网关 cookie**：绑定 `preview_id + subdomain` 且二次校验 `_user_can_access_preview`（owner 或 active share），陌生人 cookie 无效。
14. **frps Login/NewProxy**：校验 `preview_ticket`（sha256 摘要）与 `subdomain` 与槽位一致，票据一次性消费。
15. **移动端扫码登录**：`mobile-login/status` 必须"账号所有者"或"持有 request_secret"，B 查 A 的登录请求 → 401；匿名无 secret → 401。
16. **禁用/删除账号后的令牌**：disabled → 立即 401（`account is unavailable`）；删除用户 → 401，其设备凭据同时失效。
17. **注册开放性与首个管理员**：空库首个注册者自动 admin（bootstrap，符合自托管预期）；之后注册者为 member。
18. **缓存陈旧的授权影响**：预览网关行缓存 TTL 仅 5s（`preview_service.py:54`），owner 被禁用最多 5s 内仍可命中缓存（影响可忽略）；设备摘要缓存按 `(user_id, device_id)` 分键，切加密/删设备时主动清除，无跨租户复用。
19. **设备授权码猜测**：`user_code` 8 位 Crockford Base32（≈32^8），配合 claim 30/min、preview 60/min 限速，暴力枚举不可行（F1 的前提是"获知"而非"枚举"）。
20. **CORS**：默认空（同源），显式 `*` 时自动关闭 credentials。

---

## 五、未验证清单

1. **Connector 端 DeviceGate ACL 与 SAS 的实际执行**：本次只验证了服务端下发的隧道 scope 与 ACL 契约一致、以及服务端中继行为；设备端是否真的按 scope 拒绝、SAS 是否可被协作者绕过（F5 的实际危害），需要 connector-v3 + 真实设备联调。
2. **meshcall Router 对 `service_methods` 的强制执行**：服务端把 scope 交给 Router，但 Router 是否真的在转发层拦截，未在真实 Router 上验证（本次用 `FakeRouterPool`）。
3. **F3 的真实 RPC 入口**：`open_tunnel/revoke_tunnel` 只经 MeshCall RPC 暴露，本次以等价 `token_principal` 直接调用 `ControlRpcService`；Router 的 principal 校验链路未在真实 Router 上验证。
4. **OIDC 模式整体**（F8、角色/entitlement/禁用状态同步）：需要真实 IdP + userinfo + status-sync 端点。
5. **真实 S3 预签名 URL**：本次用内存 `ObjectStorePort` 替身，未验证预签名 URL 的过期/重放与跨账号对象访问。
6. **frps / Caddy 真实网关链路**：只验证了控制面判定逻辑与密钥校验，未起 frp/反向代理做端到端穿透验证。
7. **推送投递归属**：APNs/JPush 未配置，`/push/*` 的注册与删除只验证了按 user 分键（`removed:false`），未验证真实投递到他人的设备。
8. **管理端的级联清理完整性**：`force_delete_device`、`delete_user` 是否彻底清理 share / 隧道 / 预览 / 对象存储，仅验证了"删后凭据失效"，未逐表核对孤儿数据。
9. **SSE / 长连接端点**（`/drive/transfers/events`、`/assistant/events`、`watch_devices`）：只做了代码审查（按 user 分频道），未做并发/泄漏压测。
10. **并发竞态**：同一资源并发写（如并发 accept 邀请、并发撤销+使用隧道）未做竞态测试；邀请 `max_uses` 的原子性未验证。
11. **速率限制的绕过**：未验证多 IP / 多 worker 下的限速是否共享（`check_rate_limit` 依赖 Redis，理论上共享）。
12. **`/assistant/*` 加密载荷语义**：E2EE 场景下服务端只存密文，未验证 DEK/KEK 信封（`/assistant/encryption`）的越权风险（属于加密设计评审，超出本次授权范围）。

---

## 六、审计方法与可复现性说明

- 测试库：`aa_sec_authz_test`（PG `127.0.0.1:55432`，跑完已 DROP；**全程未连接开发库 `agents_anywhere`**）
- Redis：使用 `fakeredis` 进程内实例（避免污染共享 Redis 的键空间；授权判定不依赖 Redis 实现）
- 应用：`create_app(...)` + `httpx.ASGITransport`，未监听任何端口（未占用 8080/8765/3001）
- 账号：seed admin + 3 个普通用户（A/B/C）各建设备；跨用户逐一打点，记录真实 status/body
- `RPC` 部分：直接调用 `app.state.control_rpc`，调用者身份以 Router 会注入的等价 `token_principal` 表示（唯一的合成点，已在 F3 中标注）
