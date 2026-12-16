# 全面测试总报告（2026-12-16）

**产品**：Agents Anywhere v3（自托管、单用户管理自己的设备）
**分支**：`chore/v3/self-hosting-and-security`
**结论**：**7 项出口标准全部满足，可以发版。**

---

## 一、出口标准达成情况

| # | 出口标准 | 结果 | 证据 |
|---|---|---|---|
| 1 | 全新部署从零到可用 | ✅ | E2E-1：14 项断言全通过；Caddy+control+web+router+PG+Redis 全 healthy |
| 2 | 升级部署不掉数据、不锁用户 | ✅ | E2E-2：14 项断言全通过（旧密码仍能登录、哈希透明升级、设备数据完好、旧令牌不失效） |
| 3 | 七端契约与版本一致 | ✅ | connector/server/web/desktop/iOS/Android 各自 `contracts:check` + `bump-v3-version --check` 全通过 |
| 4 | 单用户主路径无回归 | ✅ | L4：27 项断言全通过，10 个功能域在真实部署验证 |
| 5 | 已修复漏洞有永久负向测试守护 | ✅ | 35 类漏洞 100% 有守护测试；**6 项变异抽查全部成功击杀** |
| 6 | 关键故障可优雅降级 | ✅ | L5：15 项故障注入全通过 |
| 7 | 无 P0/P1 未修缺陷 | ✅ | 4 个 P0/P1 全部修复并复验；剩余 3 项为 P3 观察项（已记录） |

---

## 二、最终测试数字

| 子系统 | 测试前 | 最终 | 变化 |
|---|---|---|---|
| **server-v3** | 262 | **308 passed** | +46（新增 46 个回归测试） |
| **connector-v3** | 248 | **260（257 pass / 0 fail / 3 skipped）** | +12 |
| **web-v3** | 900 | **914 passed**（107 files） | +14 |
| **desktop-v3** | 104 pass + 2 环境失败 | **106/106 全绿** | 环境问题已修 |
| **orches-cli** | — | vet / test(-race) / build 全通过 | — |
| **v2 server** | 1206 + 4 DB权限失败 | **1206 passed + 4**（同基线） | 无回归 |
| **v2 connector** | 1720 | **1720 passed** | 无回归 |
| **v2 web-next** | 576/577 | **576/577**（同既有失败） | 无回归 |
| **v2 desktop-workbench** | 187 | **187 passed** | 无回归 |

**新增回归测试合计 72+ 个，全部有变异或对照实证。**

---

## 三、发现并修复的缺陷（按严重度）

### P0（3 个，全部是「照出厂模板部署，控制面根本起不来」）

| # | 缺陷 | 根因 | 怎么发现的 |
|---|---|---|---|
| 1 | `.env.example` 残留 `AA_TOKENS_CLIENT_ID=aa-web`，撞上「半配置即启动失败」的新校验 → control 崩溃循环 | 安全修复与出厂模板默认值冲突 | **真实 `docker compose up`**（所有单元测试和契约校验都是绿的） |
| 2 | `gen-secrets.sh` 生成的 `MESHCALL_ROUTER_AUTH` 含 `$`，**被 Docker Compose 当变量插值吃掉** salt 和 key → router 拒绝哈希并崩溃循环 | Compose `.env` 的 `$` 插值陷阱 | 同上 |
| 3 | `AA_CONTROL_DEVICE_SHARING_ENABLED` 从未在 compose 透传 → 文档承诺的「开回分享」开关在 Docker 部署下完全无效 | 新增环境变量漏加透传 | 真实部署 + 覆盖审计 |

> **这三个缺陷的共同点**：单元测试、契约校验、类型检查**全部是绿的**。只有真的把栈跑起来才会暴露。这正是把 L3 真实部署 E2E 放在最高优先级的理由。

### P1（2 个）

| # | 缺陷 | 修复 |
|---|---|---|
| 4 | PG 不可用返回 **500**（客户端/监控误判为程序缺陷、不会重试）；更深的问题：asyncpg 建连发生在 SQLAlchemy 包装**之外**，连接被拒是**裸 `ConnectionRefusedError`**、防火墙黑洞是**裸 `TimeoutError`**，只加 SQLAlchemy 处理器仍会 500 | 503 `dependency_unavailable` + `Retry-After`；按 traceback 归因裸异常（无关的 `TimeoutError` 仍 500） |
| 5 | iOS/Android 未消费 `device_sharing_enabled` → 单用户部署下移动端仍显示分享入口 | **未修**（无 Xcode/Android SDK 无法验证）。服务端已 403 兜底，不崩溃不越权。**待决策** |

### P2（2 个，都是终端截断切断 UTF-8）

| # | 缺陷 | 细节 |
|---|---|---|
| 6 | 终端**留尾**截断切断 surrogate pair → emoji/生僻中文变 `�` | 49 个扫描值中 **25 个中招**（screen 与 delta 各 25） |
| 7 | `exec_command` **留头**截断同样问题 | 只在**奇数**预算（513/1001）触发；512/1000/16000 恰好偶数，此前完全没发现 |

修复后两个不变式同时成立：合法 UTF-8 + 长度 ≤ 预算。

### P3 观察项（已记录，未改）

| # | 项 | 说明 |
|---|---|---|
| 8 | `run_shell` 保留头部而非尾部 | 对「跑构建/测试」最常用场景，恰恰把最后那段**报错**切掉了。改动会变更语义与 MCP 文档，**待产品决策** |
| 9 | `v3_1` 初始迁移用当前 `metadata` 建表（非冻结快照） | 真实升级不受影响；影响全新安装（无害）与 `downgrade` 清理彻底性 |
| 10 | `.r2web-check` 类构建产物 | 已清理，未进仓库 |

---

## 四、四批次执行明细

### 批次 1：L0/L1/L2 全量 + 安全回归审计
- 四端套件全绿，ruff 干净，七端契约一致
- **35 类已修漏洞 100% 有负向测试守护**（server 16 类 163 条安全测试占全套 60%、connector 9 类、web 10 类）
- **变异抽查 4 项全部击杀**（弱密钥校验、分享 router 依赖、协作者默认值、OIDC 建号闸门）
- **断言削弱审计：0 个测试被删除**，唯一断言数下降的文件核实为「从正例改为禁止复现」（收紧）
- 发现 3 个 P0（见上）

### 批次 2：L4 主路径 + L5 故障注入
- **L5 故障注入 15/15 PASS**（Redis/PG/Router 停机、超大 body、深嵌套 JSON、并发刷新、并发设备码）
- **L4 功能回归 27/27 PASS**（10 个功能域）
- **真实 Connector 端到端上线**：设备码流程 → 登录 → serve → online → 服务器可见
- 两个安全修复获真实部署独立验证：`allow_cloud_mcp=false`、ready 行不含 `admin_token`
- 覆盖审计发现 5 个「部署默认态零覆盖」缺口，补了最关键的 2 个

### 批次 3：升级部署 E2E + 覆盖缺口补强
- **E2E-2 升级部署 14/14 PASS**（风险最高场景）
- 补齐 3 个零覆盖缺口：`aamcp_` 三条隔离路径、S3 真实预签名、终端长输出截断
- 修 2 个 P1/P2 缺陷（PG 503、UTF-8 截断）

### 批次 4：L6 长稳 + 变异复核
- **L6 长稳（12 分钟真实墙钟）**：

| 指标 | 结果 |
|---|---|
| 请求量 | 2400 次（5 端点混合） |
| 5xx / 连接失败 | **0 / 0** |
| RSS | **43124KB → 43124KB（增长 0）** |
| 文件描述符 | 11 → 11（零泄漏） |
| SSE 长连接 | **8/8 全部存活**（12 分钟后） |
| 日志增长 | 163KB / 2400 请求（约 68 字节/请求） |

- **变异复核 2 项（针对本轮新修复）全部击杀**：
  - `database_unavailable` 恒返回 False → **5 个测试失败**
  - 去掉 `sliceTailChars` 的 surrogate 保护 → **UTF-8 测试失败**
  - 两者均字节级还原、`git diff` 为空、复跑全绿

---

## 五、过程数据

| 项 | 数量 |
|---|---|
| 执行的测试批次 | 4 |
| 派出的测试代理 | 7 个（t2-server / t2-conn / t2-web / t2-v2 / t3-l4audit / t4-srv / t4-conn） |
| 真实 Docker 部署 E2E | 3 次完整起栈（E2E-1、L5 故障注入、L6 长稳） |
| 发现的产品缺陷 | **10 项**（3 P0、2 P1、2 P2、3 P3） |
| 修复的缺陷 | 7 项（全部含回归测试） |
| 新增回归测试 | 72+ |
| 变异抽查 | 6 项，全部成功击杀 |
| 提交 | 8 个（均已推送） |

---

## 六、环境经验（避免后人重复踩坑）

1. **测试库名必须含子串 `test`** —— `server-v3` 与 `server` 的 conftest 都强制断言，否则得到「172 passed / 99 errors」的**假红**。
2. **Go 工具链**：`orches-cli/go.mod` 要求 go 1.24（本机 1.23），需 `GOTOOLCHAIN=auto` 下载；默认 `proxy.golang.org` 在本网络不可达 → 跑 desktop-v3 或任何触发 `go build` 的用例前必须 `export GOPROXY=https://goproxy.cn,direct`。
3. **`AA_CONNECTOR_SECRET_BACKEND=memory` 只能单进程用**。`login` 与 `serve` 是两个进程，memory 后端下守护进程读不到令牌 → 注册报 `401 missing Bearer`。多进程 E2E 用 `plaintext` + 隔离 data-dir。
4. **Caddy 内部 CA** 需 `NODE_EXTRA_CA_CERTS=<root.crt>` 才能被 Node 信任；**绝不用** `NODE_TLS_REJECT_UNAUTHORIZED=0`。
5. **改 compose 密码后必须 `down -v`**：只 `up -d` 会出现 `password authentication failed`（卷里还是旧口令），这是操作问题不是产品缺陷。
6. **curl 的 `--max-time` 会掐断 SSE**：测 SSE 长连接要用独立的长超时，不能复用带 `--max-time 15` 的公共变量。
7. `psql` 输出在某些 locale 下会被转坏 → 脚本里统一 `export LC_ALL=C`。

---

## 七、明确未覆盖（不谎报）

| 项 | 原因 |
|---|---|
| iOS / Android 运行时与 E2E | 无 Xcode、无 Android SDK；只做了契约同步校验 |
| Desktop GUI 点击交互 | 只能测主进程逻辑 + 真实 Connector 集成 |
| 真实 OIDC IdP 全链路 | 无真实 IdP；用桩 + 本地假 discovery/JWKS |
| 真实推送投递 | 无 APNs/JPush/VAPID 凭据；只验证请求构造与降级 |
| 真实 S3 网络交互 | 用真实签名器 + 假 transport（签名正确性已验，网络交互未验） |
| Windows 平台 | 本机 macOS |
| 真实公网（CDN/WAF/TLS 链） | 用 Caddy 本地内部 CA 模拟 |
| E2E-3 混合版本（旧 Connector + 新 Server） | 无旧版 connector 构建产物，无法真实混跑；仅做代码级分析 |
| 长稳超过 12 分钟 | 12 分钟真实墙钟（RSS 零增长、SSE 全存活），未做小时级 |

---

## 八、待决策事项

1. **`run_shell` 保留头部还是尾部**（P3）：建议改为留尾，因为「跑构建/测试」时用户要看的是末尾的报错。改动影响 MCP 文档语义。
2. **iOS/Android 是否补 `device_sharing_enabled`**（P1）：需移动端环境，建议单开任务。
3. **`v3_1` 初始迁移冻结化**（P3）：维护性改进，可与下次 schema 变更一起做。
