# 测试执行报告 · 批次 3（覆盖缺口补强 + 升级部署 E2E）

**日期**：2026-12-16　**分支**：`chore/v3/self-hosting-and-security`　**基线**：`173eb255`

## 一、结论

批次 3 通过。本批次做了三件事：

1. **E2E-2 升级部署**（测试计划里我判断风险最高的场景）：**14/14 PASS**，实证「升级不会把老用户锁在外面、数据不丢、旧令牌不失效」
2. **补齐 3 个零覆盖缺口**：`aamcp_` 三条隔离路径、S3 真实预签名、终端长输出截断
3. **修 2 个真实产品缺陷**：PG 不可用 500→503（P1）、终端截断切断 UTF-8（P2）

**本批次共发现 4 个真实产品缺陷**（1 个 P1 + 2 个 P2 + 1 个 P3 观察项），全部有修复或明确记录。

## 二、E2E-2 升级部署（14/14 PASS）

### 方法
不依赖旧镜像，而是**构造真实旧库状态**再走升级路径：

1. 建空库 → `alembic upgrade v3_9`
2. **手工 `DROP COLUMN token_version`** 复现升级前 schema（原因见"发现 D"）
3. 注入旧世界数据：老用户（**3 段旧格式密码哈希，120000 迭代**）+ 既有设备
4. `alembic upgrade head`（v3_9 → v3_10）
5. 起真实服务进程，用**旧密码**登录
6. 用**升级前签发的旧令牌**（无 `ver` 声明）访问

### 结果

| 断言 | 结果 |
|---|---|
| 迁移到 v3_9 成功 | ✅ |
| 已复现升级前状态（无 `token_version` 列） | ✅ |
| 旧数据注入（1 用户 + 1 设备） | ✅ |
| 升级 v3_9 → v3_10 成功 | ✅ |
| **老用户 token_version 默认 0**（已签发旧令牌不会失效） | ✅ |
| **既有设备数据完好** | ✅ |
| 升级后仍是旧 3 段哈希（未被动过） | ✅ |
| **老用户用旧密码登录成功（未被锁在外面）** | ✅ |
| **登录后哈希透明升级为 4 段格式** | ✅ |
| **迭代数达到 OWASP 基线 600000** | ✅ |
| 第二次登录仍成功（新格式哈希可验证） | ✅ |
| **升级前签发的旧令牌（无 `ver`）仍被接受** | ✅ |

**这是测试计划里"最可能的真实故障是升级时缺配置导致起不来""升级会不会把用户锁在外面"两个担忧的直接回答。**

## 三、补齐的 3 个覆盖缺口

### 缺口 1：`aamcp_` 令牌隔离（3 个测试）

之前只用假字符串 `aamcp_fake_token` 打了 `/providers` 一处。现在走**完整 OAuth 流程**（`/oauth/register` → PKCE authorize → `/oauth/token`）拿真实签发的 grant token，先用 `/mcp` 的 `tools/list` 200 证明它真有效（对照组），再逐条验证：

| 拦截点 | 覆盖的端点 | 结果 |
|---|---|---|
| `current_user_session` | `/providers`、`/assistant/conversations`、`/auth/device/preview` | 全 403 `oauth_app_forbidden` |
| `optional_full_user_session` | `/auth/device/start`、`/auth/mobile-login/status` | 全 403 |
| `current_drive_caller` | `/drive/quota`、`/drive/entries` | 全 403，且响应体无 `remaining_bytes`/`files` |

另加：撤销 grant 后 `/mcp` 401、用户面/Drive 仍 403。**变异实证**：删掉 `current_drive_caller` 拦截 → 3 个测试全红；删掉 `optional_full_user_session` 拦截 → 2 个红。

### 缺口 2：S3 真实预签名（7 个测试）

之前**所有** S3 测试都用替身返回假 URL。现在用**真实签名器** `S3ObjectStore` + `presign_s3_url`，配 `httpx.MockTransport` 假 S3（不联网）：

- 上传 URL 含 `X-Amz-Signature`/`Date`/`Expires=900`/`Credential(64 hex)`，`X-Amz-SignedHeaders` **必须含 `content-length`**（签名绑定声明大小）
- 改 size → 签名变化；同输入确定；换 secret → 签名变化
- 下载 URL 的 `X-Amz-Expires=300`、`response-content-disposition`（ASCII + `filename*=UTF-8''`）
- 过期时间被 clamp 到 SigV4 窗口（0→1s，10⁹→604800s）
- object key 只由服务端值构成：`<prefix>/u/<uid>/<purpose>/<file_id>`
- **真实往返**：创建上传 → PUT → complete → download-url → GET，**字节一致**；伪造 `Content-Length` → 403；**跨用户下载 → 403 且未产生签名 URL**（S3 请求计数不变）
- **路径穿越**：`filename="../../../etc/passwd"` 净化为 `passwd`，key 中无 `..`、无原文件名

**变异实证**：`presign_upload` 不再签 `Content-Length` → 2 个测试红。

### 缺口 3：终端长输出截断（7 个测试 + 2 个缺陷修复）

先厘清了**两套独立实现、保留方向相反**的语义：

| 路径 | 参数 | 范围/默认 | 保留 | `truncated` |
|---|---|---|---|---|
| `TerminalManager.readOutput`（screen/delta） | `max_chars` | 512–64000 / 16000 | **尾部** | 真 |
| `exec_command` / `run_shell` | `max_output_chars` | 512–128000 / 16000 | **头部** | 真 |

测试用真实终端（pipe 模式 + `/bin/sh`，`seq 1 5000`）覆盖：留尾方向正确、`truncated` 标记、边界值（512/等长/长度-1/上限）、screen 与 delta 两路径一致、RPC 契约拒绝非法值（`invalid_argument` + `violations[].path`）、本地 MCP 静默 clamp、**UTF-8 不被切坏**。

## 四、修复的真实产品缺陷

### P1：PG 不可用返回 500 → 503（server-v3）

- **现象**：故障注入实测 PG 停机时返回 `500 Internal Server Error`，客户端与监控会误判为服务端 bug 且不会重试。
- **更深的问题（测试过程中发现）**：故障**不只以 `OperationalError` 出现**。asyncpg 方言在建连阶段发生在 SQLAlchemy 异常包装**之外**——连接被拒是**裸 `ConnectionRefusedError`**，防火墙黑洞是**裸 `TimeoutError`**。只注册 `SQLAlchemyError` 处理器仍会 500。
- **修复**：
  - 新增 `aa_control/infra/db/errors.py`：按 SQL 语义分类（`OperationalError`/`InterfaceError`/`connection_invalidated`/pool `TimeoutError`/SQLSTATE `08xxx`、`53300`、`57P01-03`）；`ProgrammingError`/`IntegrityError`/`DataError` **不映射**
  - `app.py` 注册两类处理器：`SQLAlchemyError`，以及**按 traceback 归因**的裸异常处理器（仅当 traceback 经过 sqlalchemy/asyncpg/psycopg 帧才判 503）
  - 新增 `DependencyUnavailableError`（`code=dependency_unavailable`, 503）+ `AA_CONTROL_DB_UNAVAILABLE_RETRY_AFTER`（默认 5s，>0 才带 `Retry-After`）
- **实证（同一探针，死 PG 端口）**：
```
修复前：500  Internal Server Error                        Retry-After: None
修复后：503  {"code":"dependency_unavailable","detail":"the database is temporarily
             unavailable, please retry later"}            Retry-After: 5
```
- **变异实证**：`database_unavailable→False` → 4 个测试红；`database_connection_failure→False` → 3 个（真实死端口/黑洞超时）红。

### P2：终端截断切断 UTF-8 surrogate pair（connector-v3，两个缺陷）

**缺陷 A（留尾截断）**：终端输出 emoji（2 个 UTF-16 单元）时，`max_chars=512` 读 screen 或 delta，返回文本首字符是**孤立低代理** → 编码成 `efbfbd` → 客户端看到 **`�`**。实测 49 个扫描值里 **25 个中招**。

**缺陷 B（留头截断）**：`exec_command` 在**奇数**预算（513、1001）下同样切断 → `printf '😀'×20000` 时末尾出现孤立高代理。因 512/1000/16000 恰好是偶数，此前完全没被发现。

**修复**：新增 `sliceTailChars` / `sliceHeadChars`，切点落在代理对上时前移/后移 1 个单元，同时满足「合法 UTF-8」与「长度 ≤ 预算」两个不变式。

**回归有效性实证**：把 helper 改回朴素 `slice` 再跑，对应测试立刻失败；改回修复版即通过。

### P3（观察，未改）：`run_shell` 保留头部而非尾部

终端读**留尾**（用户想看最后输出），但 `exec_command` **留头**。对「跑构建/测试」这个最常用场景，`run_shell` 恰恰把最后那段**报错**切掉了（`seq 1 5000` + cap 512 只剩 `1…155`）。

这是产品取舍（MCP 文档把该参数描述为「combined stdout+stderr 的硬上限」，留头对完整转录也有合理性），改动会变更 `run_shell` 语义与文档，**未擅自修改**，只在测试里用 characterization test 钉住现状。**需要产品决定**。

## 五、发现的结构性问题（P3，未改）

**`migrations/versions/v3_1.py` 用当前 `metadata` 建表，不是冻结快照**：

```python
def upgrade() -> None:
    for table in metadata.sorted_tables:      # ← metadata 反映今天的模型
        if table.name not in existing:
            table.create(bind=bind, checkfirst=True)
```

**影响**：
- **真实升级不受影响**（已有库只跑增量迁移，用显式 DDL）
- 只影响**全新安装**（无害，得到最新 schema）和**升级模拟**（本次就是被这个挡住，改用 `DROP COLUMN` 复现旧状态）
- 但 `downgrade` 到 base 会按**当前** metadata 删表，若某表已从 metadata 移除则删不掉 → 清理不彻底

**建议**：初始迁移应改为冻结的显式 DDL，或明确注释「此迁移反映某时点 schema」。属维护性改进，不影响本轮发版。

## 六、测试结果

| 子系统 | 批次前 | 现在 |
|---|---|---|
| server-v3 | 287 | **308 passed**（+21）/ ruff 干净 / 契约一致 |
| connector-v3 | 253 | **260（257 pass / 0 fail / 3 skipped）**（+7）/ 契约一致 |
| web-v3 | 914 | **914 passed**（未受影响）/ typecheck 通过 |
| desktop-v3 | 106 | **106/106 全绿**（未受影响） |

新增测试合计 **28 个**，全部有变异或对照实证。

## 七、待办

1. **P3 决策**：`run_shell` 是否改为保留尾部（影响最常用场景的报错可见性）
2. **批次 4**：L6 长稳（1 小时 SSE/内存/日志）+ 变异抽查复核 + 总报告
3. **E2E-3 混合版本**（旧 Connector + 新 Server）——需要旧版 connector 二进制，当前无旧构建产物，可能只能做代码级分析
