# 自托管本地部署与实测（v3）

本文记录在**不使用 Docker** 的单机环境中把 v3 全栈真实跑起来的步骤，以及首次实测中确认的注意事项。Docker 部署见 [docker/v3/README.md](../../docker/v3/README.md)。

## 组成

| 组件 | 作用 | 本地端口 |
| --- | --- | --- |
| PostgreSQL | 控制面数据库（账号、设备、票据、审计；**不存对话正文**） | 55432 |
| Redis | Device Flow 状态机、限流、在线态缓存 | 56379 |
| `meshcall-router` | 控制面与设备/客户端之间的 RPC 路由与隧道 | 8765 |
| `server-v3`（`aa-control`） | 账号、设备注册、隧道签发、云盘、推送 | 8080 |
| `web-v3` | Web 工作台 | 3001 |
| `connector-v3` | 工作设备侧进程，驱动本机 Agent | 本地随机端口 |

## 1. 数据库与 Redis

用 `Postgres.app` 自带二进制或系统 PostgreSQL 均可。关键要求：库名与 `alembic.ini` 一致，或通过 `AA_CONTROL_DB_URL` 指定。

```bash
PGBIN=/Applications/Postgres.app/Contents/Versions/latest/bin
$PGBIN/initdb -D .local-dev/pgdata -U postgres
$PGBIN/pg_ctl -D .local-dev/pgdata -o "-p 55432 -c listen_addresses=127.0.0.1" -w start
$PGBIN/psql -h 127.0.0.1 -p 55432 -U postgres -c "CREATE ROLE agents_anywhere LOGIN PASSWORD 'agents_anywhere_dev_password' CREATEDB"
$PGBIN/psql -h 127.0.0.1 -p 55432 -U postgres -c "CREATE DATABASE agents_anywhere OWNER agents_anywhere"
redis-server --port 56379 --bind 127.0.0.1 --daemonize yes
```

## 2. 数据库迁移

```bash
cd server-v3
export AA_CONTROL_DB_URL='postgresql+asyncpg://agents_anywhere:agents_anywhere_dev_password@127.0.0.1:55432/agents_anywhere'
uv run alembic upgrade head   # v3_1 → v3_9
```

> ⚠️ **变量名是 `AA_CONTROL_DB_URL`，不是 `AA_CONTROL_DATABASE_URL`。** 写错不会报错，服务会静默连到默认连接串——指向别的库时极难察觉。

## 3. meshcall-router

Router 是独立 Go 二进制（npm 平台包 `meshcall-router-darwin-arm64@0.5.1`），需要一份 **auth 文档**：

```bash
# 密码摘要必须用 router 自带的 hash-password 生成（从 stdin 读）
H=$(echo -n 'control-dev-password' | ./meshcall-router hash-password)

cat > auth.json <<EOF
{
  "users": [
    { "username": "control", "password_hash": "$H", "roles": ["server", "client"], "register": ["*"], "call": ["*"] }
  ],
  "api_keys": []
}
EOF

./meshcall-router -host 127.0.0.1 -port 8765 \
  -auth-file auth.json \
  -http-cors-origin 'http://127.0.0.1:3001'
```

要点（都是实测踩过的）：

- **`roles` 只接受 `"server"` / `"client"`**；服务端要注册服务用 `server`，客户端调用用 `client`。
- **`register`** 控制可注册的服务模式，**`call`** 控制可调用的方法（`服务/方法`、`服务/*` 或 `*`）。缺 `call` 时控制面能连上但 `whoami`/`Registry` 调用会被拒，`/readyz` 的 `meshcall_routers` 就是 false。
- **`-http-cors-origin` 必须包含 Web 的 origin**：浏览器 WebSocket 连接会被 Router 拒绝，症状是工作台显示「Connection was lost / 正在重连…」，而服务端日志完全健康——很容易误判成前端 bug。
- 密码摘要不接受自己用 PBKDF2 拼的串，必须走 `hash-password`。

## 4. 控制面

```bash
cd server-v3
export AA_CONTROL_DB_URL='postgresql+asyncpg://agents_anywhere:agents_anywhere_dev_password@127.0.0.1:55432/agents_anywhere'
export AA_CONTROL_REDIS_URL='redis://127.0.0.1:56379/0'
export AA_CONTROL_SECRET='<32 字节以上的随机串>'
export AA_CONTROL_PUBLIC_ORIGIN='http://127.0.0.1:8080'
export AA_CONTROL_WEB_ORIGIN='http://127.0.0.1:3001'
export AA_CONTROL_CORS_ORIGINS='http://127.0.0.1:3001'
export AA_CONTROL_ROUTER_URL='ws://127.0.0.1:8765'
export AA_CONTROL_ROUTER_USERNAME=control
export AA_CONTROL_ROUTER_PASSWORD=control-dev-password
uv run python -m aa_control.main
```

验证：

```bash
curl -s http://127.0.0.1:8080/healthz
curl -s http://127.0.0.1:8080/readyz   # 三项 checks 全 true 才算就绪
curl -s http://127.0.0.1:8080/auth/config
```

> ⚠️ **控制面 HTTP API 挂在根路径**（`/auth/config`、`/devices/register`）。`/api/control` 前缀只存在于 `docker/v3` 的 Caddy（`handle_path` 会剥掉它）。**直连控制面时客户端基址必须写 `http://host:8080`，不能带 `/api/control`**，否则所有请求 404。

## 5. Web 工作台

```bash
cd web-v3
export NEXT_PUBLIC_AA_CONTROL_URL='http://127.0.0.1:8080'   # 无 /api/control 前缀
corepack yarn dev        # http://127.0.0.1:3001
```

`NEXT_PUBLIC_*` 是编译期内联的，改完必须重启 dev server 并清 `.next`，否则旧值仍留在客户端 bundle 里。

## 6. 让设备上线

```bash
cd connector-v3
node dist/src/cli.js login --data-dir <dir> --server http://127.0.0.1:8080 --access-level full --no-browser
# 用打印出的 user_code 在已登录的浏览器里打开 http://127.0.0.1:8080/claim?code=<user_code> 完成认领
node dist/src/cli.js online  --data-dir <dir> --mode normal
node dist/src/cli.js agents enable claude --data-dir <dir>
node dist/src/cli.js serve --rpc --data-dir <dir>
```

`online` 必须在 `serve` 运行时执行（否则报 `not_running`）。设备上线后，Web 侧边栏「工作设备」下即出现该设备。

## 首次实测结论（2026-12-14）

在本机以真实 `claude`（2.1.181）与 `codex`（0.148.0）测试：

- **本地优先成立**：Connector 在 `online:false / logged_in:false` 下即可驱动真实 Claude 会话、终端、文件、日志，全程零云端依赖。
- **跨设备成立**：浏览器新建会话 → 真实 Claude 回复（流式，6.8s 内 28 次增量）→ 审批卡片点「Allow」→ 文件真实落盘 → 刷新后会话与审批记录仍在、可继续发消息。
- **隐私承诺成立**：控制面 PG 中没有任何会话/消息/Timeline 表；Connector 的 `sessions_meta` 只存标题等元数据，`session_sidecar_items` **没有 `content` 列**（结构上无法存正文）。
- 未覆盖：加密（E2EE）模式、云盘、端口预览、推送、终端真实 PTY（本机沙箱禁用 node-pty）。
