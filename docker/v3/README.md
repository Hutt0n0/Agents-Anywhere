# Docker v3 自托管部署

本目录是 Agents Anywhere v3 的**现役**自托管部署模板（单主域名架构）。

> **没有官方云，也没有内置更新源。** 所有域名默认值都是占位符：
> `aa.example.test`（主域）、`preview.aa.example.test`（端口预览）、`idp.example.test`（OIDC IdP）。
> 部署前必须换成你自己的域名与密钥；占位域名解析不到，Caddy 申请证书会失败。
> 需要「保证解析不到」的占位值时可用 `aa.invalid`（RFC 2606 保留 TLD）。

## 组成

| 服务 | 作用 | 对外地址 |
| --- | --- | --- |
| `caddy` | HTTPS 证书、反向代理、`/api/control` 与 `/mesh` 分流 | `https://<AA_DOMAIN>`（80 / 443） |
| `web` | `web-v3`（Next.js standalone） | 与 `caddy` 同域 |
| `control` | `server-v3` 控制面：账号/OIDC、设备、隧道准入、云盘、MCP、推送 | `https://<AA_DOMAIN>/api/control` |
| `router` | `meshcall-router`，客户端与 Connector 之间的 RPC 转发 | `wss://<AA_DOMAIN>/mesh` |
| `postgres` / `redis` | 控制面的数据库与协调 | 不对外 |
| `migrate` | 启动前执行 Alembic 迁移（一次性容器） | — |
| `s3`（`--profile drive`） | 内置 RustFS 对象存储，云盘直传直下 | `https://<AA_DOMAIN>/aa-drive` |
| `frps`（`--profile previews`） | 端口预览网关（frp） | `*.<AA_PREVIEW_DOMAIN>`、TCP 7000 |

控制面只保存账号、设备、隧道与云盘元数据；对话、消息、附件留在各台工作设备的 Connector 上。

## 快速开始

前提：一台有公网 IP 的 Linux 服务器（装好 Docker 与 Compose v2），并且 `AA_DOMAIN` 的 A 记录已指向这台服务器。

```bash
cd docker/v3
# 第 0 步：生成强随机密钥（数据库/Redis 口令、HS256 签名密钥、Router 认证 JSON、
# 首个管理员 setup token、预览相关口令）。已存在 .env 时会拒绝覆盖，除非加 --force。
./gen-secrets.sh
# 第 1 步：编辑 .env，把 AA_DOMAIN 等占位域名换成自己的域名
# 第 2 步：启动
docker compose up -d --build
```

`gen-secrets.sh` 只填密钥，不填域名；也可以不用它、自己生成（`openssl rand -hex 32`），但下面
这些**必填**项必须是非空的强随机值——留空时 `docker compose` 会直接拒绝启动
（`required variable ... is missing a value`），不会拿公开的默认值把服务跑起来：

- `AA_DOMAIN`：你自己的主域名（不要用 `aa.example.test` 上线）
- `POSTGRES_PASSWORD`、`REDIS_PASSWORD`：数据库与 Redis 口令
- `AA_CONTROL_SECRET`：HS256 令牌签名密钥，**至少 32 字节随机值**；泄露即可伪造任意用户（含管理员）令牌
- `AA_ROUTER_PASSWORD`：Router 的 `control` 账号口令（Router 经 Caddy 暴露在公网 `/mesh`）
- `MESHCALL_ROUTER_AUTH`：Router v0.5 的 pbkdf2 摘要 JSON，明文口令必须与 `AA_ROUTER_PASSWORD`
  同源；`gen-secrets.sh` 会成对生成，手工拼容易配错
- `AA_CONTROL_SETUP_TOKEN`：创建**第一个管理员**用的一次性口令，见下节
- 启用 Port Previews 时的 `AA_PREVIEW_DOMAIN`、`AA_PREVIEW_FRP_SERVER_ADDR`、`AA_PREVIEW_FRP_PLUGIN_SECRET`（后者为空时 server-v3 会 fail closed）

> `docker/v3/.env` 里有数据库与签名密钥，不要提交。仓库根 `.gitignore` 目前只忽略 `.env.local` / `.env.*.local`，提交前请自行确认 `git status` 里没有 `.env`。

### 第一个管理员

服务端不允许「零用户时第一个注册者自动成为管理员」，所以首次建号要显式带着 setup token：

1. `gen-secrets.sh` 生成的 `.env` 里已有 `AA_CONTROL_SETUP_TOKEN=<随机值>`；自己部署时也可手工填一个
   32 字节以上的随机值。该项为空时 compose 会拒绝启动。
2. `docker compose up -d --build` 启动后，在 Web 端首次注册页面填写你自己的邮箱/口令，
   并在「建号口令 / setup token」一栏填入 `.env` 里那个值。
3. 建号成功后：保持 `AA_CONTROL_REGISTRATION_OPEN=false`（默认值），从 `.env` 删掉
   `AA_CONTROL_SETUP_TOKEN` 那一行，再执行 `docker compose up -d control` 让容器重建。
   之后任何人都无法再通过 setup token 建号；新用户只能由管理员在后台创建。

> `AA_CONTROL_SETUP_TOKEN` 是**一次性**凭据：它只在库里还没有管理员时有效，且不随注册开关变化。
> 用完请把它从 `.env` 删掉，避免它以环境变量的形式长期留在部署机上。
## 可选 profile

```bash
# 云盘（内置 RustFS）：再设置 AA_S3_ENDPOINT=http://s3:9000、
# AA_S3_PUBLIC_ENDPOINT=https://<你的域名>、AA_S3_ACCESS_KEY_ID/SECRET
docker compose --profile drive up -d --build

# 端口预览：先 cp frps.toml.example frps.toml（compose 会挂载这个文件）
cp frps.toml.example frps.toml
docker compose --profile previews up -d --build

# 端口预览 + 独立泛域名证书续签（推荐，首开更快、避免 Let's Encrypt 周限额）
docker compose -f compose.yml -f compose.preview-wildcard.yml --profile previews up -d

# 3 节点高可用集群（etcd + 3 router + 3 control，需先设 AA_ROUTER_CLUSTER_KEY）
docker compose -f compose.cluster.yml up -d --build
```

预览通配符证书（DNS-01、火山引擎 DNS 默认、可切换服务商）的完整步骤见
[PREVIEW_WILDCARD_TLS.md](PREVIEW_WILDCARD_TLS.md)；集群模式使用 `Caddyfile.cluster`，单机模式使用
`Caddyfile`，泛域名证书模式使用 `Caddyfile.preview-wildcard`。

## 安全加固与网络分段

模板默认按「最小暴露面」配置，若你改过 compose 或 Caddyfile，合并上游改动时请保留这些行为：

- **网络分段**：`frontend`（caddy + web）、`backend`（caddy + control + router + s3 + frps +
  集群的 etcd）、`data`（postgres + redis + migrate，`internal: true` 无外网出口）。
  数据库与 Redis 只对控制面可达；不要为了排障方便把它们接到 `backend`。
- **Redis 口令**：`redis-server --requirepass` 与 control 的 `AA_CONTROL_REDIS_URL`
  共用 `REDIS_PASSWORD`，两处必须同时改。自定义口令请只用 URL 安全字符，或自行做百分号编码。
- **容器加固**：所有服务 `no-new-privileges` + `cap_drop: ALL`；postgres / redis / caddy
  只加回各自启动所需的最小 capability（chown/setuid、NET_BIND_SERVICE）。
  web 镜像以非 root 用户 `10001:10001` 运行。
- **安全响应头**：主域全站带 HSTS、`X-Content-Type-Options`、`X-Frame-Options: DENY`、
  `Referrer-Policy`。`X-Frame-Options` 故意是 `DENY`——工作台能操作设备与审批，
  不能被其它站点 iframe 嵌套。**预览子域不能加这个头**，工作台要在 iframe 里打开预览页面；
  预览块因此单独配置。
- **请求体上限**：`/api/control/*` 与 `/mcp` 限 8MB，云盘走 S3 直传（`/<bucket>/*` 仍是 2GB）。
  如果你的部署通过控制面上传更大的附件，请同步调整这里的 `max_size`。
- **健康检查端点**：`/healthz` 保持公开（客户端连通性探测、Desktop 更新公告用，字段被
  `desktop-v3` 读取，不要删 `desktop_*`）；`/readyz` 只对容器内部与 Caddy `health_uri` 开放，
  公网访问返回 404。

镜像与 Action 版本都已固定（见 compose 注释）：`caddy` / `postgres` / `rustfs` / `acme.sh` 固定到
完整版本，`frps` / `etcd` / `uv` 原本就是完整版本；GitHub Actions 固定到 40 位提交 SHA。
需要升级时请显式改版本号，不要改回 `latest` 或浮动主版本。

> 仍跟随主版本的镜像：`redis:8-alpine`、`node:22-alpine`（web/router 构建）、`python:3.12-slim`
> （server-v3 构建）。它们的 digest 需要在有网络的环境里补：
> `docker manifest inspect redis:8-alpine | grep digest`（或在 `docker build/pull` 后用
> `docker images --digests` 取 `RepoDigests`），然后写成 `image: redis:8@sha256:...`。

## 升级须知（从旧模板升级）

下面这些改动会让**照旧版 `.env` 直接起容器**失败，升级前必须补齐：

1. `POSTGRES_PASSWORD` / `AA_CONTROL_SECRET` / `AA_ROUTER_PASSWORD` 在 `.env.example` 里已改成空值，
   以前照抄示例里 `change-me-...` 的部署必须换成真正的随机值（否则等于用公开弱密钥）。
2. 新增必填 `REDIS_PASSWORD`：Redis 现在带 `--requirepass`，control 的连接串也改成
   `redis://:<口令>@redis:6379/0`。漏填时 `docker compose` 会直接报 `required variable`。
3. 新增必填 `AA_CONTROL_SETUP_TOKEN`：首个管理员必须用该 token 建号（见上文）。
4. 启用 `--profile previews` 且使用 `Caddyfile` / `Caddyfile.cluster` 时，新增必填
   `AA_PREVIEW_TLS_ASK_SECRET`：Caddy 的 on-demand TLS `ask` URL 现在携带该口令，
   留空会导致预览证书签发恒失败（server-v3 对该端点 fail closed）。
5. 服务被放进新建的 `frontend` / `backend` / `data` 网络：升级后需要
   `docker compose up -d`（会重建容器）而不是 `docker compose restart`，否则老容器没有新网络。
6. 安全响应头现在覆盖整站（含 Web 页面）。如果你的业务把主域页面嵌在别的站点 iframe 里，
   需要在 Caddyfile 里单独放宽该路由的 `X-Frame-Options`。

升级检查清单：

```bash
cd docker/v3
./gen-secrets.sh --force     # 或在现有 .env 里补齐上面 1–4 项
# 编辑 .env：保留原有域名，补 AA_CONTROL_SETUP_TOKEN / REDIS_PASSWORD / AA_PREVIEW_TLS_ASK_SECRET
docker compose config >/dev/null   # 只剩配置错误时才需要通过
docker compose up -d
```

## 更新（自更新）

更新源由部署方自己掌握，仓库里没有指向官方发布的固定地址：

- **Docker 镜像**：`.github/workflows/release-v3.yml` 按 `github.repository_owner` 动态推送
  `ghcr.io/<你的组织>/aa-{control,web,router}`；也可以在本机 `docker compose build` 自建。
- **拉取新版本**：`docker compose pull && docker compose up -d`（用 `build:` 的服务改成
  `docker compose up -d --build`）。
- **Desktop 自动更新**：发布工作流生成的 `latest*.yml` feed 需指向你自己的 Release 地址
  （`AA_DESKTOP_UPDATE_FEED_URL` / `AA_DESKTOP_UPDATE_PRERELEASE_FEED_URL`），或通过 `/healthz`
  返回的 `AA_DESKTOP_LATEST_VERSION` / `AA_DESKTOP_RELEASE_NOTES` / `AA_DESKTOP_DOWNLOAD_URLS` 公告。
- **Connector / Orches CLI**：`@agents-anywhere/connector` 是上游包名；自托管分发时改成你自己的 npm scope
  或私有 registry 后再发布。

## 相关文档

- [v3 架构提案](../../docs/v3/next-architecture-proposal.md)
- [v3 发布与 CI 指南](../../docs/v3/release-cicd.md)
- [升级指南](../../docs/upgrading.md)
- [预览通配符证书](PREVIEW_WILDCARD_TLS.md)
