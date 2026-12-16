#!/usr/bin/env bash
# ---------------------------------------------------------------------------
# Agents Anywhere v3 —— 生成 docker/v3/.env 的强随机密钥
#
#   cd docker/v3 && ./gen-secrets.sh            # 生成 .env
#   ./gen-secrets.sh --force                    # 覆盖已存在的 .env
#   ./gen-secrets.sh --out /path/to/.env        # 写到指定路径
#
# 为什么需要它：compose 里所有敏感项都用 `${VAR:?}` 声明，留空会直接拒绝启动，
# 因此部署者必须自己生成随机值。手动拼接有几处容易出错：
#   * AA_CONTROL_SECRET 必须是 >= 32 字节的随机值（HS256 令牌签名密钥）；
#   * MESHCALL_ROUTER_AUTH 需要 pbkdf2-sha256 摘要，且明文口令必须与
#     AA_ROUTER_PASSWORD 完全一致，否则 control 连不上 Router；
#   * REDIS_PASSWORD 必须同时出现在 redis 的 --requirepass 与 control 的连接串里。
# 本脚本一次生成上面全部配对值（以及首个管理员 setup token、预览相关口令）。
#
# 依赖：openssl（随机数）或 python3（回退）。pbkdf2 摘要固定用 python3 计算。
# 生成后在 .env 里把 AA_DOMAIN 等占位域名改成自己的域名，再 `docker compose up -d --build`。
# ---------------------------------------------------------------------------
set -euo pipefail

ROOT_DIR=$(cd -- "$(dirname -- "${BASH_SOURCE[0]}")" && pwd)
TEMPLATE="$ROOT_DIR/.env.example"
OUT="$ROOT_DIR/.env"
FORCE=0

usage() {
	cat <<'EOF'
用法: ./gen-secrets.sh [--force] [--out PATH]

  --force      覆盖已存在的 .env（默认拒绝覆盖，避免冲掉已部署的密钥）
  --out PATH   输出路径（默认 docker/v3/.env）
  -h, --help   显示本帮助
EOF
}

die() {
	printf '错误: %s\n' "$*" >&2
	exit 1
}

while [ "$#" -gt 0 ]; do
	case "$1" in
	--force) FORCE=1 ;;
	--out)
		[ "$#" -ge 2 ] || die "--out 需要一个路径"
		OUT="$2"
		shift
		;;
	-h | --help)
		usage
		exit 0
		;;
	*)
		usage >&2
		die "未知参数: $1"
		;;
	esac
	shift
done

[ -f "$TEMPLATE" ] || die "找不到模板 $TEMPLATE"

if [ -e "$OUT" ] && [ "$FORCE" -ne 1 ]; then
	cat >&2 <<EOF
错误: ${OUT} 已存在，未做任何修改。

已部署的环境重新生成密钥会让现有数据与令牌全部失效（数据库口令、HS256 会话密钥、
Redis 口令都会变）。确认要覆盖请显式加 --force：

    ./gen-secrets.sh --force

（只想换某一个密钥时，请手动改 .env 里对应那一项。）
EOF
	exit 1
fi

command -v python3 >/dev/null 2>&1 || die "需要 python3 来计算 pbkdf2 摘要并写 .env"

rand_hex() { # $1 = 字节数，输出 2x 字节数的十六进制
	local bytes=$1
	if command -v openssl >/dev/null 2>&1; then
		openssl rand -hex "$bytes"
	else
		python3 -c 'import secrets,sys; print(secrets.token_hex(int(sys.argv[1])))' "$bytes"
	fi
}

# 与 connector-v3/src/host/local-router-host.ts 的 hashRouterPassword 保持同一格式：
#   pbkdf2-sha256$600000$<salt_hex 32>$<key_hex 64>
router_auth_json() { # $1 = 明文口令；输出 Router 的 auth JSON（单行）
	python3 - "$1" <<'PY'
import hashlib, json, secrets, sys

password = sys.argv[1]
salt = secrets.token_bytes(16)
key = hashlib.pbkdf2_hmac("sha256", password.encode("utf-8"), salt, 600000, 32)
digest = f"pbkdf2-sha256$600000${salt.hex()}${key.hex()}"
print(
    json.dumps(
        {
            "users": [
                {
                    "username": "control",
                    "password_hash": digest,
                    "roles": ["client", "server"],
                    "register": ["*"],
                    "call": ["*"],
                }
            ]
        },
        separators=(",", ":"),
    )
)
PY
}

printf '生成强随机密钥…\n'

POSTGRES_PASSWORD=$(rand_hex 32)         # 64 hex 字符
REDIS_PASSWORD=$(rand_hex 32)
AA_CONTROL_SECRET=$(rand_hex 32)         # HS256 签名密钥：32 字节
AA_ROUTER_PASSWORD=$(rand_hex 32)
AA_CONTROL_SETUP_TOKEN=$(rand_hex 32)    # 首个管理员的一次性建号口令
AA_PREVIEW_FRP_PLUGIN_SECRET=$(rand_hex 32)
AA_PREVIEW_TLS_ASK_SECRET=$(rand_hex 32)
AA_ROUTER_CLUSTER_KEY=$(rand_hex 32)     # 仅 compose.cluster.yml 需要（>=16 字节）
MESHCALL_ROUTER_AUTH=$(router_auth_json "$AA_ROUTER_PASSWORD")

# 用 python 按键名替换模板里的值：避免 sed 在密钥含特殊字符时出错，也保留模板注释。
POSTGRES_PASSWORD="$POSTGRES_PASSWORD" \
	REDIS_PASSWORD="$REDIS_PASSWORD" \
	AA_CONTROL_SECRET="$AA_CONTROL_SECRET" \
	AA_ROUTER_PASSWORD="$AA_ROUTER_PASSWORD" \
	AA_CONTROL_SETUP_TOKEN="$AA_CONTROL_SETUP_TOKEN" \
	AA_PREVIEW_FRP_PLUGIN_SECRET="$AA_PREVIEW_FRP_PLUGIN_SECRET" \
	AA_PREVIEW_TLS_ASK_SECRET="$AA_PREVIEW_TLS_ASK_SECRET" \
	AA_ROUTER_CLUSTER_KEY="$AA_ROUTER_CLUSTER_KEY" \
	MESHCALL_ROUTER_AUTH="$MESHCALL_ROUTER_AUTH" \
	python3 - "$TEMPLATE" "$OUT" <<'PY'
import os, sys

template_path, out_path = sys.argv[1], sys.argv[2]
keys = [
    "POSTGRES_PASSWORD",
    "REDIS_PASSWORD",
    "AA_CONTROL_SECRET",
    "AA_ROUTER_PASSWORD",
    "AA_CONTROL_SETUP_TOKEN",
    "AA_PREVIEW_FRP_PLUGIN_SECRET",
    "AA_PREVIEW_TLS_ASK_SECRET",
    "AA_ROUTER_CLUSTER_KEY",
    "MESHCALL_ROUTER_AUTH",
]

values = {}
for key in keys:
    value = os.environ.get(key, "")
    if not value:
        sys.exit(f"内部错误: 没有为 {key} 生成值")
    values[key] = value

# Docker Compose 会对 .env 里的 $ 做变量插值，所以字面量 $ 必须写成 $$。
# 只有 MESHCALL_ROUTER_AUTH 的 pbkdf2 摘要含 $；不转义的话 salt 与 key 会被
# 当成变量名展开成空串，router 收到 `pbkdf2-sha256$600000$$` 就报
# "unsupported password hash" 并重启循环。
def escape_for_env(value: str) -> str:
    return value.replace("$", "$$")

with open(template_path, "r", encoding="utf-8") as handle:
    lines = handle.read().splitlines()

seen = set()
rendered = []
for line in lines:
    key = line.split("=", 1)[0] if "=" in line and not line.lstrip().startswith("#") else None
    if key in values:
        rendered.append(f"{key}={escape_for_env(values[key])}")
        seen.add(key)
    else:
        rendered.append(line)

missing = [key for key in keys if key not in seen]
if missing:
    # 模板缺少该键时追加到末尾，保证 compose 拿得到值。
    rendered.append("")
    rendered.append("# 由 gen-secrets.sh 追加")
    for key in missing:
        rendered.append(f"{key}={escape_for_env(values[key])}")

text = "\n".join(rendered).rstrip("\n") + "\n"
# .env 里有数据库与签名密钥：只给当前用户读写。
fd = os.open(out_path, os.O_WRONLY | os.O_CREAT | os.O_TRUNC, 0o600)
with os.fdopen(fd, "w", encoding="utf-8") as handle:
    handle.write(text)
os.chmod(out_path, 0o600)
PY

chmod 600 "$OUT"

cat <<EOF

已写入 ${OUT} （权限 600），包含：
  POSTGRES_PASSWORD            数据库口令
  REDIS_PASSWORD               Redis 口令（redis --requirepass 与 control 连接串同源）
  AA_CONTROL_SECRET            HS256 令牌签名密钥（32 字节随机值）
  AA_ROUTER_PASSWORD           Router 的 control 账号口令
  MESHCALL_ROUTER_AUTH         配套的 pbkdf2-sha256 认证 JSON（与上行口令同源）
  AA_CONTROL_SETUP_TOKEN       首个管理员的一次性建号口令
  AA_PREVIEW_FRP_PLUGIN_SECRET 端口预览的内部口令（启用 --profile previews 时用）
  AA_PREVIEW_TLS_ASK_SECRET    Caddy on-demand TLS ask 口令（启用 previews 时用）
  AA_ROUTER_CLUSTER_KEY        集群模式 Router 互联密钥（compose.cluster.yml）

下一步：
  1. 编辑 ${OUT}，把占位域名换成自己的：AA_DOMAIN / AA_PREVIEW_DOMAIN 等。
  2. 启动：docker compose up -d --build
  3. 用 AA_CONTROL_SETUP_TOKEN 里的值创建第一个管理员（见 README「首个管理员」一节），
     完成后从 .env 删除该行并重新 \`docker compose up -d control\`。

注意：不要提交这个 .env（仓库 .gitignore 已忽略 docker/v3/.env）。
EOF
