from __future__ import annotations

import os

import uvicorn

# Only the loopback proxies by default. Trusting whole RFC1918 ranges let any peer inside those
# ranges spoof `X-Forwarded-For`, which bypassed the per-IP login rate limit; a real reverse proxy
# publishes its own address, so operators name it explicitly in AA_CONTROL_FORWARDED_ALLOW_IPS.
DEFAULT_FORWARDED_ALLOW_IPS = "127.0.0.1,::1"


def main() -> None:
    host = os.environ.get("AA_CONTROL_HOST", "0.0.0.0")
    port = int(os.environ.get("AA_CONTROL_PORT", "8080"))
    workers = max(1, int(os.environ.get("AA_CONTROL_WORKERS", "1")))
    forwarded_allow_ips = (
        os.environ.get("AA_CONTROL_FORWARDED_ALLOW_IPS", DEFAULT_FORWARDED_ALLOW_IPS).strip()
        or "127.0.0.1"
    )
    uvicorn.run(
        "aa_control.app:create_app",
        factory=True,
        host=host,
        port=port,
        workers=workers,
        proxy_headers=True,
        forwarded_allow_ips=forwarded_allow_ips,
    )


if __name__ == "__main__":
    main()
