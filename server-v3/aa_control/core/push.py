"""Push notification constants shared by the enqueue service and platform senders.

Hard privacy invariant: notices about encrypted devices carry only the fixed,
content-free texts below. Senders rebuild encrypted payloads from these
constants instead of trusting whatever title/body the queued job holds.
"""

from __future__ import annotations

import base64
import binascii
import json
from collections.abc import Sequence
from dataclasses import dataclass
from urllib.parse import urlparse

from cryptography.hazmat.primitives.asymmetric import ec

from aa_control.core.egress import EgressBlockedError, validate_egress_target
from aa_control.core.models import PushEventType

ENCRYPTED_PUSH_TITLE = "Agents Anywhere"

GENERIC_ENCRYPTED_ALERTS: dict[PushEventType, str] = {
    "approval": "您有一条待处理的审批请求，请打开客户端查看。",
    "activity": "加密设备有新动态，请打开客户端查看。",
    "error": "加密设备有状态提醒，请打开客户端查看。",
}

DEFAULT_NORMAL_TITLES: dict[PushEventType, str] = {
    "approval": "待处理审批",
    "activity": "会话更新",
    "error": "运行异常",
}

# How long APNs / JPush / Web Push keep an undelivered notice before dropping it.
PUSH_TTL_SECONDS: dict[PushEventType, int] = {
    "approval": 24 * 3600,
    "activity": 3600,
    "error": 24 * 3600,
}

# Approvals and errors wake the device immediately; activity may be batched for power.
HIGH_PRIORITY_EVENTS: frozenset[PushEventType] = frozenset({"approval", "error"})

PUSH_PAYLOAD_VERSION = 1

# Exact 16-swatch categorical palette shared with web-v3's `DEVICE_COLOR_PALETTE` / `resolveDeviceColor`.
# The first 8 primary swatches are kept in fixed order for deterministic fallback hashing.
DEFAULT_DEVICE_COLOR_COUNT = 8
DEVICE_COLOR_PALETTE: tuple[str, ...] = (
    "emerald",
    "blue",
    "violet",
    "amber",
    "rose",
    "orange",
    "green",
    "crimson",
    "teal",
    "cyan",
    "sky",
    "indigo",
    "purple",
    "fuchsia",
    "lime",
    "yellow",
)


def resolve_device_color_id(device_id: str, custom_color: str | None = None) -> str:
    """Resolve a device's palette ID identically to web-v3's `resolveDeviceColor`."""
    if custom_color and custom_color in DEVICE_COLOR_PALETTE:
        return custom_color
    h = 0
    for ch in device_id:
        h = (h * 31 + ord(ch)) & 0xFFFFFFFF
    return DEVICE_COLOR_PALETTE[h % DEFAULT_DEVICE_COLOR_COUNT]

MAX_WEB_PUSH_ENDPOINT_LEN = 1500
MAX_WEB_PUSH_TOKEN_LEN = 2048
MAX_MOBILE_PUSH_TOKEN_LEN = 512


@dataclass(frozen=True, slots=True)
class WebPushSubscription:
    """Validated browser PushSubscription ready for RFC 8291 encryption."""

    endpoint: str
    p256dh: bytes
    auth: bytes

    def to_storage_json(self) -> str:
        return json.dumps(
            {
                "endpoint": self.endpoint,
                "keys": {
                    "p256dh": b64url_encode(self.p256dh),
                    "auth": b64url_encode(self.auth),
                },
            },
            separators=(",", ":"),
        )


def b64url_encode(data: bytes) -> str:
    return base64.urlsafe_b64encode(data).rstrip(b"=").decode("ascii")


def b64url_decode(value: str, *, field_name: str) -> bytes:
    cleaned = value.strip()
    if not cleaned:
        raise ValueError(f"{field_name} must be non-empty")
    padding = "=" * (-len(cleaned) % 4)
    try:
        return base64.urlsafe_b64decode(cleaned + padding)
    except (ValueError, binascii.Error):
        raise ValueError(f"{field_name} is not valid base64url") from None


def validate_web_push_subscription(
    *,
    endpoint: str,
    p256dh: str,
    auth: str,
    allow_private: bool = False,
    allowed_hosts: Sequence[str] = (),
    check_egress: bool = True,
) -> WebPushSubscription:
    """Validate an HTTPS Web Push endpoint and its P-256 ECDH / auth secret keys.

    The endpoint is attacker-supplied (it comes from the browser), so it is also run through the
    SSRF guard: only a public HTTPS host is accepted. ``allow_private`` / ``allowed_hosts`` are the
    explicit operator escape hatches for a self-hosted push gateway.
    """
    cleaned_endpoint = endpoint.strip()
    if not cleaned_endpoint or len(cleaned_endpoint) > MAX_WEB_PUSH_ENDPOINT_LEN:
        raise ValueError("Web Push endpoint must be a non-empty HTTPS URL")
    parsed = urlparse(cleaned_endpoint)
    if parsed.scheme != "https" or not parsed.netloc or not parsed.hostname:
        raise ValueError("Web Push endpoint must use https:// with a valid host")
    if parsed.username or parsed.password:
        raise ValueError("Web Push endpoint must not contain user credentials")
    if check_egress:
        try:
            validate_egress_target(
                cleaned_endpoint,
                allow_private=allow_private,
                allowed_hosts=allowed_hosts,
            )
        except EgressBlockedError as exc:
            raise ValueError(f"Web Push endpoint is not an allowed destination: {exc}") from None

    p256dh_bytes = b64url_decode(p256dh, field_name="keys.p256dh")
    if len(p256dh_bytes) != 65 or p256dh_bytes[0] != 0x04:
        raise ValueError("keys.p256dh must be a 65-byte uncompressed P-256 public key")
    try:
        ec.EllipticCurvePublicKey.from_encoded_point(ec.SECP256R1(), p256dh_bytes)
    except ValueError:
        raise ValueError("keys.p256dh is not a valid point on P-256") from None

    auth_bytes = b64url_decode(auth, field_name="keys.auth")
    if len(auth_bytes) != 16:
        raise ValueError("keys.auth must decode to 16 bytes")

    sub = WebPushSubscription(endpoint=cleaned_endpoint, p256dh=p256dh_bytes, auth=auth_bytes)
    if len(sub.to_storage_json()) > MAX_WEB_PUSH_TOKEN_LEN:
        raise ValueError("Web Push subscription exceeds maximum stored size")
    return sub


def parse_web_push_subscription_json(
    raw: str,
    *,
    allow_private: bool = False,
    allowed_hosts: Sequence[str] = (),
) -> WebPushSubscription:
    """Decode and validate a stored Web Push subscription JSON string."""
    try:
        data = json.loads(raw)
    except ValueError:
        raise ValueError("Web Push subscription is not valid JSON") from None
    if not isinstance(data, dict):
        raise ValueError("Web Push subscription must be a JSON object")
    endpoint = data.get("endpoint")
    keys = data.get("keys")
    if not isinstance(endpoint, str) or not isinstance(keys, dict):
        raise ValueError("Web Push subscription must contain endpoint and keys")
    p256dh = keys.get("p256dh")
    auth = keys.get("auth")
    if not isinstance(p256dh, str) or not isinstance(auth, str):
        raise ValueError("Web Push subscription keys must contain p256dh and auth")
    # Destination policy is enforced right before delivery by the sender's egress guard, which can
    # also see a hostname that has since been re-pointed at a private address.
    return validate_web_push_subscription(
        endpoint=endpoint,
        p256dh=p256dh,
        auth=auth,
        allow_private=allow_private,
        allowed_hosts=allowed_hosts,
        check_egress=False,
    )


def validate_mobile_push_token(raw: str) -> str:
    """Validate a native mobile push token (JPush registration_id or APNs device token)."""
    cleaned = raw.strip()
    if not cleaned or len(cleaned) > MAX_MOBILE_PUSH_TOKEN_LEN:
        raise ValueError("push_token must be a non-empty string up to 512 characters")
    if any(ch.isspace() or ord(ch) < 0x20 or ord(ch) == 0x7F for ch in cleaned):
        raise ValueError("push_token must not contain whitespace or control characters")
    return cleaned
