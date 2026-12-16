"""Outbound-request target validation (SSRF guard).

The control plane makes outbound HTTPS requests to URLs supplied by clients: a browser hands us its
Web Push ``endpoint`` and the push worker POSTs to it. Without validation that is a server-side
request forgery primitive — ``https://127.0.0.1:55432/``, ``https://169.254.169.254/`` (cloud
metadata) and ``https://2130706433/`` (decimal-encoded 127.0.0.1) all reached the network from the
server process.

:func:`validate_egress_target` accepts only ``https://`` URLs whose host is a *global unicast*
address, and rejects internal-only names. Callers validate at registration time and again right
before the request so a hostname that re-resolves to a private address (DNS rebinding) is caught.

Operators who genuinely need to reach an internal endpoint opt out with
``AA_CONTROL_WEB_PUSH_ALLOW_PRIVATE_EGRESS=1`` (or name specific hosts in
``AA_CONTROL_WEB_PUSH_EGRESS_ALLOW_HOSTS``); the default is closed.
"""

from __future__ import annotations

import ipaddress
import re
from collections.abc import Iterable, Sequence
from urllib.parse import urlsplit

IPAddress = ipaddress.IPv4Address | ipaddress.IPv6Address

#: Cloud metadata services answer on these names. ``169.254.169.254`` is covered by the link-local
#: rule; the names below would otherwise look like ordinary public DNS entries.
METADATA_HOSTNAMES: frozenset[str] = frozenset(
    {
        "metadata",
        "metadata.google.internal",
        "metadata.goog",
        "metadata.azure.internal",
        "instance-data",
        "instance-data.ec2.internal",
        "kubernetes.default",
        "kubernetes.default.svc",
        "kubernetes.default.svc.cluster.local",
        "kubernetes",
    }
)

#: Suffixes that only ever resolve inside a private network, cluster, or LAN.
INTERNAL_HOST_SUFFIXES: tuple[str, ...] = (
    ".internal",
    ".local",
    ".localhost",
    ".localdomain",
    ".home.arpa",
    ".svc",
    ".cluster.local",
    ".in-addr.arpa",
    ".ip6.arpa",
)

#: Networks the guard rejects by name as well as by ``ipaddress`` classification, so the intent of
#: each rule is explicit even if the standard library changes its ``is_*`` flags.
BLOCKED_NETWORKS: tuple[ipaddress.IPv4Network | ipaddress.IPv6Network, ...] = (
    ipaddress.IPv4Network("0.0.0.0/8"),  # "this network" / unspecified
    ipaddress.IPv4Network("10.0.0.0/8"),  # RFC 1918
    ipaddress.IPv4Network("100.64.0.0/10"),  # RFC 6598 carrier-grade NAT
    ipaddress.IPv4Network("127.0.0.0/8"),  # loopback
    ipaddress.IPv4Network("169.254.0.0/16"),  # link-local + cloud metadata
    ipaddress.IPv4Network("172.16.0.0/12"),  # RFC 1918
    ipaddress.IPv4Network("192.0.0.0/24"),  # IETF protocol assignments
    ipaddress.IPv4Network("192.168.0.0/16"),  # RFC 1918
    ipaddress.IPv4Network("198.18.0.0/15"),  # benchmarking
    ipaddress.IPv6Network("::/128"),  # unspecified
    ipaddress.IPv6Network("::1/128"),  # loopback
    ipaddress.IPv6Network("fc00::/7"),  # unique local addresses
    ipaddress.IPv6Network("fe80::/10"),  # link-local
    ipaddress.IPv6Network("64:ff9b:1::/48"),  # local-use NAT64
    ipaddress.IPv6Network("2001:db8::/32"),  # documentation
)

NUMERIC_HOST_RE = re.compile(r"^[0-9]+$")
HEX_HOST_RE = re.compile(r"^0[xX][0-9a-fA-F]+$")
DOTTED_PART_RE = re.compile(r"^(0[xX][0-9a-fA-F]+|[0-9]+)$")


class EgressBlockedError(ValueError):
    """Raised when an outbound URL targets something other than a public HTTPS endpoint."""


def _parse_ipv4_part(part: str) -> int:
    if part.lower().startswith("0x"):
        return int(part, 16)
    # inet_aton semantics: a leading zero means octal, so 0177.0.0.1 == 127.0.0.1.
    if len(part) > 1 and part.startswith("0"):
        return int(part, 8)
    return int(part, 10)


def _parse_ipv4_loose(host: str) -> ipaddress.IPv4Address | None:
    """Parse the non-canonical IPv4 spellings browsers and libc still accept.

    Covers ``2130706433`` (bare decimal), ``0x7f000001`` (hex), ``0177.0.0.1`` (octal) and the
    shortened ``127.1`` / ``127.0.1`` forms. Anything that is not entirely numeric returns ``None``.
    """
    if NUMERIC_HOST_RE.match(host):
        value = int(host, 10)
        return ipaddress.IPv4Address(value) if value <= 0xFFFFFFFF else None
    if HEX_HOST_RE.match(host):
        value = int(host, 16)
        return ipaddress.IPv4Address(value) if value <= 0xFFFFFFFF else None
    parts = host.split(".")
    if not 1 <= len(parts) <= 4 or not all(DOTTED_PART_RE.match(p) for p in parts):
        return None
    try:
        numbers = [_parse_ipv4_part(p) for p in parts]
    except ValueError:
        return None
    if any(n < 0 for n in numbers):
        return None
    # inet_aton: the final component fills the remaining bytes of the 32-bit address.
    if any(n > 255 for n in numbers[:-1]):
        return None
    last_limit = 256 ** (5 - len(numbers))
    if numbers[-1] >= last_limit:
        return None
    value = numbers[-1]
    for index, number in enumerate(numbers[:-1]):
        value += number << (8 * (3 - index))
    return ipaddress.IPv4Address(value)


def parse_host_literal(host: str) -> IPAddress | None:
    """Return the address a host string denotes, or ``None`` when it is a DNS name."""
    candidate = host.strip().strip("[]").strip()
    if not candidate:
        return None
    # Strip an IPv6 zone id: fe80::1%eth0
    if "%" in candidate:
        candidate = candidate.split("%", 1)[0]
    try:
        return ipaddress.ip_address(candidate)
    except ValueError:
        pass
    return _parse_ipv4_loose(candidate)


def _address_block_reason(address: IPAddress) -> str | None:
    """Return why ``address`` is not a public destination, or ``None`` when it is allowed."""
    # IPv4-mapped / 6to4 / Teredo IPv6 addresses smuggle an IPv4 target through an IPv6 literal.
    if isinstance(address, ipaddress.IPv6Address):
        mapped = address.ipv4_mapped or address.sixtofour
        if mapped is not None:
            return _address_block_reason(mapped)
        if address.teredo is not None:
            return _address_block_reason(address.teredo[0]) or _address_block_reason(address.teredo[1])
    for network in BLOCKED_NETWORKS:
        if address.version == network.version and address in network:
            return f"address {address} is inside reserved range {network}"
    if address.is_loopback:
        return f"address {address} is a loopback address"
    if address.is_link_local:
        return f"address {address} is a link-local address"
    if address.is_multicast:
        return f"address {address} is a multicast address"
    if address.is_private:
        return f"address {address} is a private address"
    if address.is_reserved:
        return f"address {address} is a reserved address"
    if address.is_unspecified:
        return f"address {address} is the unspecified address"
    if not address.is_global:
        return f"address {address} is not globally routable"
    return None


def _normalize_hostname(host: str) -> str:
    # Trailing dots ("metadata.google.internal.") are equivalent to the bare name; strip all of them.
    return host.strip().strip("[]").strip().rstrip(".").lower()


def validate_host(
    host: str,
    *,
    allow_private: bool = False,
    allowed_hosts: Sequence[str] = (),
) -> str:
    """Validate a single host (IP literal or DNS name); return the normalized form."""
    normalized = _normalize_hostname(host)
    if not normalized:
        raise EgressBlockedError("target host must not be empty")
    allowed = {_normalize_hostname(item) for item in allowed_hosts if item.strip()}
    if allow_private or normalized in allowed:
        return normalized

    address = parse_host_literal(normalized)
    if address is not None:
        reason = _address_block_reason(address)
        if reason is not None:
            raise EgressBlockedError(f"refusing to send request to {host}: {reason}")
        return normalized

    if normalized in METADATA_HOSTNAMES:
        raise EgressBlockedError(f"refusing to send request to cloud metadata host {host}")
    if normalized.startswith("metadata.") or normalized.startswith("instance-data."):
        raise EgressBlockedError(f"refusing to send request to cloud metadata host {host}")
    if "." not in normalized:
        # A single-label name can only resolve through local search domains / /etc/hosts.
        raise EgressBlockedError(
            f"refusing to send request to single-label host {host}: it resolves only inside a "
            "private network"
        )
    for suffix in INTERNAL_HOST_SUFFIXES:
        if normalized.endswith(suffix):
            raise EgressBlockedError(
                f"refusing to send request to internal-only host {host} (matches {suffix})"
            )
    if normalized.endswith(".localhost"):
        raise EgressBlockedError(f"refusing to send request to {host}: .localhost is loopback")
    return normalized


def validate_egress_target(
    url: str,
    *,
    allow_private: bool = False,
    allowed_hosts: Sequence[str] = (),
    require_https: bool = True,
) -> str:
    """Validate an absolute outbound URL and return its normalized host.

    Raises :class:`EgressBlockedError` for non-HTTPS schemes, embedded credentials, IP-literal
    targets in loopback/link-local/private/shared/reserved ranges, cloud metadata hostnames, and
    single-label hostnames.
    """
    cleaned = (url or "").strip()
    if not cleaned:
        raise EgressBlockedError("target URL must not be empty")
    try:
        parsed = urlsplit(cleaned)
    except ValueError:
        raise EgressBlockedError("target URL is not a valid absolute URL") from None
    scheme = parsed.scheme.lower()
    if require_https:
        if scheme != "https":
            raise EgressBlockedError("target URL must use https://")
    elif scheme not in ("http", "https"):
        raise EgressBlockedError("target URL must use http:// or https://")
    try:
        host = parsed.hostname
    except ValueError:
        raise EgressBlockedError("target URL has an invalid host") from None
    if not host:
        raise EgressBlockedError("target URL must include a host")
    if parsed.username or parsed.password:
        raise EgressBlockedError("target URL must not contain user credentials")
    return validate_host(host, allow_private=allow_private, allowed_hosts=allowed_hosts)


def validate_resolved_addresses(
    hosts: Iterable[str],
    *,
    allow_private: bool = False,
    allowed_hosts: Sequence[str] = (),
) -> None:
    """Validate every address a hostname resolved to (second line of defence against rebinding)."""
    for candidate in hosts:
        validate_host(candidate, allow_private=allow_private, allowed_hosts=allowed_hosts)
