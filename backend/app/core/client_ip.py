"""Resolve the real client IP behind trusted reverse proxies.

The same rules as the bundled nginx (``frontend/nginx/15-trusted-proxies.sh``),
for deployments where the API is reached through some other proxy, such as
Render's, with no nginx in front of it:

``TRUSTED_PROXIES``
    Comma/space-separated IPs or CIDRs. Empty (the default) trusts nobody:
    the client IP is the TCP peer and forwarding headers are ignored.
``REAL_IP_HEADER``
    Header the trusted proxy puts the client IP in (``X-Forwarded-For``).
``REAL_IP_RECURSIVE``
    ``False`` (default): use the **rightmost** address in the header, the one
    the trusted proxy appended itself, so a client can't forge its IP by
    sending its own ``X-Forwarded-For``. ``True``: walk right to left past
    every trusted address (for chains like CDN -> LB -> app where every hop
    is listed).

Only a request whose TCP peer is trusted has its header read. The resolved
address replaces ``scope["client"]``, so ``request.client``, rate limiting
and uvicorn's access log all see it. ``X-Forwarded-Proto`` from a trusted peer
sets the scheme. This replaces uvicorn's ``--proxy-headers``, which with
``FORWARDED_ALLOW_IPS=*`` takes the *leftmost* (client-controlled) entry.
"""

from __future__ import annotations

import ipaddress
from collections.abc import Iterable, Sequence

from starlette.types import ASGIApp, Receive, Scope, Send

Network = ipaddress.IPv4Network | ipaddress.IPv6Network


def parse_networks(values: Iterable[str]) -> list[Network]:
    """Parse IPs/CIDRs; raises ``ValueError`` on anything else."""
    return [ipaddress.ip_network(v.strip(), strict=False) for v in values if v.strip()]


def _ip(text: str) -> ipaddress.IPv4Address | ipaddress.IPv6Address | None:
    text = text.strip()
    if text.startswith("[") and "]" in text:  # [v6]:port
        text = text[1 : text.index("]")]
    elif text.count(":") == 1:  # v4:port
        text = text.split(":", 1)[0]
    try:
        return ipaddress.ip_address(text)
    except ValueError:
        return None


def resolve_client_ip(
    peer: str, header_value: str | None, trusted: Sequence[Network], *, recursive: bool
) -> str:
    """Apply the trusted-proxy rules to one request; return the client IP."""

    def is_trusted(address: str) -> bool:
        ip = _ip(address)
        return ip is not None and any(ip in net for net in trusted)

    if not trusted or not header_value or not is_trusted(peer):
        return peer
    hops = [h.strip() for h in header_value.split(",") if h.strip()]
    if not hops:
        return peer
    if not recursive:
        ip = _ip(hops[-1])
        return str(ip) if ip is not None else peer
    # Right to left, skip trusted hops; the first untrusted one is the client.
    for hop in reversed(hops):
        ip = _ip(hop)
        if ip is None:
            return peer  # malformed chain: don't guess
        if not any(ip in net for net in trusted):
            return str(ip)
    leftmost = _ip(hops[0])
    return str(leftmost) if leftmost is not None else peer


class TrustedProxyMiddleware:
    """Pure ASGI middleware applying :func:`resolve_client_ip` (HTTP + WebSocket)."""

    def __init__(
        self, app: ASGIApp, *, trusted: Sequence[Network], header: str, recursive: bool
    ) -> None:
        self.app = app
        self.trusted = list(trusted)
        self.header = header.lower().encode("latin-1")
        self.recursive = recursive

    async def __call__(self, scope: Scope, receive: Receive, send: Send) -> None:
        if scope["type"] in ("http", "websocket") and self.trusted and scope.get("client"):
            peer, port = scope["client"]
            peer_ip = _ip(peer)
            if peer_ip is not None and any(peer_ip in net for net in self.trusted):
                headers = dict(scope.get("headers") or [])
                raw = headers.get(self.header)
                value = raw.decode("latin-1") if raw is not None else None
                client = resolve_client_ip(peer, value, self.trusted, recursive=self.recursive)
                scope["client"] = (client, port)
                # Like the IP, take the scheme the trusted proxy appended last.
                proto = headers.get(b"x-forwarded-proto", b"").decode("latin-1")
                proto = proto.split(",")[-1].strip().lower()
                if proto in ("http", "https"):
                    secure = proto == "https"
                    if scope["type"] == "websocket":
                        scope["scheme"] = "wss" if secure else "ws"
                    else:
                        scope["scheme"] = proto
        await self.app(scope, receive, send)
