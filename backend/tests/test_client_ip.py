"""Client-IP resolution behind trusted proxies (same rules as the nginx image)."""

import pytest
from fastapi import FastAPI, Request
from fastapi.testclient import TestClient
from pydantic import ValidationError

from app.core.client_ip import TrustedProxyMiddleware, parse_networks, resolve_client_ip
from app.core.config import Settings

RENDER = parse_networks(["0.0.0.0/0", "::/0"])  # only reachable via the platform proxy
LB = parse_networks(["10.0.0.0/8"])


@pytest.mark.parametrize(
    ("peer", "header", "trusted", "recursive", "expected"),
    [
        # Off by default: the peer, whatever the header says.
        ("203.0.113.1", "6.6.6.6", [], False, "203.0.113.1"),
        # Untrusted peer: header ignored.
        ("203.0.113.1", "6.6.6.6", LB, False, "203.0.113.1"),
        # Trusted peer, single hop: the proxy's entry.
        ("10.1.2.3", "198.51.100.7", LB, False, "198.51.100.7"),
        # Proxy appends to a client-forged header: rightmost wins, forgery loses.
        ("10.1.2.3", "6.6.6.6, 198.51.100.7", LB, False, "198.51.100.7"),
        ("10.1.2.3", "6.6.6.6, 198.51.100.7", RENDER, False, "198.51.100.7"),
        # Recursive: skip trusted hops from the right.
        ("10.1.2.3", "6.6.6.6, 198.51.100.7, 10.9.9.9", LB, True, "198.51.100.7"),
        ("10.1.2.3", "6.6.6.6, 198.51.100.7, 10.9.9.9", LB, False, "10.9.9.9"),
        # Missing or malformed header: fall back to the peer.
        ("10.1.2.3", None, LB, False, "10.1.2.3"),
        ("10.1.2.3", "not-an-ip", LB, False, "10.1.2.3"),
        ("10.1.2.3", " , ", LB, False, "10.1.2.3"),
        # Ports and IPv6 forms.
        ("10.1.2.3", "198.51.100.7:4711", LB, False, "198.51.100.7"),
        ("10.1.2.3", "[2001:db8::1]:443", LB, False, "2001:db8::1"),
        ("::1", "2001:db8::2", parse_networks(["::1"]), False, "2001:db8::2"),
    ],
)
def test_resolve_client_ip(
    peer: str, header: str | None, trusted: list, recursive: bool, expected: str
) -> None:
    assert resolve_client_ip(peer, header, trusted, recursive=recursive) == expected


def _probe_app(trusted: list[str]) -> TestClient:
    app = FastAPI()

    @app.get("/ip")
    def ip(request: Request) -> dict[str, str | None]:
        return {
            "ip": request.client.host if request.client else None,
            "scheme": request.url.scheme,
        }

    app.add_middleware(
        TrustedProxyMiddleware,
        trusted=parse_networks(trusted),
        header="X-Forwarded-For",
        recursive=False,
    )
    return TestClient(app)  # its peer address is "testclient"


def test_middleware_untrusted_peer_keeps_its_ip() -> None:
    resp = _probe_app([]).get("/ip", headers={"X-Forwarded-For": "6.6.6.6"})
    assert resp.json()["ip"] == "testclient"


def test_middleware_with_real_peer_address() -> None:
    app = FastAPI()

    @app.get("/ip")
    def ip(request: Request) -> dict[str, str | None]:
        return {"ip": request.client.host if request.client else None, "scheme": request.url.scheme}

    app.add_middleware(
        TrustedProxyMiddleware, trusted=LB, header="X-Forwarded-For", recursive=False
    )
    client = TestClient(app, client=("10.0.0.5", 50000))
    resp = client.get(
        "/ip",
        headers={"X-Forwarded-For": "6.6.6.6, 198.51.100.7", "X-Forwarded-Proto": "https"},
    )
    assert resp.json() == {"ip": "198.51.100.7", "scheme": "https"}


def test_settings_parse_and_validate_trusted_proxies(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setenv("TRUSTED_PROXIES", "10.0.0.0/8, ::/0 192.0.2.1")
    assert Settings(_env_file=None).trusted_proxies == ["10.0.0.0/8", "::/0", "192.0.2.1"]  # type: ignore[call-arg]

    monkeypatch.setenv("TRUSTED_PROXIES", "10.0.0.0/8; deny all")
    with pytest.raises(ValidationError):
        Settings(_env_file=None)  # type: ignore[call-arg]

    monkeypatch.setenv("TRUSTED_PROXIES", "")
    monkeypatch.setenv("REAL_IP_HEADER", "X-Real-IP;")
    with pytest.raises(ValidationError):
        Settings(_env_file=None)  # type: ignore[call-arg]
