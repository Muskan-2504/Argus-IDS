"""Synthetic attack-traffic generators.

Each function returns raw log lines in a real format (auth.log, NCSA access
log, or Suricata EVE JSON) crafted to exercise a specific detection rule, so
the simulator drives the same ingest → parse → detect path as production.
"""

from __future__ import annotations

import json
from datetime import datetime, timedelta

_SSH_USERS = ("admin", "root", "oracle", "postgres", "git", "deploy")
_SCAN_PORTS = (21, 22, 23, 25, 80, 110, 143, 443, 445, 3306, 3389, 8080)
_SQLI_PATHS = (
    "/products?id=1%20UNION%20SELECT%20username,password%20FROM%20users",
    "/login?user=admin%27%20OR%20%271%27=%271",
    "/search?q=1%3B%20DROP%20TABLE%20users",
    "/items?cat=1%20OR%201=1",
)


def _syslog_ts(dt: datetime) -> str:
    return dt.strftime("%b %d %H:%M:%S")


def _ncsa_ts(dt: datetime) -> str:
    return dt.strftime("%d/%b/%Y:%H:%M:%S +0000")


def _iso_ts(dt: datetime) -> str:
    return dt.strftime("%Y-%m-%dT%H:%M:%S.000000+0000")


def brute_force_lines(attacker_ip: str, base: datetime, count: int = 8) -> list[str]:
    """Failed SSH logins from one IP within a minute (trips brute_force_ssh)."""
    return [
        f"{_syslog_ts(base + timedelta(seconds=2 * i))} web-01 sshd[{40000 + i}]: "
        f"Failed password for invalid user {_SSH_USERS[i % len(_SSH_USERS)]} "
        f"from {attacker_ip} port {50000 + i} ssh2"
        for i in range(count)
    ]


def sqli_lines(attacker_ip: str, base: datetime) -> list[str]:
    """URL-encoded SQL-injection probes in an access log (trips sqli_probe)."""
    return [
        f"{attacker_ip} - - [{_ncsa_ts(base + timedelta(seconds=i))}] "
        f'"GET {path} HTTP/1.1" 200 512 "-" "sqlmap/1.7"'
        for i, path in enumerate(_SQLI_PATHS)
    ]


def port_scan_lines(attacker_ip: str, base: datetime) -> list[str]:
    """One IP touching many distinct ports (Suricata EVE; trips port_scan)."""
    return [
        json.dumps(
            {
                "timestamp": _iso_ts(base + timedelta(seconds=i)),
                "event_type": "alert",
                "src_ip": attacker_ip,
                "src_port": 44000 + i,
                "dest_ip": "10.0.0.10",
                "dest_port": port,
                "proto": "TCP",
            }
        )
        for i, port in enumerate(_SCAN_PORTS)
    ]


def http_dos_lines(attacker_ip: str, base: datetime, count: int = 120) -> list[str]:
    """A burst of HTTP requests from one IP within ~10s (trips http_dos)."""
    return [
        f"{attacker_ip} - - [{_ncsa_ts(base + timedelta(seconds=(i * 10) // count))}] "
        f'"GET / HTTP/1.1" 200 128 "-" "curl/8"'
        for i in range(count)
    ]


def benign_lines(ips: list[str], base: datetime, per_ip: int = 3) -> list[str]:
    """Ordinary browsing that should raise nothing: a few page views per
    visitor. It is also the peer baseline the anomaly detectors compare
    attackers against, so it needs a crowd of distinct IPs."""
    paths = ("/", "/about", "/pricing", "/docs", "/contact", "/blog")
    lines = []
    for n, ip in enumerate(ips):
        for k in range(per_ip):
            i = n * per_ip + k
            lines.append(
                f"{ip} - - [{_ncsa_ts(base + timedelta(seconds=3 * i))}] "
                f'"GET {paths[(n + k) % len(paths)]} HTTP/1.1" 200 2048 "-" "Mozilla/5.0"'
            )
    return lines
