"""One paste (or agent batch) can mix formats, and blank lines never end it."""

from collections.abc import Callable

from fastapi.testclient import TestClient
from sqlalchemy.orm import Session

from app.detection.sync import sync_rules
from app.ingest.detect import classify_line, sniff_source_type
from app.ingest.service import parse_lines
from app.models.enums import Role, SourceType
from app.models.user import User

AUTH = "Oct 10 13:55:{s:02d} web sshd[1234]: Failed password for root from 203.0.113.5 port 22 ssh2"
SQLI = (
    "198.51.100.9 - - [10/Oct/2024:13:55:40 +0000] "
    '"GET /items?id=1%20UNION%20SELECT%20password%20FROM%20users HTTP/1.1" 200 512 "-" "curl"'
)
WEB = '198.51.100.9 - - [10/Oct/2024:13:55:41 +0000] "GET / HTTP/1.1" 200 512 "-" "curl"'
EVE = (
    '{"timestamp":"2024-10-10T13:55:42+0000","event_type":"alert","src_ip":"192.0.2.7",'
    '"dest_ip":"10.0.0.1","dest_port":22,"proto":"TCP"}'
)
FREE_TEXT = "Oct 10 13:55:43 fw kernel: DROP IN=eth0 SRC=192.0.2.99 DST=10.0.0.1 DPT=3389"

# Blocks of different formats separated by blank (and whitespace-only) lines.
MIXED = "\n".join(
    [
        *(AUTH.format(s=30 + i) for i in range(6)),
        "",
        SQLI,
        WEB,
        "   ",
        "",
        EVE,
        "",
        FREE_TEXT,
    ]
)


def test_classify_line() -> None:
    assert classify_line(AUTH.format(s=1)) is SourceType.auth_log
    assert classify_line(SQLI) is SourceType.nginx
    assert classify_line(EVE) is SourceType.suricata
    assert classify_line(FREE_TEXT) is None


def test_sniff_looks_past_leading_blank_lines() -> None:
    assert sniff_source_type("\n\n   \n" + SQLI) is SourceType.nginx


def test_every_block_after_a_blank_line_is_parsed() -> None:
    events, formats, received = parse_lines(MIXED.splitlines(), None)
    assert received == 10  # blank lines aren't input...
    assert len(events) == 10  # ...and nothing after them is lost
    assert formats == {
        SourceType.auth_log: 6,
        SourceType.nginx: 2,
        SourceType.suricata: 1,
        SourceType.custom: 1,  # unknown format: kept by the generic parser
    }


def test_explicit_format_stays_strict() -> None:
    events, formats, received = parse_lines(MIXED.splitlines(), SourceType.auth_log)
    assert (len(events), received) == (6, 10)
    assert formats == {SourceType.auth_log: 6}


def test_analyze_mixed_paste_finds_threats_in_every_block(
    client: TestClient,
    db_session: Session,
    make_user: Callable[..., User],
    auth_headers: Callable[..., dict[str, str]],
) -> None:
    sync_rules(db_session)
    make_user("ana", role=Role.analyst)
    body = client.post(
        "/api/ingest/analyze", json={"text": MIXED}, headers=auth_headers("ana")
    ).json()

    assert body["auto_detected"] is True
    assert body["received"] == 10
    assert body["parsed"] == 10
    assert body["skipped"] == 0
    assert body["formats"] == {"auth_log": 6, "nginx": 2, "suricata": 1, "custom": 1}
    assert body["detected_source_type"] == "auth_log"  # the most common
    titles = " | ".join(a["title"] for a in body["alerts"])
    # The brute force (first block) AND the SQL injection (after a blank line).
    assert "SSH Brute-Force Attempt from 203.0.113.5" in titles
    assert "SQL Injection Probe from 198.51.100.9" in titles
