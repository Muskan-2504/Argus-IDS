#!/usr/bin/env python3
"""Argus ingest agent: ship log lines to Argus as they are written.

A single file with no dependencies beyond the Python standard library
(3.9+), so it can be copied onto any host that writes logs::

    export ARGUS_URL=https://argus.example.com
    export ARGUS_API_KEY=argus_1a2b3c4d_...      # from Sources > New key
    python3 argus_agent.py /var/log/auth.log /var/log/nginx/access.log

    journalctl -f -o short | python3 argus_agent.py -     # or any pipe

Files are followed like ``tail -F``: across rotation (rename + new file) and
truncation. Lines are batched and posted to ``/api/ingest/agent``; formats may
be mixed and blank lines are dropped. Read positions are saved to a state file
only after Argus accepts a batch, so a restart resumes where it left off and
a line is sent at least once. Failed sends are retried with backoff (honouring
``Retry-After``); an invalid or revoked key stops the agent (exit code 2).
"""

from __future__ import annotations

import argparse
import json
import logging
import os
import queue
import random
import signal
import sys
import threading
import time
import urllib.error
import urllib.request
from dataclasses import dataclass, field
from typing import Callable

__version__ = "1.0.0"

log = logging.getLogger("argus-agent")

ENDPOINT = "/api/ingest/agent"
# Server-side limits (app/schemas/source.py); stay under them.
MAX_BATCH_LINES = 5000
MAX_LINE_CHARS = 16_384
READ_CHUNK = 1 << 20
STDIN = "-"

EXIT_OK = 0
EXIT_FATAL = 2


class FatalError(Exception):
    """Argus refused the agent itself (bad key, bad config): retrying won't help."""


class RetryableError(Exception):
    def __init__(self, message: str, retry_after: float | None = None) -> None:
        super().__init__(message)
        self.retry_after = retry_after


# -- reading -------------------------------------------------------------------


@dataclass
class Line:
    path: str
    text: str
    inode: int | None = None
    end: int = 0  # file offset just past this line


@dataclass
class FileTailer:
    """Follow one file, yielding complete lines and their end offsets.

    The position is (inode, offset). A different inode at the path means the
    file was rotated: the old handle is read to its end first, then the new
    file is read from the start. A file shorter than the offset was truncated
    in place and is read again from the start.
    """

    path: str
    inode: int | None = None
    offset: int = 0
    _fh: object | None = None
    _partial: bytes = b""

    def _open(self) -> bool:
        try:
            fh = open(self.path, "rb")  # noqa: SIM115 -- held open across polls
        except OSError:
            return False
        st = os.fstat(fh.fileno())
        if self.inode is not None and st.st_ino == self.inode and st.st_size >= self.offset:
            fh.seek(self.offset)
        else:
            if self.inode is not None:
                log.info("%s: new file at path, reading from the start", self.path)
            self.inode, self.offset = st.st_ino, 0
        self._fh, self._partial = fh, b""
        return True

    def _close(self) -> None:
        if self._fh is not None:
            self._fh.close()  # type: ignore[attr-defined]
        self._fh = None

    def _read_available(self, final: bool) -> list[Line]:
        lines: list[Line] = []
        fh = self._fh
        while True:
            chunk = fh.read(READ_CHUNK)  # type: ignore[attr-defined]
            if not chunk:
                break
            data = self._partial + chunk
            pos = self.offset - len(self._partial)
            *complete, self._partial = data.split(b"\n")
            for raw in complete:
                pos += len(raw) + 1
                lines.append(Line(self.path, _decode(raw), self.inode, pos))
            self.offset = pos + len(self._partial)
        if final and self._partial:
            lines.append(Line(self.path, _decode(self._partial), self.inode, self.offset))
            self._partial = b""
        return lines

    def poll(self, final: bool = False) -> list[Line]:
        """New complete lines since the last poll. ``final`` also returns a
        trailing line with no newline (used by ``--once``)."""
        if self._fh is None and not self._open():
            return []
        lines: list[Line] = []
        try:
            st = os.stat(self.path)
        except OSError:
            st = None  # rotated away and not yet recreated
        if st is not None and st.st_ino != self.inode:
            lines += self._read_available(final=True)  # drain the rotated file
            self._close()
            self.inode = None
            if self._open():
                lines += self._read_available(final)
            return lines
        if st is not None and st.st_size < self.offset:
            log.info("%s: truncated, reading from the start", self.path)
            self._fh.seek(0)  # type: ignore[attr-defined]
            self.offset, self._partial = 0, b""
        return lines + self._read_available(final)

    @property
    def committed_offset(self) -> int:
        """Offset of the last complete line read (excludes a partial line)."""
        return self.offset - len(self._partial)

    def close(self) -> None:
        self._close()


def _decode(raw: bytes) -> str:
    text = raw.decode("utf-8", errors="replace").rstrip("\r")
    return text[:MAX_LINE_CHARS]


class StdinReader:
    """Read lines from a pipe on a background thread (no offsets to save)."""

    def __init__(self, stream=None) -> None:
        self._q: queue.Queue[str | None] = queue.Queue()
        self.eof = False
        stream = stream if stream is not None else sys.stdin.buffer
        threading.Thread(target=self._pump, args=(stream,), daemon=True).start()

    def _pump(self, stream) -> None:
        for raw in iter(stream.readline, b""):
            self._q.put(_decode(raw.rstrip(b"\n")))
        self._q.put(None)

    def poll(self, final: bool = False, timeout: float = 0.0) -> list[Line]:
        lines: list[Line] = []
        block = final or timeout > 0
        while not self.eof:
            try:
                item = self._q.get(block=block, timeout=None if final else timeout or None)
            except queue.Empty:
                break
            block = final
            if item is None:
                self.eof = True
            else:
                lines.append(Line(STDIN, item))
        return lines


# -- state -----------------------------------------------------------------------


class State:
    """Committed read positions, ``{path: {"inode": int, "offset": int}}``."""

    def __init__(self, path: str | None) -> None:
        self.path = path
        self.positions: dict[str, dict[str, int]] = {}
        if path and os.path.exists(path):
            try:
                with open(path, encoding="utf-8") as fh:
                    self.positions = json.load(fh).get("files", {})
            except (OSError, ValueError) as exc:
                log.warning("ignoring unreadable state file %s: %s", path, exc)

    def get(self, path: str) -> tuple[int | None, int]:
        pos = self.positions.get(os.path.abspath(path))
        if not pos:
            return None, 0
        return pos.get("inode"), int(pos.get("offset", 0))

    def commit(self, lines: list[Line]) -> None:
        for line in lines:  # in read order, so the last one per file wins
            if line.path != STDIN and line.inode is not None:
                key = os.path.abspath(line.path)
                self.positions[key] = {"inode": line.inode, "offset": line.end}
        self.save()

    def save(self) -> None:
        if not self.path:
            return
        tmp = f"{self.path}.tmp"
        with open(tmp, "w", encoding="utf-8") as fh:
            json.dump({"version": 1, "files": self.positions}, fh, indent=1)
        os.replace(tmp, self.path)


# -- sending -----------------------------------------------------------------------

# post(url, headers, body) -> (status, headers, body); raises OSError on network failure.
Transport = Callable[[str, dict[str, str], bytes], tuple[int, dict[str, str], bytes]]


def urllib_transport(timeout: float = 30.0) -> Transport:
    def post(url: str, headers: dict[str, str], body: bytes) -> tuple[int, dict[str, str], bytes]:
        req = urllib.request.Request(url, data=body, headers=headers, method="POST")
        try:
            with urllib.request.urlopen(req, timeout=timeout) as resp:
                return resp.status, dict(resp.headers), resp.read()
        except urllib.error.HTTPError as err:
            return err.code, dict(err.headers or {}), err.read()

    return post


class Sender:
    def __init__(
        self,
        url: str,
        api_key: str,
        source_type: str | None = None,
        transport: Transport | None = None,
    ) -> None:
        self.url = url.rstrip("/") + ENDPOINT
        self.headers = {
            "Authorization": f"Bearer {api_key}",
            "Content-Type": "application/json",
            "User-Agent": f"argus-agent/{__version__}",
        }
        self.source_type = source_type
        self.post = transport or urllib_transport()

    def send(self, texts: list[str]) -> dict:
        payload: dict = {"lines": texts}
        if self.source_type:
            payload["source_type"] = self.source_type
        try:
            status, headers, body = self.post(self.url, self.headers, json.dumps(payload).encode())
        except OSError as exc:  # URLError, timeouts, refused connections
            raise RetryableError(f"cannot reach Argus: {exc}") from exc
        detail = _detail(body)
        if status == 200:
            return json.loads(body)
        if status in (401, 403):
            raise FatalError(f"Argus rejected the API key ({status}): {detail}")
        if status == 429 or status >= 500:
            raise RetryableError(f"Argus answered {status}: {detail}", _retry_after(headers))
        raise FatalError(f"Argus refused the batch ({status}): {detail}")


def _detail(body: bytes) -> str:
    try:
        return str(json.loads(body).get("detail", ""))[:300]
    except (ValueError, AttributeError):
        return body[:300].decode("utf-8", errors="replace")


def _retry_after(headers: dict[str, str]) -> float | None:
    value = {k.lower(): v for k, v in headers.items()}.get("retry-after")
    try:
        return max(0.0, float(value)) if value is not None else None
    except ValueError:
        return None


# -- the agent ---------------------------------------------------------------------


@dataclass
class Agent:
    sender: Sender
    tailers: list[FileTailer]
    state: State
    stdin: StdinReader | None = None
    batch_lines: int = 500
    batch_bytes: int = 1 << 20
    flush_interval: float = 2.0
    poll_interval: float = 1.0
    max_backoff: float = 60.0
    sleep: Callable[[float], None] | None = None  # default: wait, but wake on stop
    clock: Callable[[], float] = time.monotonic
    _pending: list[Line] = field(default_factory=list)
    _pending_bytes: int = 0
    _oldest: float | None = None
    _stop: threading.Event = field(default_factory=threading.Event)
    sent_lines: int = 0

    def stop(self, *_args: object) -> None:
        self._stop.set()

    def collect(self, final: bool = False) -> None:
        for tailer in self.tailers:
            self._add(tailer.poll(final))
        if self.stdin is not None:
            self._add(self.stdin.poll(final, timeout=0 if self.tailers else self.poll_interval))

    def _add(self, lines: list[Line]) -> None:
        for line in lines:
            if not line.text.strip():
                continue  # blank lines separate blocks; they carry nothing
            if self._oldest is None:
                self._oldest = self.clock()
            self._pending.append(line)
            self._pending_bytes += len(line.text) + 3
        # Blank lines still move a file's committed position forward.
        if lines and not self._pending:
            self.state.commit(lines)

    def _due(self) -> bool:
        if not self._pending:
            return False
        return (
            len(self._pending) >= self.batch_lines
            or self._pending_bytes >= self.batch_bytes
            or self.clock() - (self._oldest or 0) >= self.flush_interval
        )

    def flush(self, give_up_on_stop: bool = False) -> None:
        """Send everything pending, in batches, retrying until accepted."""
        while self._pending:
            batch, size = [], 0
            for line in self._pending:
                if batch and (len(batch) >= self.batch_lines or size >= self.batch_bytes):
                    break
                batch.append(line)
                size += len(line.text) + 3
            self._send_with_retry(batch, give_up_on_stop)
            del self._pending[: len(batch)]
            self._pending_bytes = sum(len(x.text) + 3 for x in self._pending)
            self.state.commit(batch)
        self._oldest = None

    def _send_with_retry(self, batch: list[Line], give_up_on_stop: bool) -> None:
        delay = 1.0
        while True:
            try:
                result = self.sender.send([line.text for line in batch])
            except RetryableError as exc:
                wait = exc.retry_after if exc.retry_after is not None else delay
                wait = min(self.max_backoff, wait) * (1 + random.random() * 0.1)
                if give_up_on_stop and self._stop.is_set():
                    raise
                log.warning("%s; retrying in %.0fs", exc, wait)
                (self.sleep or self._stop.wait)(wait)
                delay = min(self.max_backoff, delay * 2)
                continue
            self.sent_lines += len(batch)
            log.info(
                "sent %d lines: %s parsed, %s skipped, %s alerts",
                len(batch),
                result.get("parsed"),
                result.get("skipped"),
                result.get("alerts"),
            )
            return

    def run_once(self) -> None:
        self.collect(final=True)
        self.flush()

    def run(self) -> None:
        """Follow until stopped (SIGTERM/SIGINT) or stdin ends, then flush."""
        try:
            while not self._stop.is_set():
                self.collect()
                if self._due():
                    self.flush(give_up_on_stop=True)
                if self.stdin is not None and self.stdin.eof:
                    break
                if self.tailers:
                    self._stop.wait(self.poll_interval)
            self.collect()
            self.flush(give_up_on_stop=True)
        except RetryableError as exc:
            # Positions weren't saved for these, so files are re-read from here.
            log.warning("stopped with %d unsent lines (%s)", len(self._pending), exc)


# -- entry point -----------------------------------------------------------------------


def build_parser() -> argparse.ArgumentParser:
    p = argparse.ArgumentParser(
        prog="argus_agent.py",
        description="Follow log files (or stdin) and ship their lines to Argus.",
    )
    p.add_argument("paths", nargs="+", metavar="PATH", help="log files to follow, or - for stdin")
    p.add_argument(
        "--url",
        default=os.environ.get("ARGUS_URL"),
        help="Argus base URL, e.g. https://argus.example.com (env ARGUS_URL)",
    )
    p.add_argument("--key-file", help="read the API key from this file (else env ARGUS_API_KEY)")
    p.add_argument(
        "--state",
        default=os.environ.get("ARGUS_STATE_FILE", "argus-agent.state.json"),
        help="where read positions are saved (default: %(default)s)",
    )
    p.add_argument(
        "--from-start",
        action="store_true",
        help="read files with no saved position from the beginning "
        "(default: start at the end, like tail -F)",
    )
    p.add_argument("--once", action="store_true", help="send what the files hold now, then exit")
    p.add_argument(
        "--source-type",
        choices=["auth_log", "nginx", "apache", "suricata", "custom"],
        help="force one parser (default: detect per line)",
    )
    p.add_argument("--batch-lines", type=int, default=500)
    p.add_argument(
        "--flush-interval",
        type=float,
        default=2.0,
        help="max seconds a line waits before it is sent",
    )
    p.add_argument("--poll-interval", type=float, default=1.0)
    p.add_argument("-v", "--verbose", action="store_true")
    return p


def _api_key(args: argparse.Namespace) -> str:
    if args.key_file:
        with open(args.key_file, encoding="utf-8") as fh:
            return fh.read().strip()
    return os.environ.get("ARGUS_API_KEY", "").strip()


def build_agent(args: argparse.Namespace, transport: Transport | None = None) -> Agent:
    if not args.url:
        raise FatalError("no Argus URL: pass --url or set ARGUS_URL")
    key = _api_key(args)
    if not key:
        raise FatalError("no API key: set ARGUS_API_KEY or pass --key-file")
    if args.url.startswith("http://") and not any(
        h in args.url for h in ("://localhost", "://127.0.0.1", "://[::1]")
    ):
        log.warning("sending the API key over plain http to %s; use https", args.url)
    if not 1 <= args.batch_lines <= MAX_BATCH_LINES:
        raise FatalError(f"--batch-lines must be between 1 and {MAX_BATCH_LINES}")

    state = State(args.state)
    tailers: list[FileTailer] = []
    use_stdin = False
    for path in args.paths:
        if path == STDIN:
            use_stdin = True
            continue
        inode, offset = state.get(path)
        tailer = FileTailer(path, inode, offset)
        if inode is None and not args.from_start and not args.once:
            try:  # like tail -F: only lines written from now on
                st = os.stat(path)
                tailer.inode, tailer.offset = st.st_ino, st.st_size
            except OSError:
                pass  # appears later; read it from the start then
        tailers.append(tailer)

    return Agent(
        sender=Sender(args.url, key, args.source_type, transport),
        tailers=tailers,
        state=state,
        stdin=StdinReader() if use_stdin else None,
        batch_lines=args.batch_lines,
        flush_interval=args.flush_interval,
        poll_interval=args.poll_interval,
    )


def main(argv: list[str] | None = None, transport: Transport | None = None) -> int:
    args = build_parser().parse_args(argv)
    logging.basicConfig(
        level=logging.DEBUG if args.verbose else logging.INFO,
        format="%(asctime)s argus-agent %(levelname)s %(message)s",
    )
    agent: Agent | None = None
    try:
        agent = build_agent(args, transport)
        if args.once:
            agent.run_once()
        else:
            signal.signal(signal.SIGTERM, agent.stop)
            signal.signal(signal.SIGINT, agent.stop)
            log.info("following %s -> %s", ", ".join(args.paths), agent.sender.url)
            agent.run()
    except FatalError as exc:
        log.error("%s", exc)
        return EXIT_FATAL
    finally:
        for tailer in agent.tailers if agent else []:
            tailer.close()
    return EXIT_OK


if __name__ == "__main__":
    sys.exit(main())
