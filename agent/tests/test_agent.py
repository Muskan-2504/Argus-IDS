"""Tests for the ingest agent. Standard library only, so they run on the
oldest Python the agent supports: ``python3 -m unittest discover agent/tests``."""

from __future__ import annotations

import io
import json
import os
import sys
import tempfile
import threading
import time
import unittest
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))

import argus_agent as aa


class FakeArgus:
    """A scripted transport: answers from ``responses`` (default 200) and
    records every batch it accepted."""

    def __init__(self, responses=None):
        self.responses = list(responses or [])
        self.batches = []
        self.calls = 0
        self.headers = None

    def __call__(self, url, headers, body):
        self.calls += 1
        self.url, self.headers = url, headers
        if self.responses:
            nxt = self.responses.pop(0)
            if isinstance(nxt, Exception):
                raise nxt
            status, hdrs = nxt
            if status != 200:
                return status, hdrs, json.dumps({"detail": "nope"}).encode()
        payload = json.loads(body)
        self.batches.append(payload)
        n = len(payload["lines"])
        return 200, {}, json.dumps({"parsed": n, "skipped": 0, "alerts": 0}).encode()

    @property
    def lines(self):
        return [line for b in self.batches for line in b["lines"]]


class TmpDir(unittest.TestCase):
    def setUp(self):
        self._tmp = tempfile.TemporaryDirectory()
        self.dir = Path(self._tmp.name)
        self.log = self.dir / "app.log"
        self.state = self.dir / "state.json"
        os.environ["ARGUS_API_KEY"] = "argus_abcd1234_secret"

    def tearDown(self):
        self._tmp.cleanup()
        os.environ.pop("ARGUS_API_KEY", None)

    def write(self, text, path=None, mode="a"):
        with open(path or self.log, mode, encoding="utf-8") as fh:
            fh.write(text)

    def run_once(self, fake, *extra):
        argv = ["--url", "http://localhost:8000", "--state", str(self.state), "--once"]
        return aa.main([*argv, *extra, str(self.log)], transport=fake)


class FileTailerTests(TmpDir):
    def test_partial_line_waits_for_newline(self):
        self.write("one\ntw")
        t = aa.FileTailer(str(self.log))
        self.assertEqual([x.text for x in t.poll()], ["one"])
        self.assertEqual(t.committed_offset, 4)
        self.write("o\nthree\n")
        lines = t.poll()
        self.assertEqual([x.text for x in lines], ["two", "three"])
        self.assertEqual([x.end for x in lines], [8, 14])
        t.close()

    def test_final_poll_returns_trailing_line(self):
        self.write("one\nlast-no-newline")
        t = aa.FileTailer(str(self.log))
        self.assertEqual([x.text for x in t.poll(final=True)], ["one", "last-no-newline"])
        t.close()

    def test_rotation_drains_old_file_then_reads_new(self):
        self.write("a1\n")
        t = aa.FileTailer(str(self.log))
        self.assertEqual([x.text for x in t.poll()], ["a1"])
        old_inode = t.inode
        rotated = self.dir / "app.log.1"
        os.rename(self.log, rotated)
        self.write("a2\n", path=rotated)  # written by the app before it reopened
        self.write("b1\nb2\n")  # the new file
        lines = t.poll()
        self.assertEqual([x.text for x in lines], ["a2", "b1", "b2"])
        self.assertEqual(lines[0].inode, old_inode)
        self.assertNotEqual(lines[-1].inode, old_inode)
        self.assertEqual(lines[-1].end, 6)
        t.close()

    def test_missing_file_is_picked_up_when_created(self):
        t = aa.FileTailer(str(self.log))
        self.assertEqual(t.poll(), [])
        self.write("hello\n")
        self.assertEqual([x.text for x in t.poll()], ["hello"])
        t.close()

    def test_truncation_restarts_from_the_top(self):
        self.write("first line that is long\n")
        t = aa.FileTailer(str(self.log))
        t.poll()
        self.write("new\n", mode="w")
        self.assertEqual([x.text for x in t.poll()], ["new"])
        t.close()

    def test_crlf_and_overlong_lines(self):
        self.write("windows\r\n" + "x" * (aa.MAX_LINE_CHARS + 10) + "\n")
        t = aa.FileTailer(str(self.log))
        lines = t.poll()
        self.assertEqual(lines[0].text, "windows")
        self.assertEqual(len(lines[1].text), aa.MAX_LINE_CHARS)
        t.close()


class AgentTests(TmpDir):
    def test_once_sends_non_blank_lines_and_resumes_from_state(self):
        self.write("one\n\n   \ntwo\n\nthree\n")
        fake = FakeArgus()
        self.assertEqual(self.run_once(fake), 0)
        self.assertEqual(fake.lines, ["one", "two", "three"])
        self.assertEqual(fake.headers["Authorization"], "Bearer argus_abcd1234_secret")
        self.assertTrue(fake.url.endswith("/api/ingest/agent"))

        self.write("four\n\n")
        fake2 = FakeArgus()
        self.assertEqual(self.run_once(fake2), 0)
        self.assertEqual(fake2.lines, ["four"])

        fake3 = FakeArgus()
        self.run_once(fake3)
        self.assertEqual(fake3.calls, 0)

    def test_source_type_is_forwarded(self):
        self.write("line\n")
        fake = FakeArgus()
        self.run_once(fake, "--source-type", "nginx")
        self.assertEqual(fake.batches[0]["source_type"], "nginx")

    def test_batches_respect_batch_lines(self):
        self.write("".join(f"l{i}\n" for i in range(7)))
        fake = FakeArgus()
        self.run_once(fake, "--batch-lines", "3")
        self.assertEqual([len(b["lines"]) for b in fake.batches], [3, 3, 1])

    def test_rejected_key_exits_2_without_saving_position(self):
        self.write("one\n")
        fake = FakeArgus([(401, {})])
        self.assertEqual(self.run_once(fake), aa.EXIT_FATAL)
        self.assertFalse(self.state.exists())

    def test_missing_key_or_url_is_fatal(self):
        os.environ.pop("ARGUS_API_KEY")
        self.assertEqual(self.run_once(FakeArgus()), aa.EXIT_FATAL)
        os.environ["ARGUS_API_KEY"] = "k"
        os.environ.pop("ARGUS_URL", None)
        self.assertEqual(aa.main(["--once", str(self.log)], transport=FakeArgus()), 2)

    def test_key_file(self):
        os.environ.pop("ARGUS_API_KEY")
        keyfile = self.dir / "key"
        keyfile.write_text("argus_k_from_file\n")
        self.write("x\n")
        fake = FakeArgus()
        self.assertEqual(self.run_once(fake, "--key-file", str(keyfile)), 0)
        self.assertEqual(fake.headers["Authorization"], "Bearer argus_k_from_file")

    def _agent(self, fake, **kw):
        args = aa.build_parser().parse_args(
            ["--url", "http://localhost", "--state", str(self.state), "--from-start", str(self.log)]
        )
        agent = aa.build_agent(args, transport=fake)
        for k, v in kw.items():
            setattr(agent, k, v)
        return agent

    def test_retries_with_backoff_and_retry_after(self):
        self.write("one\ntwo\n")
        fake = FakeArgus([(503, {}), OSError("connection refused"), (429, {"Retry-After": "7"})])
        sleeps = []
        agent = self._agent(fake, sleep=sleeps.append)
        agent.run_once()
        self.assertEqual(fake.lines, ["one", "two"])  # delivered exactly once at the end
        self.assertEqual(fake.calls, 4)
        self.assertEqual(len(sleeps), 3)
        self.assertTrue(1 <= sleeps[0] < 1.2 and 2 <= sleeps[1] < 2.3 and 7 <= sleeps[2] < 7.8)
        saved = json.loads(self.state.read_text())["files"]
        self.assertEqual(saved[os.path.abspath(self.log)]["offset"], 8)

    def test_unexpected_status_is_fatal(self):
        self.write("one\n")
        agent = self._agent(FakeArgus([(422, {})]))
        with self.assertRaises(aa.FatalError):
            agent.run_once()
        agent.tailers[0].close()

    def test_default_starts_at_end_of_existing_file(self):
        self.write("old history\n")
        args = aa.build_parser().parse_args(
            ["--url", "http://localhost", "--state", str(self.state), str(self.log)]
        )
        agent = aa.build_agent(args, transport=FakeArgus())
        self.write("new\n")
        agent.collect()
        self.assertEqual([x.text for x in agent._pending], ["new"])
        agent.tailers[0].close()

    def test_follow_mode_sends_appended_lines_and_stops_cleanly(self):
        self.write("")
        fake = FakeArgus()
        agent = self._agent(fake, poll_interval=0.02, flush_interval=0.05)
        thread = threading.Thread(target=agent.run)
        thread.start()
        try:
            self.write("alpha\n\nbeta\n")
            deadline = time.time() + 5
            while len(fake.lines) < 2 and time.time() < deadline:
                time.sleep(0.02)
            self.write("gamma\n")
            time.sleep(0.05)
        finally:
            agent.stop()
            thread.join(5)
        self.assertFalse(thread.is_alive())
        self.assertEqual(fake.lines, ["alpha", "beta", "gamma"])
        agent.tailers[0].close()

    def test_stop_while_argus_is_down_leaves_lines_for_next_start(self):
        self.write("one\n")
        fake = FakeArgus([OSError("down")] * 100)
        agent = self._agent(fake, poll_interval=0.01, max_backoff=0.05)
        thread = threading.Thread(target=agent.run)
        thread.start()
        time.sleep(0.2)
        agent.stop()
        thread.join(5)
        self.assertFalse(thread.is_alive())
        self.assertFalse(self.state.exists())  # nothing committed: re-read next time
        agent.tailers[0].close()


class StdinTests(unittest.TestCase):
    def test_stdin_lines_are_sent_until_eof(self):
        reader = aa.StdinReader(io.BytesIO(b"one\n\ntwo\nthree-no-newline"))
        fake = FakeArgus()
        agent = aa.Agent(
            sender=aa.Sender("http://localhost", "k", transport=fake),
            tailers=[],
            state=aa.State(None),
            stdin=reader,
            poll_interval=0.01,
        )
        agent.run()
        self.assertEqual(fake.lines, ["one", "two", "three-no-newline"])


if __name__ == "__main__":
    unittest.main()
