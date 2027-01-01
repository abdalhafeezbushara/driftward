"""What a refused handshake may put into the session log is bounded.

A handshake is up to 64 KiB and comes from the sandboxed agent. Every refusal
is recorded in the trusted parent's hash-chained, sealed log. If the record
repeated the caller's strings, an agent could grow that log by 64 KiB per
refused connection for as long as it liked, against the one artifact this
design exists to produce. So nothing the caller sent is recorded unless it
fits a small fixed bound: a chain digest longer than a digest is refused and
recorded as null, a `to` longer than any registered name is recorded as null,
and a refusal's reason is cut to a fixed length (an exception text can quote a
path the caller chose).
"""

from __future__ import annotations

import hashlib
import json
import shutil
import socket
import sys
import tempfile
import time
import unittest
from pathlib import Path

REPO = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(REPO))
sys.path.insert(0, str(Path(__file__).resolve().parent))
import _support  # noqa: E402,F401  (private suite home; shared liveness bound)

from driftward import mcp, mcp_broker  # noqa: E402
from driftward.agentdef import AgentDefinition  # noqa: E402
from driftward.policy import Policy  # noqa: E402

# One record of a refusal, serialised, stays far below this whatever was sent.
RECORD_BOUND = 2048
HOOK_SPEC = {"rpc": "pkg.hooks:rpc", "config": {}, "launch": "pkg.hooks:launch",
             "delegate": "pkg.hooks:delegate"}


class FakeRecorder:
    def __init__(self):
        self.events: list[tuple[str, dict]] = []

    def emit(self, kind: str, data: dict) -> str:
        self.events.append((kind, json.loads(json.dumps(data))))
        return hashlib.sha256(json.dumps([kind, data], sort_keys=True).encode()).hexdigest()

    def of(self, kind: str) -> list[dict]:
        return [data for k, data in self.events if k == kind]


class Bounds(unittest.TestCase):
    def setUp(self):
        self.root = Path(tempfile.mkdtemp(prefix="driftward-bounds-"))
        self.previous_home = _support.use_home(self.root / "home")
        source = self.root / ".mcp.json"
        self.server = mcp.McpServer(name="alpha", command="/bin/cat",
                                    source=str(source.resolve()), wrapped=True)
        self.server.wrapped_definition = self.server.definition_sha256
        self.recorder = FakeRecorder()
        self.launched: list[str] = []
        self.hook_calls: list[dict] = []
        self.broker = None

    def tearDown(self):
        if self.broker is not None:
            self.broker.close()
        _support.restore_home(self.previous_home)
        shutil.rmtree(self.root, ignore_errors=True)

    def _start(self, **kwargs):
        def factory(target, grant):
            self.launched.append(target.name)
            return ["/bin/cat"]

        self.broker = mcp_broker.McpBroker([self.server], recorder=self.recorder,
                                           command_factory=factory, **kwargs).start()

    def _delegating(self):
        def delegate(ctx):
            self.hook_calls.append(ctx)
            return {"ok": False, "reason": "refused by the test hook", "code": "X", "hop": 1,
                    "condition": None}

        self._start(delegate_hook=delegate, hook_spec=HOOK_SPEC, session="parent-1",
                    agent_defs=[AgentDefinition("reviewer", ["/bin/cat"])],
                    session_policy=Policy(name="session"))

    def _send(self, request: dict) -> dict:
        line = json.dumps(request).encode("utf-8")
        self.assertLess(len(line), mcp_broker.MAX_HANDSHAKE)
        host, _, port = self.broker.address.rpartition(":")
        conn = socket.create_connection((host, int(port)), timeout=_support.LIVENESS_S)
        try:
            conn.sendall(line + b"\n")
            reply = json.loads(mcp_broker._recv_line(conn).decode("utf-8"))
        finally:
            conn.close()
        deadline = time.monotonic() + _support.LIVENESS_S
        while time.monotonic() < deadline:
            with self.broker._client_lock:
                if not self.broker._client_threads:
                    return reply
            time.sleep(0.01)
        self.fail("broker client thread did not finish")

    def _mcp(self, **extra) -> dict:
        return {"token": self.broker.token, "name": "alpha", "source": self.server.source,
                "definition": self.server.definition_sha256, **extra}

    def assert_small(self, record: dict):
        self.assertLess(len(json.dumps(record)), RECORD_BOUND, sorted(record))

    def test_the_bounds_are_what_the_records_can_hold(self):
        self.assertEqual(mcp_broker.MAX_CHAIN_DIGEST, 128)      # sha-512 as hex
        self.assertEqual(mcp_broker.MAX_AGENT_NAME, 64)         # the longest registrable name
        self.assertEqual(mcp_broker.MAX_REASON, 512)
        with self.assertRaises(ValueError):
            AgentDefinition("a" * (mcp_broker.MAX_AGENT_NAME + 1), ["/bin/cat"])
        AgentDefinition("a" * mcp_broker.MAX_AGENT_NAME, ["/bin/cat"])

    def test_an_oversized_chain_digest_is_refused_and_not_recorded_on_a_launch(self):
        seen = []
        self._start(launch_hook=lambda ctx: seen.append(ctx) or {"ok": True, "binding": None})
        reply = self._send(self._mcp(chain_sha256="e" * 60_000))
        self.assertFalse(reply["ok"])
        self.assertIn("chain_sha256", reply["error"])
        self.assertEqual(seen, [], "the hook must not be consulted")
        self.assertEqual(self.launched, [])
        denied = self.recorder.of("mcp.broker.denied")
        self.assertEqual(len(denied), 1)
        self.assertIsNone(denied[0]["chain_digest"])
        self.assert_small(denied[0])
        # At the bound it is accepted and recorded as presented.
        for conn_digest in ("f" * mcp_broker.MAX_CHAIN_DIGEST,):
            host, _, port = self.broker.address.rpartition(":")
            conn = socket.create_connection((host, int(port)), timeout=_support.LIVENESS_S)
            conn.sendall(json.dumps(self._mcp(chain_sha256=conn_digest)).encode() + b"\n")
            self.assertEqual(json.loads(mcp_broker._recv_line(conn).decode()), {"ok": True})
            conn.shutdown(socket.SHUT_WR)
            conn.settimeout(_support.LIVENESS_S)
            self.assertEqual(conn.recv(1), b"")
            conn.close()
            self.assertEqual(seen[-1]["chain_sha256"], conn_digest)

    def test_an_oversized_chain_digest_is_refused_and_not_recorded_on_a_delegation(self):
        self._delegating()
        reply = self._send({"token": self.broker.token, "op": "delegate", "to": "reviewer",
                            "chain_sha256": "e" * 60_000})
        self.assertFalse(reply["ok"])
        self.assertEqual(self.hook_calls, [])
        denied = self.recorder.of("agent.denied")
        self.assertEqual(len(denied), 1)
        self.assertIsNone(denied[0]["chain_digest"])
        self.assertEqual(denied[0]["name"], "reviewer")
        self.assert_small(denied[0])

    def test_an_oversized_delegate_target_is_refused_and_recorded_as_null(self):
        self._delegating()
        reply = self._send({"token": self.broker.token, "op": "delegate", "to": "r" * 60_000})
        self.assertFalse(reply["ok"])
        self.assertIn("'to'", reply["error"])
        self.assertEqual(self.hook_calls, [])
        denied = self.recorder.of("agent.denied")
        self.assertEqual(len(denied), 1)
        # Not cut to 64 characters: a cut name could read as a registered one.
        self.assertIsNone(denied[0]["name"])
        self.assert_small(denied[0])
        # A name of legal length that is not registered is still recorded.
        self._send({"token": self.broker.token, "op": "delegate", "to": "x" * 64})
        self.assertEqual(self.recorder.of("agent.denied")[-1]["name"], "x" * 64)

    def test_a_reason_that_quotes_caller_bytes_is_cut(self):
        self._start()
        # A source path longer than any file name limit: resolving it fails
        # with an OSError whose text repeats the path.
        reply = self._send(self._mcp(source="/" + "s" * 50_000))
        self.assertFalse(reply["ok"])
        self.assertLessEqual(len(reply["error"]), mcp_broker.MAX_REASON)
        denied = self.recorder.of("mcp.broker.denied")
        self.assertEqual(len(denied), 1)
        self.assertEqual(denied[0]["reason"], reply["error"])
        self.assert_small(denied[0])

    def test_a_long_reason_from_a_hook_is_cut_in_the_reply_and_the_record(self):
        self._start(launch_hook=lambda ctx: {"ok": False, "reason": "R" * 5000})
        reply = self._send(self._mcp())
        self.assertEqual(reply["error"], "R" * mcp_broker.MAX_REASON)
        self.assertEqual(self.recorder.of("mcp.broker.denied")[0]["reason"],
                         "R" * mcp_broker.MAX_REASON)

    def test_a_flood_of_large_refused_handshakes_grows_the_log_by_small_records_only(self):
        self._delegating()
        padding = "p" * 20_000
        requests = [
            {"token": self.broker.token, "op": "delegate", "to": padding},
            {"token": self.broker.token, "op": "delegate", "to": "reviewer",
             "chain_sha256": padding},
            {"token": self.broker.token, "op": "delegate", "to": "reviewer", padding: 1},
            {"token": self.broker.token, "op": "delegate", "to": "reviewer",
             "request": {"scopes": [padding]}},
            {"token": self.broker.token, "op": padding},
            {"token": "wrong", "op": "delegate", "to": padding, "chain_sha256": padding},
            self._mcp(chain_sha256=padding),
            self._mcp(name=padding, definition=padding),
            self._mcp(chain=padding),
        ]
        for request in requests:
            self.assertFalse(self._send(request)["ok"])
        records = self.recorder.of("agent.denied") + self.recorder.of("mcp.broker.denied")
        self.assertEqual(len(records), len(requests))
        for record in records:
            self.assert_small(record)
            self.assertNotIn(padding[:200], json.dumps(record))
        self.assertEqual(self.launched, [])


if __name__ == "__main__":
    unittest.main(verbosity=2)
