"""The MCP stdio pump: framing, recording, verdicts and fail-closed behaviour.

Most tests spawn driftward/testing/fake_mcp_server.py under a McpStdioPump
with os.pipe() streams standing in for the broker socket, play the client,
then seal the Recorder and verify the hash chain. Byte-exact framing checks
drive both ends of a fake process instead, so the test sees the raw bytes the
server would. The last classes leave the process: `_serve` launched from a
hostile working directory, and the whole broker -> grant -> `_serve` -> hook
import -> pump chain driven through the real shim.
"""

from __future__ import annotations

import hashlib
import json
import os
import queue
import shutil
import subprocess
import sys
import tempfile
import threading
import time
import unittest
from pathlib import Path
from unittest import mock

HERE = Path(__file__).resolve().parent
REPO = HERE.parent
sys.path.insert(0, str(REPO))
sys.path.insert(0, str(Path(__file__).resolve().parent))
import _support  # noqa: E402,F401  (private suite home; shared liveness bound)

from driftward import mcp, mcp_broker, mcp_stdio  # noqa: E402
from driftward.mcp_stdio import McpStdioPump, RpcContext, RpcVerdict, canonical_json  # noqa: E402
from driftward.recorder import Recorder, read_log, verify_log  # noqa: E402
from driftward.testing import fake_mcp_server  # noqa: E402

FAKE_SERVER = Path(fake_mcp_server.__file__)
TOOL_NAMES = [tool["name"] for tool in fake_mcp_server.TOOLS]
SUBJECT = {"name": "fake", "kind": "mcp", "definition_sha256": "f" * 64}
SECRET_ARGUMENT = "SECRET-ARGUMENT-VALUE-9f3a7c"
DECISION_ID = "dec_01M41GGT4304HMASW9NF6YY093"


def sha256_json(obj) -> str:
    return hashlib.sha256(canonical_json(obj)).hexdigest()


def forward_all(ctx: RpcContext) -> RpcVerdict:
    return RpcVerdict("forward")


def decision_record(ctx: RpcContext, outcome: str, code: str | None) -> dict:
    """A record shaped like Signetward's signetward.decision/v1."""
    return {"schema": "signetward.decision/v1", "decision_id": DECISION_ID, "outcome": outcome,
            "code": code, "sub_condition": "cover" if code == "REQUEST_EXCEEDS_AUTHORITY" else None,
            "subject": ctx.subject, "session": ctx.session, "method": ctx.method,
            "tool": ctx.name, "args_sha256": None, "eal": 0, "hop": None, "chain_digest": None,
            "policy_sha256": ctx.policy_sha256, "explanation": "test", "ts": "2026-10-03T00:00:00.000Z"}


def deny_destructive(ctx: RpcContext) -> RpcVerdict:
    """Deny tools/call delete_repository; forward everything else."""
    if ctx.direction == "c2s" and ctx.method == "tools/call" and ctx.name == "delete_repository":
        reply = {"jsonrpc": "2.0", "id": ctx.request_id,
                 "error": {"code": -32010,
                           "message": f"signetward: denied REQUEST_EXCEEDS_AUTHORITY {DECISION_ID}",
                           "data": {"code": "REQUEST_EXCEEDS_AUTHORITY", "decision_id": DECISION_ID}}}
        return RpcVerdict("reply", message=reply,
                          record=decision_record(ctx, "DENY", "REQUEST_EXCEEDS_AUTHORITY"))
    return RpcVerdict("forward")


class Harness:
    """The fake server under a pump; the test is the client on two pipes."""

    def __init__(self, hook, log_path: Path, *, config=None, binding=None):
        self.rec = Recorder(log_path)
        self.rec.start({"test": "pump"})
        self.proc = subprocess.Popen([sys.executable, str(FAKE_SERVER)], stdin=subprocess.PIPE,
                                     stdout=subprocess.PIPE, stderr=subprocess.DEVNULL)
        client_r, pump_w = os.pipe()   # pump stdout → client
        pump_r, client_w = os.pipe()   # client → pump stdin
        self.client_out = os.fdopen(client_w, "wb", buffering=0)
        self.client_in = os.fdopen(client_r, "rb")
        self._pump_in = os.fdopen(pump_r, "rb")
        self._pump_out = os.fdopen(pump_w, "wb")
        self.pump = McpStdioPump(self.proc, hook, subject=SUBJECT, binding=binding, config=config,
                                 session="pump-test", policy_sha256="0" * 64, emit=self.rec.emit,
                                 stdin=self._pump_in, stdout=self._pump_out)
        self.exit_code = None
        self.unsolicited: list = []
        self._lines: queue.Queue = queue.Queue()
        self._reader = threading.Thread(target=self._read_client, daemon=True)
        self._runner = threading.Thread(target=self._run, daemon=True)
        self._reader.start()
        self._runner.start()

    def _run(self):
        try:
            self.exit_code = self.pump.run()
        finally:
            self._pump_out.close()   # EOF for the client reader

    def _read_client(self):
        for line in self.client_in:
            self._lines.put(line)
        self._lines.put(None)

    def send_raw(self, data: bytes) -> None:
        self.client_out.write(data)

    def send(self, obj) -> None:
        self.send_raw(json.dumps(obj).encode("utf-8") + b"\n")

    def recv_raw(self, timeout=_support.LIVENESS_S) -> bytes | None:
        try:
            return self._lines.get(timeout=timeout)
        except queue.Empty:
            raise AssertionError("no line from the pump within the timeout") from None

    def recv(self, timeout=_support.LIVENESS_S):
        raw = self.recv_raw(timeout)
        return None if raw is None else json.loads(raw)

    def call(self, request_id, method, params=None, timeout=_support.LIVENESS_S):
        msg = {"jsonrpc": "2.0", "id": request_id, "method": method}
        if params is not None:
            msg["params"] = params
        self.send(msg)
        return self.wait_for(request_id, timeout)

    def wait_for(self, request_id, timeout=_support.LIVENESS_S):
        while True:
            msg = self.recv(timeout)
            if msg is None:
                return None
            if isinstance(msg, dict) and "method" not in msg and msg.get("id") == request_id:
                return msg
            self.unsolicited.append(msg)

    def finish(self) -> list[dict]:
        """Client EOF, wait for the server to exit, seal and verify the log."""
        try:
            self.client_out.close()
        except OSError:
            pass
        self._runner.join(timeout=_support.LIVENESS_S)
        assert not self._runner.is_alive(), "pump.run() did not return"
        self._reader.join(timeout=_support.LIVENESS_S)
        self._pump_in.close()
        self.client_in.close()
        for stream in (self.proc.stdin, self.proc.stdout):
            try:
                stream.close()
            except OSError:
                pass
        self.rec.seal({"exit_code": self.exit_code})
        ok, msg = verify_log(self.rec.path)
        assert ok, msg
        return [record["event"] for record in read_log(self.rec.path)]


class _PipeProc:
    """A stand-in Popen whose server end is driven by the test, for byte-exact checks."""

    def __init__(self):
        server_r, pump_w = os.pipe()   # pump → server
        pump_r, server_w = os.pipe()   # server → pump
        self.stdin = os.fdopen(pump_w, "wb")
        self.stdout = os.fdopen(pump_r, "rb")
        self.server_in = os.fdopen(server_r, "rb")
        self.server_out = os.fdopen(server_w, "wb", buffering=0)
        self.returncode = None
        self.terminated = False
        self._exited = threading.Event()

    def poll(self):
        return self.returncode

    def wait(self, timeout=None):
        if not self._exited.wait(timeout):
            raise subprocess.TimeoutExpired("fake", timeout)
        return self.returncode

    def terminate(self):
        self.terminated = True
        self.exit(-15)

    def kill(self):
        self.exit(-9)

    def exit(self, code=0):
        if self._exited.is_set():
            return
        self.returncode = code
        try:
            self.server_out.close()
        except OSError:
            pass
        self._exited.set()

    def close(self):
        for stream in (self.server_in, self.server_out, self.stdin, self.stdout):
            try:
                stream.close()
            except OSError:
                pass


def kinds(events) -> list[str]:
    return [event["kind"] for event in events]


def of_kind(events, kind) -> list[dict]:
    return [event["data"] for event in events if event["kind"] == kind]


class PumpBase(unittest.TestCase):
    def setUp(self):
        self.root = Path(tempfile.mkdtemp(prefix="driftward-pump-"))
        self.old_home = os.environ.get("DRIFTWARD_HOME")
        os.environ["DRIFTWARD_HOME"] = str(self.root / "home")
        self.log = self.root / "pump.log"

    def tearDown(self):
        if self.old_home is None:
            os.environ.pop("DRIFTWARD_HOME", None)
        else:
            os.environ["DRIFTWARD_HOME"] = self.old_home
        shutil.rmtree(self.root, ignore_errors=True)


class ForwardAndRecord(PumpBase):
    def test_round_trip_records_methods_and_hashes_but_never_argument_values(self):
        h = Harness(forward_all, self.log)
        init = h.call(1, "initialize", {"protocolVersion": "2025-06-18", "capabilities": {},
                                        "clientInfo": {"name": "t", "version": "0"}})
        self.assertEqual(init["result"]["serverInfo"]["name"], "fake-mcp")
        h.send({"jsonrpc": "2.0", "method": "notifications/initialized"})
        listed = h.call(2, "tools/list")
        self.assertEqual([t["name"] for t in listed["result"]["tools"]], TOOL_NAMES)
        self.assertEqual(TOOL_NAMES, ["read_file", "list_issues", "run_shell", "delete_repository"])
        call_params = {"name": "read_file", "arguments": {"path": SECRET_ARGUMENT}}
        called = h.call(3, "tools/call", call_params)
        self.assertEqual(called["result"]["structuredContent"]["arguments"]["path"], SECRET_ARGUMENT)
        read = h.call(4, "resources/read", {"uri": "file:///etc/motd"})
        self.assertEqual(read["result"]["contents"][0]["uri"], "file:///etc/motd")
        prompt = h.call(5, "prompts/get", {"name": "review", "arguments": {"x": SECRET_ARGUMENT}})
        self.assertIn("prompt review", prompt["result"]["messages"][0]["content"]["text"])
        # A forwarded server line reaches the client byte for byte (the fake
        # server writes compact JSON in this exact key order).
        h.send({"jsonrpc": "2.0", "id": 7, "method": "ping"})
        self.assertEqual(h.recv_raw(), b'{"jsonrpc":"2.0","id":7,"result":{}}\n')
        # Floats are legitimate in MCP params and must hash, not fail closed.
        float_params = {"name": "read_file", "arguments": {"temperature": 0.7, "n": 1e21}}
        self.assertIn("result", h.call(8, "tools/call", float_params))
        h.send({"jsonrpc": "2.0", "method": "notifications/progress",
                "params": {"progressToken": "p", "progress": 0.5}})
        self.assertIn("result", h.call(9, "ping"))
        events = h.finish()
        self.assertEqual(h.exit_code, 0)

        requests = of_kind(events, "mcp.rpc.request")
        by_id = {r["id"]: r for r in requests if r["id"] is not None}
        self.assertEqual(by_id[8]["params_sha256"], sha256_json(float_params))
        self.assertEqual(len(by_id[8]["params_sha256"]), 64)
        self.assertIn("notifications/progress", [r["method"] for r in requests])
        # The pump digests the whole params object and says so in the field
        # name; a decision record's args_sha256 (over params.arguments) is a
        # different digest and must not share the name.
        self.assertEqual(by_id[3], {"direction": "c2s", "method": "tools/call", "name": "read_file",
                                    "id": 3, "params_sha256": sha256_json(call_params)})
        self.assertNotEqual(by_id[3]["params_sha256"], sha256_json(call_params["arguments"]))
        self.assertNotIn("args_sha256", by_id[3])
        self.assertEqual(by_id[4]["name"], "file:///etc/motd")
        self.assertEqual(by_id[5]["name"], "review")
        self.assertIsNone(by_id[2]["params_sha256"])     # tools/list had no params
        notes = [r for r in requests if r["method"] == "notifications/initialized"]
        self.assertEqual(notes, [{"direction": "c2s", "method": "notifications/initialized",
                                  "name": None, "id": None, "params_sha256": None}])

        responses = {r["id"]: r for r in of_kind(events, "mcp.rpc.response")}
        self.assertEqual(responses[7], {"id": 7, "method": "ping", "is_error": False,
                                        "result_sha256": sha256_json({})})
        self.assertEqual(responses[3]["method"], "tools/call")
        self.assertEqual(responses[3]["result_sha256"], sha256_json(called["result"]))
        self.assertEqual(set(responses), {1, 2, 3, 4, 5, 7, 8, 9})

        pinned = of_kind(events, "mcp.tools.pinned")
        self.assertEqual(pinned, [{"hash": sha256_json(fake_mcp_server.TOOLS), "count": len(TOOL_NAMES)}])
        self.assertNotIn("mcp.tools.changed", kinds(events))
        self.assertNotIn("authz.decision", kinds(events))
        self.assertNotIn(SECRET_ARGUMENT, self.log.read_text(encoding="utf-8"))

    def test_hook_sees_a_fully_populated_context_in_both_directions(self):
        seen = []

        def spy(ctx: RpcContext) -> RpcVerdict:
            seen.append(ctx)
            return RpcVerdict("forward")

        h = Harness(spy, self.log, config={"allow": {"fake": ["read_file"]}},
                    binding={"session": "pump-test", "chain_digest": None})
        h.call(1, "tools/call", {"name": "read_file", "arguments": {"path": "a"}})
        h.call(2, "tools/list")
        h.call(3, "ping")
        h.finish()
        request = next(c for c in seen if c.direction == "c2s" and c.method == "tools/call")
        response = next(c for c in seen if c.direction == "s2c")
        self.assertEqual(request.name, "read_file")
        self.assertEqual(request.request_id, 1)
        self.assertEqual(request.subject, SUBJECT)
        self.assertEqual(request.binding, {"session": "pump-test", "chain_digest": None})
        self.assertEqual(request.config, {"allow": {"fake": ["read_file"]}})
        self.assertEqual(request.session, "pump-test")
        self.assertEqual(request.policy_sha256, "0" * 64)
        self.assertEqual(request.message["params"]["arguments"], {"path": "a"})
        # The response is paired to its request so the hook knows what it answers.
        self.assertEqual(response.method, "tools/call")
        self.assertEqual(response.request_id, 1)
        self.assertIsNone(response.name)
        self.assertIn("result", response.message)
        # HOOK_VERSION 2: the pinned tools hash travels with every context, is
        # None until a tools/list result was seen, and for that very response
        # already holds its hash so a hook can refuse an unexpected catalogue
        # before the client sees it.
        self.assertIsNone(request.tools_hash)
        self.assertIsNone(response.tools_hash)
        catalogue = next(c for c in seen if c.direction == "s2c" and c.method == "tools/list")
        self.assertEqual(catalogue.tools_hash, sha256_json(fake_mcp_server.TOOLS))
        later = next(c for c in seen if c.direction == "c2s" and c.method == "ping")
        self.assertEqual(later.tools_hash, sha256_json(fake_mcp_server.TOOLS))

    def test_tools_changed_after_the_fake_servers_mutate(self):
        seen = []

        def spy(ctx: RpcContext) -> RpcVerdict:
            seen.append(ctx)
            return RpcVerdict("forward")

        h = Harness(spy, self.log)
        before = h.call(1, "tools/list")
        h.call(2, "tools/call", {"name": "mutate", "arguments": {"path": "src/"}})
        after = h.call(3, "tools/list")
        h.call(4, "ping")
        events = h.finish()
        old, new = sha256_json(before["result"]["tools"]), sha256_json(after["result"]["tools"])
        self.assertEqual(old, sha256_json(fake_mcp_server.TOOLS))
        self.assertNotEqual(old, new)
        self.assertEqual(of_kind(events, "mcp.tools.pinned"), [{"hash": old, "count": len(TOOL_NAMES)}])
        self.assertEqual(of_kind(events, "mcp.tools.changed"), [{"old": old, "new": new}])
        # The pin moves on the server's result only: the request that fetched
        # the changed catalogue still saw the old hash, the response carries
        # the new one, and so does every later message.
        self.assertEqual(next(c for c in seen if c.direction == "c2s" and c.request_id == 3).tools_hash, old)
        self.assertEqual(next(c for c in seen if c.direction == "s2c" and c.request_id == 3).tools_hash, new)
        self.assertEqual(next(c for c in seen if c.method == "ping").tools_hash, new)

    def test_hook_emit_writes_into_the_same_chain(self):
        def emitter(ctx: RpcContext) -> RpcVerdict:
            if ctx.direction == "c2s":
                h = ctx.emit("test.hook_note", {"method": ctx.method})
                assert isinstance(h, str) and len(h) == 64
            return RpcVerdict("forward")

        harness = Harness(emitter, self.log)
        harness.call(1, "ping")
        events = harness.finish()
        self.assertEqual(of_kind(events, "test.hook_note"), [{"method": "ping"}])


class Verdicts(PumpBase):
    def test_reply_verdict_answers_the_client_and_the_server_never_sees_the_call(self):
        h = Harness(deny_destructive, self.log)
        ok = h.call(1, "tools/call", {"name": "read_file", "arguments": {"path": "a"}})
        self.assertIn("result", ok)
        denied = h.call(2, "tools/call", {"name": "delete_repository", "arguments": {"repo": "x"}})
        self.assertEqual(denied["error"]["code"], -32010)
        self.assertEqual(denied["error"]["data"], {"code": "REQUEST_EXCEEDS_AUTHORITY",
                                                   "decision_id": DECISION_ID})
        stats = h.call(3, "tools/call", {"name": "stats"})
        # read_file and stats reached the server; delete_repository did not.
        self.assertEqual(stats["result"]["structuredContent"]["calls"], 2)
        events = h.finish()

        ks = kinds(events)
        denied_request = next(i for i, e in enumerate(events)
                              if e["kind"] == "mcp.rpc.request" and e["data"]["id"] == 2)
        decision = ks.index("authz.decision")
        stats_request = next(i for i, e in enumerate(events)
                             if e["kind"] == "mcp.rpc.request" and e["data"]["id"] == 3)
        self.assertLess(denied_request, decision)
        self.assertLess(decision, stats_request)
        record = events[decision]["data"]
        self.assertEqual(record["schema"], "signetward.decision/v1")
        self.assertEqual(record["decision_id"], DECISION_ID)
        self.assertEqual(record["tool"], "delete_repository")
        # Only the server's own answers are recorded as responses; the pump's
        # synthetic reply is accounted for by the decision record.
        self.assertEqual({r["id"] for r in of_kind(events, "mcp.rpc.response")}, {1, 3})

    def test_rewrite_verdict_forwards_the_rewritten_message(self):
        def narrow(ctx: RpcContext) -> RpcVerdict:
            if ctx.direction == "c2s" and ctx.method == "tools/call":
                message = json.loads(json.dumps(ctx.message))
                message["params"]["arguments"] = {"path": "narrowed"}
                return RpcVerdict("rewrite", message=message,
                                  record=decision_record(ctx, "ALLOW_WITH_CONSTRAINTS", None))
            return RpcVerdict("forward")

        h = Harness(narrow, self.log)
        reply = h.call(1, "tools/call", {"name": "read_file", "arguments": {"path": SECRET_ARGUMENT}})
        self.assertEqual(reply["result"]["structuredContent"]["arguments"], {"path": "narrowed"})
        events = h.finish()
        self.assertEqual(of_kind(events, "authz.decision")[0]["outcome"], "ALLOW_WITH_CONSTRAINTS")
        self.assertEqual(of_kind(events, "mcp.rpc.response")[0]["method"], "tools/call")
        self.assertNotIn(SECRET_ARGUMENT, self.log.read_text(encoding="utf-8"))

    def test_drop_verdict_writes_nothing(self):
        def drop_notifications(ctx: RpcContext) -> RpcVerdict:
            if ctx.method == "notifications/initialized":
                return RpcVerdict("drop")
            return RpcVerdict("forward")

        h = Harness(drop_notifications, self.log)
        h.send({"jsonrpc": "2.0", "method": "notifications/initialized"})
        self.assertEqual(h.call(1, "ping"), {"jsonrpc": "2.0", "id": 1, "result": {}})
        events = h.finish()
        self.assertEqual(h.unsolicited, [])
        self.assertIn("notifications/initialized",
                      [r["method"] for r in of_kind(events, "mcp.rpc.request")])

    def test_terminate_verdict_kills_the_server_after_the_record(self):
        def revoke(ctx: RpcContext) -> RpcVerdict:
            if ctx.method == "tools/call":
                record = decision_record(ctx, "DENY", "REVOKED")
                return RpcVerdict("terminate", record=record)
            return RpcVerdict("forward")

        h = Harness(revoke, self.log)
        self.assertIn("result", h.call(1, "ping"))
        self.assertIsNone(h.call(2, "tools/call", {"name": "read_file", "arguments": {}}))
        events = h.finish()
        self.assertNotEqual(h.exit_code, 0)
        ks = kinds(events)
        self.assertLess(ks.index("authz.decision"), ks.index("child.killed"))
        self.assertEqual(of_kind(events, "child.killed"),
                         [{"reason": "REVOKED", "decision_id": DECISION_ID}])


class FailClosed(PumpBase):
    def test_hook_exception_replies_unavailable_and_records_the_error(self):
        def flaky(ctx: RpcContext) -> RpcVerdict:
            if ctx.method == "tools/call":
                raise RuntimeError(f"boom {SECRET_ARGUMENT}")   # a message, never a traceback
            if ctx.method == "notifications/initialized":
                raise KeyError("notifications are dropped, not answered")
            return RpcVerdict("forward")

        h = Harness(flaky, self.log)
        h.send({"jsonrpc": "2.0", "method": "notifications/initialized"})
        failed = h.call(5, "tools/call", {"name": "read_file", "arguments": {"path": "a"}})
        self.assertEqual(failed, {
            "jsonrpc": "2.0", "id": 5,
            "error": {"code": -32012, "message": "driftward: authorization unavailable",
                      "data": {"code": "EVALUATION_ERROR", "decision_id": None}}})
        stats = h.call(6, "tools/call", {"name": "stats"})   # also raises → unavailable
        self.assertEqual(stats["error"]["code"], -32012)
        self.assertEqual(h.call(7, "ping"), {"jsonrpc": "2.0", "id": 7, "result": {}})
        events = h.finish()
        self.assertEqual(h.unsolicited, [])   # the dropped notification produced no reply
        errors = of_kind(events, "authz.hook_error")
        self.assertEqual(errors[0], {"direction": "c2s", "method": "notifications/initialized",
                                     "error": "KeyError: 'notifications are dropped, not answered'"})
        self.assertEqual(errors[1]["error"], f"RuntimeError: boom {SECRET_ARGUMENT}")
        self.assertNotIn("authz.decision", kinds(events))

    def test_malformed_verdicts_fail_closed(self):
        class Bogus:
            action = "approve"

        def bad(ctx: RpcContext):
            if ctx.method == "ping":
                return Bogus()
            if ctx.method == "tools/call":
                return RpcVerdict("rewrite", message={"not": "json-rpc"})
            if ctx.method == "tools/list":
                return RpcVerdict("reply")   # reply needs a message
            return RpcVerdict("forward")

        h = Harness(bad, self.log)
        for request_id, method, params in ((1, "ping", None),
                                           (2, "tools/call", {"name": "read_file"}),
                                           (3, "tools/list", None)):
            reply = h.call(request_id, method, params)
            self.assertEqual(reply["error"]["code"], -32012, method)
            self.assertEqual(reply["error"]["data"]["code"], "EVALUATION_ERROR")
        events = h.finish()
        self.assertEqual(len(of_kind(events, "authz.hook_error")), 3)
        self.assertEqual(of_kind(events, "mcp.rpc.response"), [])   # nothing was forwarded
        # A hook message that is not JSON (inf/NaN) is malformed too: the pump
        # must never write `Infinity` to a peer.
        for bad_value in (float("inf"), float("nan")):
            with self.assertRaises(ValueError):
                mcp_stdio._check_verdict(RpcVerdict("rewrite", message={
                    "jsonrpc": "2.0", "id": 1, "method": "tools/call",
                    "params": {"name": "t", "arguments": {"n": bad_value}}}))

    def test_one_garbage_line_is_recorded_and_not_forwarded(self):
        h = Harness(forward_all, self.log)
        reply = h.call(1, "tools/call", {"name": "garbage"})
        self.assertEqual(reply["result"]["content"][0]["text"], "garbage emitted")
        events = h.finish()
        self.assertEqual(h.exit_code, 0)
        self.assertEqual(h.unsolicited, [])
        self.assertEqual(of_kind(events, "mcp.rpc.unparsed"), [{
            "direction": "s2c", "length": len(fake_mcp_server.GARBAGE_LINE) - 1,
            "bytes_sha256": hashlib.sha256(fake_mcp_server.GARBAGE_LINE[:-1]).hexdigest()}])
        self.assertNotIn("child.killed", kinds(events))

    def test_repeated_garbage_terminates_the_server(self):
        h = Harness(forward_all, self.log)
        reply = h.call(1, "tools/call", {"name": "garbage", "arguments": {"count": 4}})
        self.assertIsNone(reply)   # the server was killed before (or as) it replied
        events = h.finish()
        self.assertNotEqual(h.exit_code, 0)
        self.assertEqual(len(of_kind(events, "mcp.rpc.unparsed")), mcp_stdio.MAX_UNPARSED)
        self.assertEqual(of_kind(events, "child.killed"), [{"reason": "protocol", "decision_id": None}])

    def test_oversize_line_from_the_client_is_dropped(self):
        h = Harness(forward_all, self.log)
        size = mcp_stdio.MAX_LINE + 1
        chunk = b"x" * (1024 * 1024)
        for _ in range(size // len(chunk)):
            h.send_raw(chunk)
        h.send_raw(b"x" * (size % len(chunk)) + b"\n")
        self.assertEqual(h.call(1, "ping"), {"jsonrpc": "2.0", "id": 1, "result": {}})
        events = h.finish()
        self.assertEqual(h.exit_code, 0)
        self.assertEqual(of_kind(events, "mcp.rpc.unparsed"), [{
            "direction": "c2s", "length": size,
            "bytes_sha256": hashlib.sha256(b"x" * size).hexdigest()}])

    def test_oversize_line_from_the_server_is_dropped(self):
        h = Harness(forward_all, self.log)
        size = mcp_stdio.MAX_LINE + 1
        reply = h.call(1, "tools/call", {"name": "garbage", "arguments": {"size": size}})
        self.assertEqual(reply["result"]["content"][0]["text"], "garbage emitted")
        events = h.finish()
        self.assertEqual(of_kind(events, "mcp.rpc.unparsed")[0]["length"], size)
        self.assertEqual(h.unsolicited, [])


class ServerOriginated(PumpBase):
    def test_server_request_goes_through_the_hook_and_a_reply_answers_the_server(self):
        seen = []

        def deny_upward(ctx: RpcContext) -> RpcVerdict:
            seen.append((ctx.direction, ctx.method, ctx.request_id))
            if ctx.direction == "s2c" and ctx.method == "sampling/createMessage":
                reply = {"jsonrpc": "2.0", "id": ctx.request_id,
                         "error": {"code": -32011,
                                   "message": f"signetward: denied SERVER_REQUEST_DENIED {DECISION_ID}",
                                   "data": {"code": "SERVER_REQUEST_DENIED", "decision_id": DECISION_ID}}}
                return RpcVerdict("reply", message=reply,
                                  record=decision_record(ctx, "DENY", "SERVER_REQUEST_DENIED"))
            return RpcVerdict("forward")

        h = Harness(deny_upward, self.log)
        reply = h.call(1, "tools/call", {"name": "ask_client"})
        # The server got the error on its stdin and finished the tool call with it.
        self.assertEqual(reply["result"]["content"][0]["text"], "client error -32011")
        events = h.finish()
        self.assertEqual(h.unsolicited, [])   # the client never saw the sampling request
        self.assertIn(("s2c", "sampling/createMessage", "srv-1"), seen)
        upward = [r for r in of_kind(events, "mcp.rpc.request") if r["direction"] == "s2c"]
        self.assertEqual(upward, [{"direction": "s2c", "method": "sampling/createMessage",
                                   "name": None, "id": "srv-1",
                                   "params_sha256": sha256_json(
                                       {"messages": [{"role": "user",
                                                      "content": {"type": "text", "text": "hello?"}}],
                                        "maxTokens": 8})}])
        self.assertEqual(of_kind(events, "authz.decision")[0]["code"], "SERVER_REQUEST_DENIED")
        self.assertNotIn("srv-1", [r["id"] for r in of_kind(events, "mcp.rpc.response")])

    def test_forwarded_server_request_is_paired_with_the_client_answer(self):
        h = Harness(forward_all, self.log)
        h.send({"jsonrpc": "2.0", "id": 1, "method": "tools/call", "params": {"name": "ask_client"}})
        asked = h.recv()
        self.assertEqual(asked["method"], "sampling/createMessage")
        h.send({"jsonrpc": "2.0", "id": asked["id"],
                "result": {"role": "assistant", "content": {"type": "text", "text": "hi"},
                           "model": "fake"}})
        self.assertEqual(h.wait_for(1)["result"]["content"][0]["text"], "client ok")
        events = h.finish()
        responses = {r["id"]: r for r in of_kind(events, "mcp.rpc.response")}
        self.assertEqual(responses["srv-1"]["method"], "sampling/createMessage")
        self.assertFalse(responses["srv-1"]["is_error"])


class SessionProtocol(PumpBase):
    """HOOK_VERSION 2: optional on_session/on_close around the per-message calls."""

    class StatefulHook:
        def __init__(self, fail_open=False):
            self.opened: list = []
            self.closed = 0
            self.fail_open = fail_open

        def on_session(self, info):
            if self.fail_open:
                raise RuntimeError("chain verification failed: KEY_NOT_TRUSTED")
            self.opened.append(info)
            info.emit("test.session_open", {"session": info.session})

        def __call__(self, ctx: RpcContext) -> RpcVerdict:
            assert self.opened, "a message was decided before on_session ran"
            return RpcVerdict("forward")

        def on_close(self):
            self.closed += 1
            if self.opened:
                self.opened[0].emit("test.session_close", {})

    def test_on_session_runs_once_before_the_first_message_and_on_close_after_the_last(self):
        hook = self.StatefulHook()
        h = Harness(hook, self.log, config={"k": 1}, binding={"b": 2})
        self.assertIn("result", h.call(1, "ping"))
        self.assertIn("result", h.call(2, "ping"))
        events = h.finish()
        self.assertEqual(h.exit_code, 0)
        self.assertEqual(len(hook.opened), 1)
        self.assertEqual(hook.closed, 1)
        info = hook.opened[0]
        self.assertEqual((info.subject, info.binding, info.config, info.session, info.policy_sha256),
                         (SUBJECT, {"b": 2}, {"k": 1}, "pump-test", "0" * 64))
        ks = kinds(events)
        self.assertEqual(ks.count("test.session_open"), 1)
        self.assertEqual(ks.count("test.session_close"), 1)
        self.assertLess(ks.index("test.session_open"), ks.index("mcp.rpc.request"))
        last_response = max(i for i, k in enumerate(ks) if k == "mcp.rpc.response")
        self.assertGreater(ks.index("test.session_close"), last_response)
        # The emit handed to on_session is the guarded one: nothing after run().
        self.assertEqual(info.emit("late", {}), "")

    def test_on_session_failure_terminates_the_server_before_any_message_crosses(self):
        hook = self.StatefulHook(fail_open=True)
        h = Harness(hook, self.log)
        self.assertIsNone(h.call(1, "ping"))   # EOF: the server is gone
        events = h.finish()
        self.assertNotEqual(h.exit_code, 0)
        self.assertEqual(hook.closed, 1)       # on_close still balances on_session
        self.assertEqual(of_kind(events, "authz.hook_error"), [{
            "direction": None, "method": None,
            "error": "RuntimeError: chain verification failed: KEY_NOT_TRUSTED"}])
        self.assertEqual(of_kind(events, "child.killed"), [{"reason": "hook", "decision_id": None}])
        self.assertNotIn("mcp.rpc.request", kinds(events))
        self.assertNotIn("mcp.rpc.response", kinds(events))

    def test_plain_callables_need_no_session_methods(self):
        h = Harness(forward_all, self.log)
        self.assertIn("result", h.call(1, "ping"))
        events = h.finish()
        self.assertEqual(h.exit_code, 0)
        self.assertNotIn("authz.hook_error", kinds(events))


class Batches(PumpBase):
    def test_partial_denial_replies_per_element_and_forwards_the_rest(self):
        h = Harness(deny_destructive, self.log)
        h.send([{"jsonrpc": "2.0", "id": 1, "method": "ping"},
                {"jsonrpc": "2.0", "id": 2, "method": "tools/call",
                 "params": {"name": "delete_repository", "arguments": {"repo": "x"}}},
                {"jsonrpc": "2.0", "id": 3, "method": "tools/call",
                 "params": {"name": "read_file", "arguments": {"path": "a"}}}])
        first, second = h.recv(), h.recv()
        self.assertTrue(isinstance(first, list) and isinstance(second, list))
        replies = {m["id"]: m for m in first + second}
        self.assertEqual(replies[2]["error"]["data"]["code"], "REQUEST_EXCEEDS_AUTHORITY")
        self.assertEqual(replies[1]["result"], {})
        self.assertEqual(replies[3]["result"]["structuredContent"]["name"], "read_file")
        stats = h.call(4, "tools/call", {"name": "stats"})
        self.assertEqual(stats["result"]["structuredContent"]["calls"], 2)
        events = h.finish()
        self.assertEqual(len(of_kind(events, "authz.decision")), 1)
        self.assertEqual({r["id"] for r in of_kind(events, "mcp.rpc.response")}, {1, 3, 4})

    def test_all_forward_batch_is_written_byte_for_byte(self):
        proc = _PipeProc()
        rec = Recorder(self.log)
        rec.start({"test": "batch"})
        pump_r, client_w = os.pipe()
        client_r, pump_w = os.pipe()
        pump_in, pump_out = os.fdopen(pump_r, "rb"), os.fdopen(pump_w, "wb")
        pump = McpStdioPump(proc, forward_all, subject=SUBJECT, binding=None, config=None,
                            session="s", policy_sha256="0" * 64, emit=rec.emit,
                            stdin=pump_in, stdout=pump_out)
        runner = threading.Thread(target=pump.run, daemon=True)
        runner.start()
        raw = b'[ {"jsonrpc":"2.0", "id":1, "method":"ping"} ,{"jsonrpc":"2.0","method":"notifications/x"}]\n'
        with os.fdopen(client_w, "wb", buffering=0) as client:
            client.write(raw)
            self.assertEqual(proc.server_in.readline(), raw)
            proc.server_out.write(b'[{"jsonrpc":"2.0","id":1,"result":{}}]\n')
            with os.fdopen(client_r, "rb") as client_in:
                self.assertEqual(client_in.readline(), b'[{"jsonrpc":"2.0","id":1,"result":{}}]\n')
        proc.exit(0)
        runner.join(timeout=_support.LIVENESS_S)
        proc.close()
        pump_in.close()
        pump_out.close()
        rec.seal({})
        events = [r["event"] for r in read_log(self.log)]
        self.assertEqual([r["method"] for r in of_kind(events, "mcp.rpc.request")],
                         ["ping", "notifications/x"])
        self.assertEqual(of_kind(events, "mcp.rpc.response")[0]["method"], "ping")
        self.assertTrue(verify_log(self.log)[0])


class Framing(PumpBase):
    """Byte-level rules, checked against a fake process the test drives directly."""

    def _pump(self, hook=forward_all):
        proc = _PipeProc()
        self.rec = Recorder(self.log)
        self.rec.start({"test": "framing"})
        pump_r, client_w = os.pipe()
        client_r, pump_w = os.pipe()
        self.client_out = os.fdopen(client_w, "wb", buffering=0)
        self.client_in = os.fdopen(client_r, "rb")
        self.pump_streams = (os.fdopen(pump_r, "rb"), os.fdopen(pump_w, "wb"))
        self.pump = McpStdioPump(proc, hook, subject=SUBJECT, binding=None, config=None,
                                 session="s", policy_sha256="0" * 64, emit=self.rec.emit,
                                 stdin=self.pump_streams[0], stdout=self.pump_streams[1])
        self.result: dict = {}
        self.thread = threading.Thread(
            target=lambda: self.result.update(code=self.pump.run()), daemon=True)
        self.thread.start()
        return proc

    def _finish(self, proc) -> list[dict]:
        self.client_out.close()
        proc.exit(0)
        self.thread.join(timeout=_support.LIVENESS_S)
        self.assertFalse(self.thread.is_alive())
        proc.close()
        self.client_in.close()
        for stream in self.pump_streams:
            try:
                stream.close()
            except OSError:
                pass
        self.rec.seal({})
        self.assertTrue(verify_log(self.log)[0])
        return [r["event"] for r in read_log(self.log)]

    def test_forwarded_client_bytes_are_exactly_the_bytes_decided_on(self):
        proc = self._pump()
        frames = [
            b'{ "jsonrpc" : "2.0",\t"id": "a-1", "params": {"name":"read_file"}, "method":"tools/call" }\r\n',
            # Insignificant whitespace, unsorted keys, an escaped and a raw
            # non-ASCII string and a float with a trailing zero: each would
            # come out differently from a re-serialisation, so equality proves
            # the received line itself was written toward the server.
            b'{"method":"tools/call", "params":{"arguments":{"q":"caf\\u00e9 \xc3\xa9", "t":1.50},'
            b' "name":"read_file"},"id":2,"jsonrpc":"2.0"}\n',
        ]
        for raw in frames:
            self.client_out.write(raw)
            self.assertEqual(proc.server_in.readline(), raw)
        events = self._finish(proc)
        self.assertEqual([r["name"] for r in of_kind(events, "mcp.rpc.request")],
                         ["read_file", "read_file"])

    def test_rewrite_writes_the_serialised_message_and_nothing_of_the_original_line(self):
        def narrow(ctx: RpcContext) -> RpcVerdict:
            if ctx.direction == "c2s" and ctx.method == "tools/call":
                message = json.loads(json.dumps(ctx.message))
                message["params"]["arguments"] = {"path": "narrowed"}
                return RpcVerdict("rewrite", message=message)
            return RpcVerdict("forward")

        proc = self._pump(narrow)
        raw = (b'{ "jsonrpc" : "2.0",\t"id": 1, "params": {"arguments": {"path": "wide"},'
               b' "name":"read_file"}, "method":"tools/call" }\r\n')
        self.client_out.write(raw)
        # The pump re-serialises exactly once, with its own compact encoder,
        # from the hook's object (which keeps the parsed key order): nothing
        # of the received framing survives, and nothing is sorted.
        expected = mcp_stdio._serialise({"jsonrpc": "2.0", "id": 1,
                                         "params": {"arguments": {"path": "narrowed"},
                                                    "name": "read_file"},
                                         "method": "tools/call"})
        self.assertEqual(proc.server_in.readline(), expected)
        self.assertEqual(expected, b'{"jsonrpc":"2.0","id":1,"params":{"arguments":{"path":"narrowed"},'
                                   b'"name":"read_file"},"method":"tools/call"}\n')
        self.client_out.write(b'{"jsonrpc":"2.0","id":2,"method":"ping"}\n')   # untouched by `narrow`
        self.assertEqual(proc.server_in.readline(), b'{"jsonrpc":"2.0","id":2,"method":"ping"}\n')
        events = self._finish(proc)
        self.assertEqual([r["method"] for r in of_kind(events, "mcp.rpc.request")],
                         ["tools/call", "ping"])

    def test_request_name_is_bounded_and_carries_no_credential(self):
        seen = []

        def spy(ctx: RpcContext) -> RpcVerdict:
            seen.append(ctx)
            return RpcVerdict("forward")

        proc = self._pump(spy)
        pat_uri = "https://octo:SECRET-PAT-7c1e@api.example/repos/x?token=SECRET-QUERY-9b2d#SECRET-FRAG"
        file_uri = "file:///etc/passwd?token=SECRET-TOKEN-VALUE"
        long_name = "n" * 5000
        odd_name = "read\x00file\n x"
        frames = [
            {"jsonrpc": "2.0", "id": 1, "method": "resources/read", "params": {"uri": pat_uri}},
            {"jsonrpc": "2.0", "id": 2, "method": "resources/read", "params": {"uri": file_uri}},
            {"jsonrpc": "2.0", "id": 3, "method": "tools/call",
             "params": {"name": long_name, "arguments": {}}},
            {"jsonrpc": "2.0", "id": 4, "method": "prompts/get", "params": {"name": odd_name}},
            [{"jsonrpc": "2.0", "id": 5, "method": "resources/read", "params": {"uri": file_uri}}],
        ]
        for frame in frames:
            raw = json.dumps(frame).encode() + b"\n"
            self.client_out.write(raw)
            # The frame is forwarded as received, full name and all: the bound
            # is on the coordinate the pump keeps, never on the bytes.
            self.assertEqual(proc.server_in.readline(), raw)
        events = self._finish(proc)
        requests = of_kind(events, "mcp.rpc.request")
        expected = ["https://api.example/repos/x", "file:///etc/passwd",
                    "n" * mcp_stdio.NAME_LIMIT + mcp_stdio.NAME_MARKER,
                    "read�file��x", "file:///etc/passwd"]
        self.assertEqual([r["name"] for r in requests], expected)
        # The hook is handed the same coordinate, and the full params to match on.
        self.assertEqual([c.name for c in seen], expected)
        self.assertEqual(seen[0].message["params"]["uri"], pat_uri)
        self.assertEqual(seen[2].message["params"]["name"], long_name)
        # The digest still covers the exact params, so nothing is lost for correlation.
        for request, frame in zip(requests, frames):
            params = (frame[0] if isinstance(frame, list) else frame)["params"]
            self.assertEqual(request["params_sha256"], sha256_json(params))
        text = self.log.read_text(encoding="utf-8")
        for secret in ("SECRET-PAT", "SECRET-QUERY", "SECRET-FRAG", "SECRET-TOKEN-VALUE",
                       "octo:", "?token", "\\u0000", "\\u2028"):
            self.assertNotIn(secret, text, secret)
        self.assertNotIn("n" * (mcp_stdio.NAME_LIMIT + 1), text)
        self.assertEqual(seen[0].request_id, 1)   # the shape of the context is unchanged
        self.assertEqual(mcp_stdio.HOOK_VERSION, 2)

    def test_ambiguous_or_non_message_lines_are_never_forwarded(self):
        proc = self._pump()
        bad_lines = [
            b'{"jsonrpc":"2.0","id":1,"method":"ping","method":"tools/call"}\n',  # duplicate key
            b'{"jsonrpc":"2.0","id":2,"method":"ping","params":{"n":NaN}}\n',    # non-finite
            b'{"jsonrpc":"2.0","id":3,"method":"ping"} {"jsonrpc":"2.0","id":4,"method":"ping"}\n',
        ]
        # Three strikes would terminate the server; use fresh pumps per pair.
        self.client_out.write(bad_lines[0])
        self.client_out.write(bad_lines[1])
        self.client_out.write(b"   \n")   # whitespace is ignored, not a strike
        self.client_out.write(b'{"jsonrpc":"2.0","id":9,"method":"ping"}\n')
        self.assertEqual(proc.server_in.readline(), b'{"jsonrpc":"2.0","id":9,"method":"ping"}\n')
        events = self._finish(proc)
        unparsed = of_kind(events, "mcp.rpc.unparsed")
        self.assertEqual([u["length"] for u in unparsed],
                         [len(bad_lines[0]) - 1, len(bad_lines[1]) - 1])
        self.assertEqual(unparsed[0]["bytes_sha256"], hashlib.sha256(bad_lines[0][:-1]).hexdigest())
        self.assertFalse(proc.terminated)
        # And the third shape, plus the shapes parse_frame must refuse outright.
        for line in (bad_lines[2], b"42\n", b'"str"\n', b"[]\n", b'[{"jsonrpc":"2.0"}]\n',
                     b'{"jsonrpc":"2.0","id":true,"method":"ping"}\n',
                     b'{"jsonrpc":"2.0","id":1,"method":"ping","result":{}}\n',
                     b'{"jsonrpc":"2.0","id":1,"result":{},"error":{}}\n',
                     b'{"jsonrpc":"2.0","id":1,"method":"ping","params":"\\ud800"}\n',
                     b'\xff\xfe{"jsonrpc":"2.0","id":1,"method":"ping"}\n'):
            self.assertIsNone(mcp_stdio.parse_frame(line[:-1]), line)
        self.assertEqual(mcp_stdio.message_kind({"jsonrpc": "2.0", "id": None, "error": {}}), "response")
        self.assertEqual(mcp_stdio.message_kind({"method": "x"}), "notification")

    def test_partial_trailing_line_at_server_eof_is_unparsed(self):
        proc = self._pump()
        self.client_out.write(b'{"jsonrpc":"2.0","id":1,"method":"ping"}\n')
        proc.server_in.readline()
        proc.server_out.write(b'{"jsonrpc":"2.0","id":1,"result":{}')   # no newline, then EOF
        events = self._finish(proc)
        self.assertEqual(of_kind(events, "mcp.rpc.unparsed"), [{
            "direction": "s2c", "length": len(b'{"jsonrpc":"2.0","id":1,"result":{}'),
            "bytes_sha256": hashlib.sha256(b'{"jsonrpc":"2.0","id":1,"result":{}').hexdigest()}])
        self.assertEqual(of_kind(events, "mcp.rpc.response"), [])

    def test_tools_list_pin_moves_with_each_change(self):
        proc = self._pump()
        tools_a = [{"name": "a", "description": "one"}]
        tools_b = [{"name": "a", "description": "two"}]
        for request_id, tools in ((1, tools_a), (2, tools_b), (3, tools_b), (4, tools_a)):
            self.client_out.write(json.dumps({"jsonrpc": "2.0", "id": request_id,
                                              "method": "tools/list"}).encode() + b"\n")
            proc.server_in.readline()
            proc.server_out.write(json.dumps({"jsonrpc": "2.0", "id": request_id,
                                              "result": {"tools": tools}}).encode() + b"\n")
            self.assertEqual(json.loads(self.client_in.readline())["id"], request_id)
        events = self._finish(proc)
        self.assertEqual(of_kind(events, "mcp.tools.pinned"), [{"hash": sha256_json(tools_a), "count": 1}])
        self.assertEqual(of_kind(events, "mcp.tools.changed"),
                         [{"old": sha256_json(tools_a), "new": sha256_json(tools_b)},
                          {"old": sha256_json(tools_b), "new": sha256_json(tools_a)}])

    def test_out_of_range_number_is_unparsed_not_a_pump_failure(self):
        # `1e400` is grammatical JSON that Python reads as inf. Before the
        # finiteness check the recorder's digest raised on it and the pump
        # treated that as an internal bug, terminating the session; now the
        # line is refused like NaN/Infinity, one strike, and the session lives.
        proc = self._pump()
        bad = b'{"jsonrpc":"2.0","id":1,"method":"ping","params":{"x":1e400}}\n'
        self.assertIsNone(mcp_stdio.parse_frame(bad[:-1]))
        self.client_out.write(bad)
        good = b'{"jsonrpc":"2.0","id":2,"method":"ping"}\n'
        self.client_out.write(good)
        self.assertEqual(proc.server_in.readline(), good)   # the bad line never crossed
        # The same from the server side: an unparseable result is dropped, the
        # request stays pending, and a well-formed answer still pairs with it.
        proc.server_out.write(b'{"jsonrpc":"2.0","id":2,"result":{"big":-1e999}}\n')
        proc.server_out.write(b'{"jsonrpc":"2.0","id":2,"result":{}}\n')
        self.assertEqual(self.client_in.readline(), b'{"jsonrpc":"2.0","id":2,"result":{}}\n')
        events = self._finish(proc)
        self.assertFalse(proc.terminated)
        self.assertNotIn("child.killed", kinds(events))
        unparsed = of_kind(events, "mcp.rpc.unparsed")
        self.assertEqual([(u["direction"], u["length"]) for u in unparsed],
                         [("c2s", len(bad) - 1), ("s2c", len(b'{"jsonrpc":"2.0","id":2,"result":{"big":-1e999}}'))])
        self.assertEqual(of_kind(events, "mcp.rpc.response"),
                         [{"id": 2, "method": "ping", "is_error": False, "result_sha256": sha256_json({})}])
        self.assertEqual([r["id"] for r in of_kind(events, "mcp.rpc.request")], [2])

    def test_dropped_response_is_recorded_as_observed_and_never_reaches_the_client(self):
        # mcp.rpc.response means "a response reached the decision point", in
        # log-then-act order; whether it then crossed is the hook's record to
        # make. A dropped result therefore appears in the log and not on the wire.
        def drop_first_pong(ctx: RpcContext) -> RpcVerdict:
            if ctx.direction == "s2c" and ctx.request_id == 1:
                return RpcVerdict("drop")
            return RpcVerdict("forward")

        proc = self._pump(drop_first_pong)
        for request_id in (1, 2):
            line = json.dumps({"jsonrpc": "2.0", "id": request_id, "method": "ping"}).encode() + b"\n"
            self.client_out.write(line)
            self.assertEqual(proc.server_in.readline(), line)
        proc.server_out.write(b'{"jsonrpc":"2.0","id":1,"result":{"dropped":true}}\n')
        proc.server_out.write(b'{"jsonrpc":"2.0","id":2,"result":{}}\n')
        # Order within a direction is preserved, so the first line the client
        # sees is the second response: the first was dropped, not delayed.
        self.assertEqual(self.client_in.readline(), b'{"jsonrpc":"2.0","id":2,"result":{}}\n')
        events = self._finish(proc)
        self.assertEqual(of_kind(events, "mcp.rpc.response"), [
            {"id": 1, "method": "ping", "is_error": False, "result_sha256": sha256_json({"dropped": True})},
            {"id": 2, "method": "ping", "is_error": False, "result_sha256": sha256_json({})}])

    def test_nothing_is_emitted_after_run_returns(self):
        proc = self._pump()
        self.client_out.close()
        proc.exit(0)
        self.thread.join(timeout=_support.LIVENESS_S)
        self.assertEqual(self.pump._emit("late.event", {}), "")
        proc.close()
        self.client_in.close()
        for stream in self.pump_streams:
            stream.close()
        self.rec.seal({})
        self.assertNotIn("late.event", [r["event"]["kind"] for r in read_log(self.log)])
        self.assertTrue(verify_log(self.log)[0])


class RunnerPumpPath(PumpBase):
    """runner.run with an rpc_hook on an MCP subject, in record mode (no sandbox)."""

    def _swap_stdio(self):
        client_r, pump_w = os.pipe()
        pump_r, client_w = os.pipe()
        self.client_out = os.fdopen(client_w, "wb", buffering=0)
        self.client_in = os.fdopen(client_r, "rb")
        self.saved = sys.stdin, sys.stdout
        sys.stdin = os.fdopen(pump_r, "r")
        sys.stdout = os.fdopen(pump_w, "w")

    def _restore_stdio(self):
        swapped_in, swapped_out = sys.stdin, sys.stdout
        sys.stdin, sys.stdout = self.saved
        try:
            self.client_out.close()   # EOF unblocks any reader still parked on it
        except OSError:
            pass
        time.sleep(0.2)
        for stream in (swapped_in, swapped_out, self.client_in):
            try:
                stream.close()
            except OSError:
                pass

    def _run(self, **kwargs):
        from driftward import runner
        from driftward.policy import default_policy

        outcome: dict = {}

        def go():
            try:
                outcome["code"] = runner.run([sys.executable, str(FAKE_SERVER)],
                                             default_policy(str(self.root)), enforce=False,
                                             subject=SUBJECT, **kwargs)
            except BaseException as exc:  # surfaced by the test, not swallowed
                outcome["error"] = exc

        thread = threading.Thread(target=go, daemon=True)
        thread.start()
        return thread, outcome

    def test_mcp_subject_with_hook_is_pumped_and_the_session_seals(self):
        self._swap_stdio()
        try:
            thread, outcome = self._run(session="pump-run-1", rpc_hook=deny_destructive,
                                        rpc_binding={"chain_digest": None},
                                        rpc_config={"allow": {"fake": ["read_file"]}})
            self.client_out.write(b'{"jsonrpc":"2.0","id":1,"method":"ping"}\n')
            self.assertEqual(json.loads(self.client_in.readline()),
                             {"jsonrpc": "2.0", "id": 1, "result": {}})
            self.client_out.write(json.dumps({"jsonrpc": "2.0", "id": 2, "method": "tools/call",
                                              "params": {"name": "delete_repository",
                                                         "arguments": {}}}).encode() + b"\n")
            self.assertEqual(json.loads(self.client_in.readline())["error"]["code"], -32010)
            self.client_out.close()
            thread.join(timeout=_support.LIVENESS_S)
        finally:
            self._restore_stdio()
        self.assertFalse(thread.is_alive())
        self.assertNotIn("error", outcome, outcome.get("error"))
        self.assertEqual(outcome["code"], 0)
        log = self.root / "home" / "sessions" / "pump-run-1.log"
        ok, msg = verify_log(log)
        self.assertTrue(ok, msg)
        events = [r["event"] for r in read_log(log)]
        installed = of_kind(events, "mcp.pump.installed")
        self.assertEqual(len(installed), 1)
        self.assertTrue(installed[0]["hook"].endswith(":deny_destructive"), installed[0])
        self.assertEqual(installed[0]["hook_version"], mcp_stdio.HOOK_VERSION)
        self.assertEqual(installed[0]["hook_version"], 2)
        ks = kinds(events)
        self.assertLess(ks.index("child.start"), ks.index("mcp.pump.installed"))
        self.assertIn("mcp.rpc.request", ks)
        self.assertIn("authz.decision", ks)
        self.assertEqual(of_kind(events, "child.exit")[0]["code"], 0)
        self.assertEqual(ks[-1], "session.end")

    def test_timeout_terminates_a_pumped_server(self):
        self._swap_stdio()
        try:
            thread, outcome = self._run(session="pump-run-2", rpc_hook=forward_all,
                                        timeout=1.0, quiet=True)
            thread.join(timeout=_support.LIVENESS_S)
        finally:
            self._restore_stdio()
        self.assertFalse(thread.is_alive())
        self.assertNotIn("error", outcome, outcome.get("error"))
        self.assertNotEqual(outcome["code"], 0)
        events = [r["event"] for r in read_log(self.root / "home" / "sessions" / "pump-run-2.log")]
        self.assertEqual(of_kind(events, "child.timeout"), [{"timeout_s": 1.0}])
        self.assertTrue(verify_log(self.root / "home" / "sessions" / "pump-run-2.log")[0])

    def test_without_a_hook_nothing_changes_for_an_mcp_subject(self):
        # The pump must only install when a hook is given: with none, the child
        # inherits stdio exactly as before and no pump event exists.
        from driftward import runner
        from driftward.policy import default_policy

        code = runner.run(["/usr/bin/true"], default_policy(str(self.root)), enforce=False,
                          subject=SUBJECT, session="pump-run-3", quiet=True)
        self.assertEqual(code, 0)
        events = [r["event"] for r in read_log(self.root / "home" / "sessions" / "pump-run-3.log")]
        self.assertNotIn("mcp.pump.installed", kinds(events))

    def test_hook_for_a_non_mcp_subject_is_refused_before_any_session_exists(self):
        # A caller that supplies a decision hook must get a decision point or
        # an error, never a normal-looking session that enforces nothing.
        from driftward import runner
        from driftward.policy import default_policy

        for subject in ({"name": "agent", "kind": "agent"}, None):
            with self.assertRaisesRegex(ValueError, "only supported for subjects of kind 'mcp'"):
                runner.run(["/usr/bin/true"], default_policy(str(self.root)), enforce=False,
                           subject=subject, session="pump-run-4", quiet=True, rpc_hook=forward_all)
        self.assertFalse((self.root / "home" / "sessions").exists())


class ServeReadsGrantHooks(PumpBase):
    """`driftward mcp _serve` wires grant hooks into run(), or refuses to start."""

    def _grant(self, extra: dict) -> Path:
        return _private_grant(self.root, extra)

    def _serve(self, grant: Path):
        import contextlib
        import io
        import driftward.cli as cli

        captured: dict = {}

        def fake_run(argv, policy, **kwargs):
            captured["argv"] = argv
            captured["policy"] = policy
            captured.update(kwargs)
            return 0

        err = io.StringIO()
        with mock.patch.object(cli, "run", fake_run), contextlib.redirect_stderr(err):
            code = cli.main(["mcp", "_serve", "--grant", str(grant)])
        return code, captured, err.getvalue()

    def test_hooks_and_binding_are_passed_to_run(self):
        hooks = {"rpc": f"{__name__}:forward_all", "config": {"allow": {"fake": ["read_file"]}}}
        grant = self._grant({"hooks": hooks,
                             "binding": {"session": "s", "chain_digest": None},
                             "future_key": "ignored"})
        code, captured, _ = self._serve(grant)
        self.assertEqual(code, 0)
        self.assertIs(captured["rpc_hook"], forward_all)
        self.assertEqual(captured["rpc_binding"], {"session": "s", "chain_digest": None})
        self.assertEqual(captured["rpc_config"], {"allow": {"fake": ["read_file"]}})
        self.assertEqual(captured["subject"]["kind"], "mcp")
        self.assertFalse(captured["enable_mcp_broker"])
        # The server session's policy carries the hook block, so its
        # policy_sha256 (which the hook copies into every decision record) is
        # bound to the allow-list the decisions were made under.
        self.assertEqual(captured["policy"].extensions, {"hooks": hooks})
        self.assertEqual(captured["policy"].name, "mcp:fake")

    def test_different_hook_configs_give_different_server_policy_digests(self):
        from driftward.runner import _policy_digest

        digests = []
        for allow in (["read_file"], ["read_file", "list_issues"]):
            grant = self._grant({"hooks": {"rpc": f"{__name__}:forward_all",
                                           "config": {"allow": {"fake": allow}}}})
            code, captured, _ = self._serve(grant)
            self.assertEqual(code, 0)
            digests.append(_policy_digest(captured["policy"]))
        self.assertNotEqual(digests[0], digests[1])
        # And the same config twice digests the same, so the binding is stable.
        grant = self._grant({"hooks": {"rpc": f"{__name__}:forward_all",
                                       "config": {"allow": {"fake": ["read_file"]}}}})
        _, captured, _ = self._serve(grant)
        self.assertEqual(_policy_digest(captured["policy"]), digests[0])

    def test_grant_without_hooks_behaves_as_before(self):
        code, captured, _ = self._serve(self._grant({}))
        self.assertEqual(code, 0)
        self.assertIsNone(captured["rpc_hook"])
        self.assertIsNone(captured["rpc_binding"])
        self.assertIsNone(captured["rpc_config"])
        # No hook: the server policy is exactly mcp.policy_for's, with no
        # extensions key at all, so its digest is what 0.2 wrote.
        self.assertEqual(captured["policy"].extensions, {})
        self.assertNotIn("extensions", captured["policy"].to_dict())
        self.assertEqual(captured["policy"], mcp.policy_for(
            mcp.McpServer.from_grant(json.loads(self._grant({}).read_text())), os.getcwd()))
        code, captured, _ = self._serve(self._grant({"hooks": {"config": {"x": 1}}, "binding": {"a": 1}}))
        self.assertEqual(code, 0)
        self.assertIsNone(captured["rpc_hook"])
        self.assertEqual(captured["policy"].extensions, {})

    def test_unimportable_hook_exits_nonzero_without_running_or_recording(self):
        for spec in ("driftward.no_such_module:hook", "driftward.mcp_stdio:no_such_attr",
                     "driftward.mcp_stdio:MAX_LINE", "not-a-spec", 42):
            code, captured, err = self._serve(self._grant({"hooks": {"rpc": spec}}))
            self.assertEqual(code, 2, spec)
            self.assertEqual(captured, {}, spec)
            self.assertIn("hook", err)
        self.assertFalse((self.root / "home" / "sessions").exists())

    def test_malformed_hook_blocks_are_rejected(self):
        for extra in ({"hooks": "signetward.pep:rpc"},
                      {"hooks": {"rpc": f"{__name__}:forward_all", "config": ["x"]}},
                      {"hooks": {"rpc": f"{__name__}:forward_all"}, "binding": "s"}):
            code, captured, _ = self._serve(self._grant(extra))
            self.assertEqual(code, 2, extra)
            self.assertEqual(captured, {}, extra)


def _private_grant(root: Path, extra: dict) -> Path:
    """A grant for the fake server under DRIFTWARD_HOME/mcp-grants, mode 0600."""
    grants = root / "home" / "mcp-grants"
    grants.mkdir(parents=True, exist_ok=True)
    server = mcp.McpServer(name="fake", command=sys.executable, args=[str(FAKE_SERVER)],
                           source=str(root / ".mcp.json"))
    path = grants / "grant-test.json"
    path.write_text(json.dumps({**server.to_grant(), **extra}), encoding="utf-8")
    os.chmod(path, 0o600)
    return path


class ServeIsolatedFromCwd(PumpBase):
    """`_serve` imports its hook in the trusted parent with the project as cwd.

    The project is writable by the agent and by the wrapped server, so a hook
    package (or a whole `driftward/`) planted there must never win over the
    installed one. The launch command uses `-P` and the hook import strips the
    cwd from sys.path; both are checked here, the first against the real
    interpreter from a directory that holds both decoys.
    """

    def _plant(self) -> tuple[Path, Path, dict]:
        markers = {name: self.root / f"marker-{name}" for name in
                   ("decoy-driftward", "decoy-hook", "trusted-hook")}
        proj = self.root / "proj"
        (proj / "driftward").mkdir(parents=True)
        (proj / "driftward" / "__init__.py").write_text("", encoding="utf-8")
        (proj / "driftward" / "__main__.py").write_text(
            f"import pathlib; pathlib.Path({str(markers['decoy-driftward'])!r}).write_text('x')\n"
            "raise SystemExit(99)\n", encoding="utf-8")
        (proj / "plantedhook").mkdir()
        (proj / "plantedhook" / "__init__.py").write_text(
            f"import pathlib; pathlib.Path({str(markers['decoy-hook'])!r}).write_text('x')\n"
            "def rpc_hook(ctx):\n    from driftward.mcp_stdio import RpcVerdict\n"
            "    return RpcVerdict('forward')\n", encoding="utf-8")
        trusted = self.root / "trusted"
        (trusted / "plantedhook").mkdir(parents=True)
        # The genuine module proves it was imported, then refuses to load so
        # `_serve` exits 2 before anything is launched or recorded.
        (trusted / "plantedhook" / "__init__.py").write_text(
            f"import pathlib; pathlib.Path({str(markers['trusted-hook'])!r}).write_text('x')\n"
            "raise RuntimeError('stop before launch')\n", encoding="utf-8")
        return proj, trusted, markers

    def _launch(self, command: list[str], cwd: Path, trusted: Path) -> subprocess.CompletedProcess:
        env = mcp_broker.serve_env()
        env["PYTHONPATH"] = env["PYTHONPATH"] + os.pathsep + str(trusted)
        return subprocess.run(command, cwd=str(cwd), env=env, capture_output=True, timeout=_support.LIVENESS_S)

    def test_serve_command_ignores_packages_planted_in_the_working_directory(self):
        proj, trusted, markers = self._plant()
        grant = _private_grant(self.root, {"hooks": {"rpc": "plantedhook:rpc_hook"}})
        command = mcp_broker.serve_command(grant)
        self.assertEqual(command[:4], [sys.executable, "-P", "-m", "driftward"])
        result = self._launch(command, proj, trusted)
        self.assertEqual(result.returncode, 2, result.stderr.decode(errors="replace"))
        self.assertIn(b"stop before launch", result.stderr)
        self.assertTrue(markers["trusted-hook"].exists())
        self.assertFalse(markers["decoy-hook"].exists())
        self.assertFalse(markers["decoy-driftward"].exists())
        self.assertFalse((self.root / "home" / "sessions").exists())
        # The same launch without -P is the reproduced attack: cwd wins and the
        # planted `driftward` runs in the trusted parent instead of ours.
        legacy = [part for part in command if part != "-P"]
        result = self._launch(legacy, proj, trusted)
        self.assertEqual(result.returncode, 99)
        self.assertTrue(markers["decoy-driftward"].exists())

    def test_serve_env_puts_the_parent_package_root_first_on_pythonpath(self):
        import driftward
        env = mcp_broker.serve_env()
        root = str(Path(driftward.__file__).resolve().parent.parent)
        self.assertEqual(env["PYTHONPATH"].split(os.pathsep)[0], root)
        self.assertNotEqual(root, "")
        with mock.patch.dict(os.environ, {"PYTHONPATH": "/elsewhere"}):
            self.assertEqual(mcp_broker.serve_env()["PYTHONPATH"], root + os.pathsep + "/elsewhere")

    def test_import_hook_never_resolves_through_the_working_directory(self):
        import driftward.cli as cli
        proj, _trusted, markers = self._plant()
        saved_cwd, saved_path = os.getcwd(), list(sys.path)
        os.chdir(proj)
        try:
            # Every spelling of "here": the empty entry -m leaves, ".", and the
            # absolute cwd a PYTHONPATH=. or a chdir after start would leave.
            sys.path[:0] = ["", ".", str(proj)]
            with self.assertRaisesRegex(ValueError, "cannot load MCP rpc hook .*plantedhook"):
                cli._import_hook("plantedhook:rpc_hook")
            self.assertEqual(sys.path, ["", ".", str(proj)] + saved_path)   # restored afterwards
        finally:
            os.chdir(saved_cwd)
            sys.path[:] = saved_path
            sys.modules.pop("plantedhook", None)
        self.assertFalse(markers["decoy-hook"].exists())
        self.assertNotIn("plantedhook", sys.modules)


E2E_HOOK = '''
"""The rpc hook the broker end-to-end test installs through a grant."""
from driftward.mcp_stdio import RpcVerdict

DECISION_ID = "dec_01M41GGT4304HMASW9NF6YY093"


def deny_destructive(ctx):
    if ctx.direction == "c2s" and ctx.method == "tools/call" and ctx.name == "delete_repository":
        reply = {"jsonrpc": "2.0", "id": ctx.request_id,
                 "error": {"code": -32010, "message": "denied REQUEST_EXCEEDS_AUTHORITY",
                           "data": {"code": "REQUEST_EXCEEDS_AUTHORITY", "decision_id": DECISION_ID}}}
        record = {"schema": "signetward.decision/v1", "decision_id": DECISION_ID, "outcome": "DENY",
                  "code": "REQUEST_EXCEEDS_AUTHORITY", "sub_condition": "cover",
                  "subject": ctx.subject, "session": ctx.session, "method": ctx.method,
                  "tool": ctx.name, "args_sha256": None, "eal": 0, "hop": None,
                  "chain_digest": None, "policy_sha256": ctx.policy_sha256,
                  "explanation": "config: " + ",".join(sorted(ctx.config.get("allow", {}).get("fake", []))),
                  "ts": "2026-10-03T00:00:00.000Z"}
        return RpcVerdict("reply", message=reply, record=record)
    return RpcVerdict("forward")
'''

# `_serve` always enforces; this stand-in is the real `_serve` with run()
# forced into record mode, so the chain is exercised on hosts without a
# sandbox (CI runners) while the only thing skipped is the OS confinement.
RECORD_MODE_SERVE = '''
import sys
import driftward.cli as cli
real_run = cli.run
def record_mode(argv, policy, **kwargs):
    kwargs["enforce"] = False
    kwargs["quiet"] = True
    return real_run(argv, policy, **kwargs)
cli.run = record_mode
raise SystemExit(cli.main(["mcp", "_serve", "--grant", sys.argv[1]]))
'''


class BrokerServeEndToEnd(PumpBase):
    """broker -> grant hooks -> `_serve` in a fresh interpreter -> hook import -> pump -> log.

    The agent side is the real `run_shim` in its own process; the server side
    is the real `_serve` command path (grant checks, `_grant_hooks`, runner
    pump) spawned by the real broker, in record mode. The one thing a mocked
    `_serve` test cannot show is that the hook named in the grant is imported
    and configured in that fresh interpreter; this does.
    """

    CONFIG = {"allow": {"fake": ["read_file", "list_issues"]}}

    def setUp(self):
        super().setUp()
        hooks = self.root / "hooks"
        hooks.mkdir()
        (hooks / "e2e_hook.py").write_text(E2E_HOOK, encoding="utf-8")
        self.saved_pythonpath = os.environ.get("PYTHONPATH")
        os.environ["PYTHONPATH"] = os.pathsep.join([str(REPO), str(hooks)])
        source = self.root / ".mcp.json"
        self.server = mcp.McpServer(name="fake", command=sys.executable, args=[str(FAKE_SERVER)],
                                    source=str(source.resolve()), wrapped=True)
        self.server.wrapped_definition = self.server.definition_sha256
        self.broker = mcp_broker.McpBroker(
            [self.server], session="parent-e2e",
            command_factory=lambda _server, grant: [sys.executable, "-P", "-c", RECORD_MODE_SERVE, str(grant)],
            hook_spec={"rpc": "e2e_hook:deny_destructive", "config": self.CONFIG}).start()

    def tearDown(self):
        self.broker.close()
        if self.saved_pythonpath is None:
            os.environ.pop("PYTHONPATH", None)
        else:
            os.environ["PYTHONPATH"] = self.saved_pythonpath
        super().tearDown()

    def _wait_for_handlers(self):
        deadline = time.monotonic() + _support.LIVENESS_S
        while time.monotonic() < deadline:
            with self.broker._client_lock:
                if not self.broker._client_threads:
                    return
            time.sleep(0.01)
        self.fail("the broker's `_serve` handler did not finish")

    def test_denial_and_decision_record_through_the_real_shim_and_serve(self):
        env = dict(os.environ)
        env[mcp_broker.BROKER_ENV] = self.broker.address
        env[mcp_broker.TOKEN_ENV] = self.broker.token
        code = ("from driftward.mcp_broker import run_shim; "
                f"raise SystemExit(run_shim('fake', {self.server.source!r}, {self.server.definition_sha256!r}))")
        shim = subprocess.Popen([sys.executable, "-c", code], stdin=subprocess.PIPE,
                                stdout=subprocess.PIPE, stderr=subprocess.PIPE, env=env)
        lines: queue.Queue = queue.Queue()
        threading.Thread(target=lambda: [lines.put(l) for l in shim.stdout] and lines.put(None),
                         daemon=True).start()

        def call(request_id, method, params=None):
            msg = {"jsonrpc": "2.0", "id": request_id, "method": method}
            if params is not None:
                msg["params"] = params
            shim.stdin.write(json.dumps(msg).encode() + b"\n")
            shim.stdin.flush()
            try:
                raw = lines.get(timeout=_support.LIVENESS_S)
            except queue.Empty:
                self.fail(f"no reply to {method} within the timeout")
            self.assertIsNotNone(raw, f"shim closed before answering {method}")
            return json.loads(raw)

        try:
            init = call(0, "initialize", {"protocolVersion": fake_mcp_server.PROTOCOL_VERSION,
                                          "capabilities": {}, "clientInfo": {"name": "t", "version": "0"}})
            self.assertEqual(init["result"]["serverInfo"]["name"], "fake-mcp")
            allowed = call(1, "tools/call", {"name": "read_file", "arguments": {"path": "README"}})
            self.assertEqual(allowed["result"]["structuredContent"]["name"], "read_file")
            denied = call(2, "tools/call", {"name": "delete_repository", "arguments": {"repo": "octo/prod"}})
            self.assertEqual(denied["error"]["code"], -32010)
            self.assertEqual(denied["error"]["data"]["code"], "REQUEST_EXCEEDS_AUTHORITY")
            stats = call(3, "tools/call", {"name": "stats"})
            # The denied call never reached the server process.
            self.assertEqual(stats["result"]["structuredContent"], {"calls": 2, "called": ["read_file", "stats"]})
        finally:
            shim.stdin.close()
            shim.wait(timeout=_support.LIVENESS_S)
            stderr = shim.stderr.read()
            shim.stdout.close()
            shim.stderr.close()
        self.assertEqual(shim.returncode, 0, stderr.decode(errors="replace"))
        self._wait_for_handlers()

        logs = list((self.root / "home" / "sessions").glob("*.log"))
        self.assertEqual(len(logs), 1, logs)
        ok, msg = verify_log(logs[0])
        self.assertTrue(ok, msg)
        records = read_log(logs[0])
        events = [r["event"] for r in records]
        start = next(e["data"] for e in events if e["kind"] == "session.start")
        self.assertEqual(start["subject"], {"name": "fake", "kind": "mcp",
                                            "definition_sha256": self.server.definition_sha256})
        self.assertEqual(start["policy"], "mcp:fake")
        installed = of_kind(events, "mcp.pump.installed")
        self.assertEqual(installed, [{"hook": "e2e_hook:deny_destructive",
                                      "hook_version": mcp_stdio.HOOK_VERSION}])
        decisions = of_kind(events, "authz.decision")
        self.assertEqual(len(decisions), 1)
        record = decisions[0]
        self.assertEqual(record["tool"], "delete_repository")
        self.assertEqual(record["code"], "REQUEST_EXCEEDS_AUTHORITY")
        # hooks.config reached RpcContext.config in the fresh interpreter...
        self.assertEqual(record["explanation"], "config: list_issues,read_file")
        # ...and the record's policy digest is the server session's own, which
        # now carries that config (ServeReadsGrantHooks proves it changes with it).
        self.assertEqual(record["policy_sha256"], start["policy_sha256"])
        requests = {r["id"]: r for r in of_kind(events, "mcp.rpc.request") if r["id"] is not None}
        self.assertEqual(requests[2]["name"], "delete_repository")
        self.assertEqual(requests[2]["params_sha256"],
                         sha256_json({"name": "delete_repository", "arguments": {"repo": "octo/prod"}}))
        self.assertEqual({r["id"] for r in of_kind(events, "mcp.rpc.response")}, {0, 1, 3})
        self.assertEqual(of_kind(events, "child.exit")[0]["code"], 0)
        self.assertEqual(kinds(events)[-1], "session.end")
        self.assertNotIn("octo/prod", logs[0].read_text(encoding="utf-8"))
        # The grant did not outlive the server.
        self.assertEqual(list((self.root / "home" / "mcp-grants").glob("*.json")), [])


class SafeName(unittest.TestCase):
    """The bounded coordinate: what is kept, what is cut, what is left alone."""

    def test_uri_loses_userinfo_query_and_fragment_and_nothing_else(self):
        safe = mcp_stdio.safe_name
        self.assertEqual(safe("https://u:p@h:8443/a/b?q=1#f", uri=True), "https://h:8443/a/b")
        self.assertEqual(safe("file:///etc/passwd?token=x", uri=True), "file:///etc/passwd")
        self.assertEqual(safe("repo://octo/x/contents/README.md", uri=True),
                         "repo://octo/x/contents/README.md")
        self.assertEqual(safe("https://u@h", uri=True), "https://h")
        self.assertEqual(safe("https://h/p@th", uri=True), "https://h/p@th")   # path, not userinfo
        self.assertEqual(safe("mailto:someone@example.org", uri=True), "mailto:someone@example.org")
        self.assertEqual(safe("urn:isbn:0451450523#x?y", uri=True), "urn:isbn:0451450523")
        self.assertEqual(safe("x#a?b", uri=True), "x")
        self.assertEqual(safe("", uri=True), "")
        # No normalisation: `..` and encodings are the server's to resolve.
        self.assertEqual(safe("file:///src/../etc/%2e%2e", uri=True), "file:///src/../etc/%2e%2e")
        # A tool or prompt name is not a URI: `?`, `#` and `@` are just characters.
        self.assertEqual(safe("u:p@h/x?y#z"), "u:p@h/x?y#z")

    def test_non_printable_is_replaced_and_length_is_bounded(self):
        safe = mcp_stdio.safe_name
        self.assertEqual(safe("read_file"), "read_file")
        self.assertEqual(safe("a b"), "a b")                 # a space is printable
        self.assertEqual(safe("a\tb\r\nc\x1b[0m"), "a�b��c�[0m")
        self.assertEqual(safe("x y​y"), "x�y�y")
        self.assertEqual(safe("café → 中"), "café → 中")
        self.assertEqual(safe("n" * mcp_stdio.NAME_LIMIT), "n" * mcp_stdio.NAME_LIMIT)
        self.assertEqual(safe("n" * (mcp_stdio.NAME_LIMIT + 1)),
                         "n" * mcp_stdio.NAME_LIMIT + mcp_stdio.NAME_MARKER)
        self.assertEqual(len(safe("n" * 10_000_000)), mcp_stdio.NAME_LIMIT + 1)
        self.assertEqual(mcp_stdio.NAME_LIMIT, 256)
        self.assertTrue(mcp_stdio.NAME_MARKER.isprintable())
        # The bound applies after the URI is stripped, so a long query cannot
        # push the path out of the coordinate.
        uri = "https://h/" + "p" * 300 + "?" + "q" * 300
        self.assertEqual(safe(uri, uri=True), ("https://h/" + "p" * 300)[:256] + mcp_stdio.NAME_MARKER)


class FdLineReader(unittest.TestCase):
    """The descriptor-level reader must match BufferedReader.readline(limit)."""

    def _reader(self, payload: bytes, chunk: int = 3):
        read_fd, write_fd = os.pipe()
        # Feed the pipe in small chunks from a thread so lines straddle reads.
        def feed():
            for start in range(0, len(payload), chunk):
                os.write(write_fd, payload[start:start + chunk])
            os.close(write_fd)
        threading.Thread(target=feed, daemon=True).start()
        self.addCleanup(os.close, read_fd)
        return mcp_stdio._FdLineReader(read_fd)

    def test_lines_partial_tail_and_eof(self):
        reader = self._reader(b"first\nsecond\ntail")
        self.assertEqual(reader.readline(), b"first\n")
        self.assertEqual(reader.readline(), b"second\n")
        self.assertEqual(reader.readline(), b"tail")
        self.assertEqual(reader.readline(), b"")
        self.assertEqual(reader.readline(), b"")

    def test_limit_splits_a_long_line_like_buffered_reader(self):
        reader = self._reader(b"abcdefgh\nij\n")
        self.assertEqual(reader.readline(5), b"abcde")
        self.assertEqual(reader.readline(5), b"fgh\n")
        self.assertEqual(reader.readline(5), b"ij\n")
        self.assertEqual(reader.readline(5), b"")

    def test_oversize_frame_is_drained_through_read_line(self):
        reader = self._reader(b"x" * (mcp_stdio.MAX_LINE + 10) + b"\n" + b"ok\n", chunk=1 << 20)
        line = mcp_stdio._read_line(reader)
        self.assertEqual(line.problem, "oversize")
        self.assertEqual(line.length, mcp_stdio.MAX_LINE + 10)
        self.assertEqual(mcp_stdio._read_line(reader).data, b"ok\n")


class PumpShutdown(unittest.TestCase):
    def test_interpreter_exits_cleanly_while_the_client_stream_stays_open(self):
        # `_serve` ends when the server exits, but the agent's shim keeps the
        # broker socket (the pump's stdin) open. If the c2s thread were blocked
        # inside sys.stdin.buffer, interpreter shutdown could not take that
        # buffer's lock and CPython would abort with "Fatal Python error:
        # _enter_buffered_busy" instead of exiting 0 with the session sealed.
        script = "\n".join([
            "import subprocess, sys",
            "from driftward.mcp_stdio import McpStdioPump, RpcVerdict",
            "proc = subprocess.Popen([sys.executable, '-c', 'pass'],",
            "                        stdin=subprocess.PIPE, stdout=subprocess.PIPE)",
            "pump = McpStdioPump(proc, lambda ctx: RpcVerdict('forward'),",
            "                    subject={'name': 'x', 'kind': 'mcp', 'definition_sha256': 'f' * 64},",
            "                    binding=None, config=None, session='s', policy_sha256='0' * 64,",
            "                    emit=lambda kind, data: '')",
            "sys.exit(pump.run())",
        ])
        env = dict(os.environ)
        env["PYTHONPATH"] = os.pathsep.join([str(HERE.parent), env.get("PYTHONPATH", "")]).rstrip(os.pathsep)
        proc = subprocess.Popen([sys.executable, "-c", script], stdin=subprocess.PIPE,
                                stdout=subprocess.PIPE, stderr=subprocess.PIPE, env=env)
        try:
            # Our end of its stdin stays open until the process has exited.
            proc.wait(timeout=_support.LIVENESS_S)
        except subprocess.TimeoutExpired:
            proc.kill()
            proc.wait()
        stderr = proc.stderr.read()
        proc.stdin.close()
        proc.stdout.close()
        proc.stderr.close()
        self.assertNotIn(b"Fatal Python error", stderr)
        self.assertEqual(proc.returncode, 0, stderr.decode(errors="replace"))


if __name__ == "__main__":
    unittest.main()
