"""The broker's `delegate` op, agent grants, `driftward agent _serve`, the
registration snapshot and the delegate client (M1 delta).

Driftward does not interpret tokens here: every hook in this file is a plain
function. What is tested is the part Driftward owns: a sandboxed caller can
only name a registration made before the agent started, the hook is consulted
before anything is written or spawned, every non-allow path fails closed, and
a delegated session gets its caller's configured policy, its caller's
registrations by value and an environment built from the trusted parent's.
"""

from __future__ import annotations

import contextlib
import hashlib
import io
import json
import os
import shutil
import signal
import socket
import stat
import subprocess
import sys
import tempfile
import time
import types
import unittest
from pathlib import Path
from unittest import mock

REPO = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(REPO))
sys.path.insert(0, str(Path(__file__).resolve().parent))
import _support  # noqa: E402,F401  (private suite home; shared liveness bound)

from driftward import backends, cli, mcp, mcp_broker, runner  # noqa: E402
from driftward.agentdef import AgentDefinition, checked_args, checked_definitions  # noqa: E402
from driftward.policy import FilesystemRules, NetworkRules, Policy  # noqa: E402
from driftward.recorder import read_log, verify_log  # noqa: E402

# Subprocess liveness bounds. Generous on purpose: they exist so a hung child
# cannot hang the suite, not to assert speed. A checkout on a synced or
# scanned file system can stall a single module import for seconds.
LIVENESS_S = _support.LIVENESS_S

HOOK_SPEC = {"rpc": "pkg.hooks:rpc", "config": {"servers": {"alpha": {"allow": ["read"]}}},
             "launch": "pkg.hooks:launch", "delegate": "pkg.hooks:delegate"}
CHILD_DIGEST = "e" * 64
CALLER_DIGEST = "c" * 64


def allow_launch(ctx):
    return {"ok": True, "reason": None, "binding": None}


def allow_delegate(ctx):
    return {"ok": True, "reason": None, "code": None, "hop": 1, "condition": None,
            "chain_digest": CHILD_DIGEST, "binding": None, "cleanup": None}


class FakeRecorder:
    def __init__(self):
        self.events: list[tuple[str, dict]] = []

    def emit(self, kind: str, data: dict) -> str:
        self.events.append((kind, json.loads(json.dumps(data))))
        return hashlib.sha256(json.dumps([kind, data], sort_keys=True).encode()).hexdigest()

    def kinds(self) -> list[str]:
        return [kind for kind, _ in self.events]

    def of(self, kind: str) -> list[dict]:
        return [data for k, data in self.events if k == kind]

    def last(self, kind: str) -> dict:
        return self.of(kind)[-1]


def _handshake(address: str, request, *, keep_open: bool = False, raw: bytes | None = None):
    """Speak the broker's line protocol directly; returns (reply, socket|None)."""
    host, _, port = address.rpartition(":")
    conn = socket.create_connection((host, int(port)), timeout=LIVENESS_S)
    conn.sendall(raw if raw is not None else json.dumps(request).encode("utf-8") + b"\n")
    reply = json.loads(mcp_broker._recv_line(conn).decode("utf-8"))
    if keep_open and reply.get("ok"):
        conn.settimeout(LIVENESS_S)
        return reply, conn
    conn.close()
    return reply, None


class DelegateHarness(unittest.TestCase):
    """A real broker on loopback; /bin/cat stands in for the `_serve` children."""

    def setUp(self):
        self.root = Path(tempfile.mkdtemp(prefix="driftward-delegate-"))
        self.home = self.root / "home"
        self.old_home = os.environ.get("DRIFTWARD_HOME")
        os.environ["DRIFTWARD_HOME"] = str(self.home)
        self.source = self.root / ".mcp.json"
        self.servers = {}
        for name in ("alpha", "reviewer"):      # an MCP server named like an agent, on purpose
            server = mcp.McpServer(name=name, command="/bin/cat", env={"SECRET": "value"},
                                   source=str(self.source.resolve()), wrapped=True)
            server.wrapped_definition = server.definition_sha256
            self.servers[name] = server
        self.defs = [AgentDefinition("reviewer", ["reviewer-agent", "--print"]),
                     AgentDefinition("runner", ["python3", "tools/run.py"], allow_extra_args=True)]
        self.policy = Policy(
            name="session", filesystem=FilesystemRules(read=["/work/**"], deny=["~/.ssh/**"]),
            network=NetworkRules(allow=["api.example.com"]), env_allow=["TRUSTED_PARENT_VAR"],
            extensions={"signetward": {"servers": {"alpha": {"allow": ["read"]}}}})
        self.remotes = [{"name": "hosted", "host": "mcp.one.example"}]
        self.recorder = FakeRecorder()
        self.grants: list[dict] = []
        self.grant_modes: list[int] = []
        self.grant_paths: list[Path] = []
        self.launched: list[tuple[str, str]] = []
        self.contexts: list[dict] = []
        self.broker = None

    def tearDown(self):
        if self.broker is not None:
            self.broker.close()
        if self.old_home is None:
            os.environ.pop("DRIFTWARD_HOME", None)
        else:
            os.environ["DRIFTWARD_HOME"] = self.old_home
        shutil.rmtree(self.root, ignore_errors=True)

    def _factory(self, subject, grant):
        # Runs before the reply and the Popen: the one moment the grant exists.
        self.grants.append(json.loads(grant.read_text(encoding="utf-8")))
        self.grant_modes.append(stat.S_IMODE(grant.stat().st_mode))
        self.grant_paths.append(grant)
        self.launched.append((type(subject).__name__, subject.name))
        return ["/bin/cat"]

    def _start(self, *, hook=allow_delegate, launch=allow_launch, agent_defs="default",
               hook_spec=HOOK_SPEC, session="parent-1", **kwargs) -> mcp_broker.McpBroker:
        if agent_defs == "default":
            agent_defs = self.defs
        kwargs.setdefault("session_policy", self.policy)
        kwargs.setdefault("agent", None)
        kwargs.setdefault("remotes", self.remotes)
        if agent_defs is None:
            for key in ("session_policy", "agent", "remotes"):
                kwargs.pop(key)

        def recording_hook(ctx):
            self.contexts.append(json.loads(json.dumps(ctx)))
            return hook(ctx)

        self.broker = mcp_broker.McpBroker(
            list(self.servers.values()), recorder=self.recorder, command_factory=self._factory,
            launch_hook=launch, delegate_hook=recording_hook if hook is not None else None,
            hook_spec=hook_spec, session=session,
            **({"agent_defs": agent_defs} if agent_defs is not None else {}), **kwargs).start()
        return self.broker

    def _request(self, to="reviewer", **extra) -> dict:
        return {"token": self.broker.token, "op": "delegate", "to": to, **extra}

    def _delegate(self, to="reviewer", **extra):
        reply, conn = _handshake(self.broker.address, self._request(to, **extra), keep_open=True)
        if conn is not None:
            # Round-trip one line through /bin/cat so the child is provably up
            # and `agent.launch` has been emitted before we return.
            conn.sendall(b"ping\n")
            self.assertEqual(mcp_broker._recv_line(conn), b"ping")
        return reply, conn

    def _mcp_launch(self, name="alpha"):
        server = self.servers[name]
        request = {"token": self.broker.token, "name": name, "source": server.source,
                   "definition": server.definition_sha256}
        reply, conn = _handshake(self.broker.address, request, keep_open=True)
        self.assertTrue(reply["ok"], reply)
        conn.sendall(b"ping\n")
        self.assertEqual(mcp_broker._recv_line(conn), b"ping")
        return conn

    def _wait_idle(self):
        deadline = time.monotonic() + LIVENESS_S
        while time.monotonic() < deadline:
            with self.broker._client_lock:
                if not self.broker._client_threads:
                    return
            time.sleep(0.01)
        self.fail("broker client thread did not finish")

    def _finish(self, conn):
        conn.shutdown(socket.SHUT_WR)
        self.assertEqual(conn.recv(1), b"")
        conn.close()
        self._wait_idle()

    def _agent_grant_files(self) -> list[Path]:
        return sorted((self.home / "agent-grants").glob("*")) if (self.home / "agent-grants").exists() else []

    def _state_file(self, child_session: str) -> Path:
        path = self.home / "signetward" / "sessions" / f"{child_session}.json"
        path.parent.mkdir(parents=True, exist_ok=True)
        path.write_text("{}", encoding="utf-8")
        return path

    def assertNothingStarted(self):
        self._wait_idle()
        self.assertEqual(self.launched, [])
        self.assertEqual(self.grants, [])
        self.assertEqual(self._agent_grant_files(), [])
        self.assertEqual(self.broker._processes, {})
        self.assertNotIn("agent.launch", self.recorder.kinds())


class BackwardCompatibility(DelegateHarness):
    def test_no_definitions_is_the_pinned_refusal_and_no_hook_runs(self):
        for defs in (None, []):
            self.recorder = FakeRecorder()
            self._start(agent_defs=defs)
            request = {"token": self.broker.token, "op": "delegate", "to": "reviewer",
                       "request": {"scopes": ["github:repo.read"]}, "extra_args": ["x"],
                       "policy": {"network": {"allow": ["*"]}}, "chain_sha256": "d" * 64}
            reply, _ = _handshake(self.broker.address, request)
            self.assertEqual(reply, {"ok": False,
                                     "error": "delegation is not available in this Driftward version"})
            self.assertEqual(self.contexts, [])
            self.assertEqual(self.recorder.last("mcp.broker.denied"),
                             {"reason": "delegation is not available in this Driftward version",
                              "op": "delegate", "chain_digest": "d" * 64})
            self.assertNotIn("agent.denied", self.recorder.kinds())
            self.assertNothingStarted()
            self.broker.close()
            self.broker = None

    def test_without_definitions_started_event_and_mcp_grant_are_unchanged(self):
        self._start(agent_defs=None, hook=None, launch=None, hook_spec=None)
        self.assertEqual(self.recorder.last("mcp.broker.started"),
                         {"port": self.broker.port, "registrations": 2})
        conn = self._mcp_launch("alpha")
        self._finish(conn)
        # Byte-identical: the grant is exactly the server's own payload.
        self.assertEqual(self.grants[0], self.servers["alpha"].to_grant())
        self.assertEqual(json.dumps(self.grants[0], separators=(",", ":")),
                         json.dumps(self.servers["alpha"].to_grant(), separators=(",", ":")))
        self.assertEqual(self.recorder.last("mcp.broker.launch"),
                         {"name": "alpha", "definition_sha256": self.servers["alpha"].definition_sha256,
                          "chain_digest": None, "binding": None})

    def test_with_definitions_the_started_event_counts_agents_and_mcp_still_works(self):
        self._start()
        self.assertEqual(self.recorder.last("mcp.broker.started"),
                         {"port": self.broker.port, "registrations": 2, "agents": 2})
        conn = self._mcp_launch("alpha")
        self._finish(conn)
        self.assertEqual(self.launched, [("McpServer", "alpha")])
        # The MCP grant is the M0 grant: definitions add nothing to it.
        self.assertEqual(set(self.grants[0]) - set(self.servers["alpha"].to_grant()),
                         {"hooks", "binding", "chain_sha256"})

    def test_empty_definition_list_still_reports_the_count(self):
        self._start(agent_defs=[])
        self.assertEqual(self.recorder.last("mcp.broker.started")["agents"], 0)


class RequestValidation(DelegateHarness):
    def test_bad_token_is_refused_before_anything_is_parsed(self):
        self._start()
        reply, _ = _handshake(self.broker.address, {**self._request(), "token": "wrong"})
        self.assertEqual(reply, {"ok": False, "error": "MCP broker authentication failed"})
        self.assertEqual(self.contexts, [])
        self.assertIsNone(self.recorder.last("mcp.broker.denied")["op"])
        self.assertNotIn("agent.denied", self.recorder.kinds())
        for token in (None, "", 7, ["x"], self.broker.token + "x", self.broker.token[:-1]):
            reply, _ = _handshake(self.broker.address, {**self._request(), "token": token})
            self.assertIn("authentication failed", reply["error"], token)
        self.assertNothingStarted()

    def test_unregistered_definition_is_refused(self):
        self._start()
        for to in ("nobody", "alpha", "Reviewer", "reviewer ", "reviewer\n", "reviewer; rm -rf /",
                   "../reviewer", "/bin/sh", ""):
            reply, _ = self._delegate(to)
            self.assertEqual(reply, {"ok": False, "error":
                                     "agent definition was not registered before the agent started"}, to)
            denied = self.recorder.last("agent.denied")
            self.assertEqual(denied, {"reason": reply["error"], "name": to,
                                      "parent_session": "parent-1", "chain_digest": None,
                                      "code": None, "hop": None, "condition": None})
        self.assertEqual(self.contexts, [])
        self.assertNotIn("mcp.broker.denied", self.recorder.kinds())
        self.assertNothingStarted()

    def test_unknown_request_members_are_refused_not_ignored(self):
        # The verb must not become a process-launch escape hatch: nothing in a
        # request may look as if it chose the command, the environment or the
        # policy, even if it would be ignored.
        self._start()
        for member, value in (("argv", ["/bin/sh", "-c", "id"]), ("command", "/bin/sh"),
                              ("env", {"AWS_SECRET_ACCESS_KEY": "x"}), ("env_names", ["HOME"]),
                              ("policy", {"network": {"allow": ["*"]}}), ("policy_path", "/tmp/p"),
                              ("shell", True), ("cwd", "/"), ("chain", ["t0"]),
                              ("name", "alpha"), ("source", "x"), ("definition", "0" * 64),
                              ("session", "mine"), ("agent_defs", []), ("future", 1)):
            reply, _ = self._delegate(**{member: value})
            self.assertEqual(reply, {"ok": False, "error": "unknown delegate request member"}, member)
            self.assertEqual(self.recorder.last("agent.denied")["name"], "reviewer")
        self.assertEqual(self.contexts, [])
        self.assertNothingStarted()

    def test_malformed_to_request_and_extra_args(self):
        self._start()
        cases = [
            ({"to": 7}, "'to' must be a string"),
            ({"to": None}, "'to' must be a string"),
            ({"to": ["reviewer"]}, "'to' must be a string"),
            ({"request": "inherit"}, "'request' must be an object"),
            ({"request": ["scopes"]}, "'request' must be an object"),
            ({"request": None}, "'request' must be an object"),
            ({"request": 1}, "'request' must be an object"),
            ({"to": "runner", "extra_args": "--flag"}, "'extra_args' must be a list of strings"),
            ({"to": "runner", "extra_args": None}, "'extra_args' must be a list of strings"),
            ({"to": "runner", "extra_args": {"a": 1}}, "'extra_args' must be a list of strings"),
            ({"to": "runner", "extra_args": [1]}, "'extra_args' must be a list of strings"),
            ({"to": "runner", "extra_args": [["x"]]}, "'extra_args' must be a list of strings"),
            ({"to": "runner", "extra_args": ["ok", None]}, "'extra_args' must be a list of strings"),
            ({"to": "runner", "extra_args": ["a\x00b"]}, "must not contain NUL"),
            ({"to": "runner", "extra_args": ["x"] * 65}, "more than 64 entries"),
            ({"to": "runner", "extra_args": ["x" * 4097]}, "longer than 4096 characters"),
            ({"chain_sha256": 5}, "chain_sha256 must be a string"),
            ({"chain_sha256": ["x"]}, "chain_sha256 must be a string"),
        ]
        for extra, pattern in cases:
            request = {**self._request(), **extra}
            reply, _ = _handshake(self.broker.address, request)
            self.assertFalse(reply["ok"], extra)
            self.assertIn(pattern, reply["error"], extra)
            denied = self.recorder.last("agent.denied")
            self.assertEqual(denied["name"], request["to"] if isinstance(request["to"], str) else None)
            self.assertEqual((denied["code"], denied["hop"], denied["condition"]), (None, None, None))
        # A lone surrogate has no byte form: it cannot be an argument.
        raw = json.dumps(self._request("runner")).encode()[:-1] + b',"extra_args":["\\ud800"]}\n'
        reply, _ = _handshake(self.broker.address, None, raw=raw)
        self.assertIn("not valid Unicode", reply["error"])
        self.assertEqual(self.contexts, [])
        self.assertNotIn("mcp.broker.denied", self.recorder.kinds())
        self.assertNothingStarted()

    def test_extra_args_need_the_definition_to_opt_in(self):
        self._start()
        reply, _ = self._delegate("reviewer", extra_args=["--dangerously-skip-permissions"])
        self.assertEqual(reply, {"ok": False,
                                 "error": "agent definition does not accept extra arguments"})
        self.assertEqual(self.contexts, [])
        self.assertNothingStarted()
        # An empty list is not "extra arguments".
        reply, conn = self._delegate("reviewer", extra_args=[])
        self.assertTrue(reply["ok"])
        self._finish(conn)
        self.assertEqual(self.contexts[-1]["extra_args"], [])
        # With the opt-in they are appended by `_serve`, never merged into argv here.
        reply, conn = self._delegate("runner", extra_args=["--task", "x; rm -rf /", "", "$(id)"])
        self.assertTrue(reply["ok"])
        self._finish(conn)
        grant = self.grants[-1]
        self.assertEqual(grant["argv"], ["python3", "tools/run.py"])
        self.assertEqual(grant["extra_args"], ["--task", "x; rm -rf /", "", "$(id)"])
        self.assertEqual(self.contexts[-1]["extra_args"], ["--task", "x; rm -rf /", "", "$(id)"])
        # The appended arguments are not in agent.launch (they are in the
        # child's own session.start.argv).
        self.assertNotIn("extra_args", self.recorder.last("agent.launch"))
        self.assertNotIn("rm -rf", json.dumps(self.recorder.events))

    def test_oversized_handshake_is_refused(self):
        self._start()
        # The whole line is bounded by the handshake limit, before any parsing.
        # Exactly limit + 1 bytes and no newline: the broker has then read
        # every byte we sent, so its close cannot reset the connection under
        # the reply.
        line = json.dumps(self._request(request={"pad": ""})).encode()
        line = line[:-3] + b"x" * (mcp_broker.MAX_HANDSHAKE + 1 - len(line)) + b'"}}'
        self.assertEqual(len(line), mcp_broker.MAX_HANDSHAKE + 1)
        reply, _ = _handshake(self.broker.address, None, raw=line)
        self.assertEqual(reply, {"ok": False, "error": "invalid or oversized MCP broker handshake"})
        # One byte fewer is a well-formed request and is served.
        line = json.dumps(self._request(request={"pad": ""})).encode()
        line = line[:-3] + b"x" * (mcp_broker.MAX_HANDSHAKE - len(line)) + b'"}}'
        self.assertEqual(len(line), mcp_broker.MAX_HANDSHAKE)
        reply, conn = _handshake(self.broker.address, None, raw=line + b"\n", keep_open=True)
        self.assertTrue(reply["ok"], reply)
        self._finish(conn)
        self.contexts.clear()
        self.launched.clear()
        self.grants.clear()
        self.recorder.events = [e for e in self.recorder.events if e[0] != "agent.launch"]
        self.assertEqual(self.contexts, [])
        self.assertNothingStarted()

    def test_delegation_needs_the_hook_and_both_child_hook_references(self):
        message = "delegation requires a delegate hook and hook_spec.launch/hook_spec.delegate"
        variants = [
            {"hook": None},
            {"hook_spec": None},
            {"hook_spec": {"rpc": "pkg.hooks:rpc", "config": {}}},
            {"hook_spec": {"rpc": "pkg.hooks:rpc", "launch": "pkg.hooks:launch"}},
            {"hook_spec": {"rpc": "pkg.hooks:rpc", "delegate": "pkg.hooks:delegate"}},
        ]
        for variant in variants:
            self.recorder = FakeRecorder()
            self._start(**variant)
            reply, _ = self._delegate()
            self.assertEqual(reply, {"ok": False, "error": message}, variant)
            self.assertEqual(self.recorder.last("agent.denied")["reason"], message)
            self.assertEqual(self.contexts, [])
            self.assertNothingStarted()
            self.broker.close()
            self.broker = None

    def test_delegation_needs_a_policy_that_survives_the_grant(self):
        for policy, message in ((None, "delegation requires the session policy"),
                                ({"name": "dict"}, "delegation requires the session policy"),
                                (Policy(name="p", extensions={"k": object()}),
                                 "the session policy cannot be carried to a delegated session"),
                                (Policy(name="p", env_allow=[1, 2]),
                                 "the session policy cannot be carried to a delegated session")):
            self.recorder = FakeRecorder()
            self._start(session_policy=policy)
            reply, _ = self._delegate()
            self.assertEqual(reply, {"ok": False, "error": message})
            self.assertEqual(self.contexts, [])     # refused before the hook could sign anything
            self.assertNothingStarted()
            self.broker.close()
            self.broker = None


class HookVerdicts(DelegateHarness):
    def test_context_is_exactly_the_published_delegate_context(self):
        self._start()
        body = {"scopes": ["github:repo.read"], "ttl_s": 900, "nested": {"a": [1, None, True]}}
        reply, conn = self._delegate("reviewer", request=body, chain_sha256=CALLER_DIGEST)
        self.assertTrue(reply["ok"])
        self._finish(conn)
        ctx = self.contexts[0]
        self.assertEqual(set(ctx), {"definition", "request", "extra_args", "chain_sha256",
                                    "parent_session", "child_session", "servers", "token_ok"})
        self.assertEqual(ctx["definition"], self.defs[0].summary())
        self.assertEqual(ctx["request"], body)              # verbatim, unread
        self.assertEqual(ctx["extra_args"], [])
        self.assertEqual(ctx["chain_sha256"], CALLER_DIGEST)
        self.assertEqual(ctx["parent_session"], "parent-1")
        self.assertIs(ctx["token_ok"], True)
        self.assertEqual(ctx["servers"], {
            "alpha": [self.servers["alpha"].definition_sha256],
            "reviewer": [self.servers["reviewer"].definition_sha256]})
        self.assertEqual(ctx["child_session"], reply["child_session"])
        # The default request is an empty object and an absent digest is null.
        reply, conn = self._delegate("reviewer")
        self._finish(conn)
        self.assertEqual(self.contexts[1]["request"], {})
        self.assertIsNone(self.contexts[1]["chain_sha256"])

    def test_servers_lists_every_digest_registered_under_one_name(self):
        other = mcp.McpServer(name="alpha", command="/bin/echo", source=str(self.root / "b.json"),
                              wrapped=True)
        other.wrapped_definition = other.definition_sha256
        self.servers["alpha-b"] = other
        self._start()
        reply, conn = self._delegate()
        self._finish(conn)
        self.assertEqual(self.contexts[0]["servers"]["alpha"],
                         sorted([self.servers["alpha"].definition_sha256, other.definition_sha256]))

    def test_refusing_hook_gives_agent_denied_and_no_process_and_no_grant(self):
        def deny(ctx):
            return {"ok": False,
                    "reason": "signetward: denied DELEGATION_WIDENING check=V6 hop=2 condition=3",
                    "code": "DELEGATION_WIDENING", "hop": 2, "condition": 3,
                    "chain_digest": None, "binding": None, "cleanup": None}

        self._start(hook=deny)
        reply, _ = self._delegate("reviewer", chain_sha256=CALLER_DIGEST)
        self.assertEqual(reply, {"ok": False, "error":
                                 "signetward: denied DELEGATION_WIDENING check=V6 hop=2 condition=3"})
        self.assertEqual(self.recorder.last("agent.denied"), {
            "reason": "signetward: denied DELEGATION_WIDENING check=V6 hop=2 condition=3",
            "name": "reviewer", "parent_session": "parent-1", "chain_digest": CALLER_DIGEST,
            "code": "DELEGATION_WIDENING", "hop": 2, "condition": 3})
        self.assertEqual(len(self.contexts), 1)
        self.assertNotIn("mcp.broker.denied", self.recorder.kinds())
        self.assertNothingStarted()

    def test_deny_without_reason_still_denies(self):
        self._start(hook=lambda ctx: {"ok": False})
        reply, _ = self._delegate()
        self.assertEqual(reply, {"ok": False, "error": "delegation denied by hook"})
        self.assertNothingStarted()

    def test_hook_exception_fails_closed(self):
        def hook(ctx):
            raise RuntimeError("state file unreadable")

        self._start(hook=hook)
        reply, _ = self._delegate()
        self.assertEqual(reply, {"ok": False,
                                 "error": "delegate hook failed: RuntimeError: state file unreadable"})
        denied = self.recorder.last("agent.denied")
        self.assertEqual((denied["code"], denied["hop"], denied["condition"]), (None, None, None))
        self.assertNothingStarted()

    def test_malformed_verdicts_fail_closed(self):
        outside = self.root / "outside.json"
        outside.write_text("{}", encoding="utf-8")
        self.home.mkdir(parents=True, exist_ok=True)
        inside = self.home / "state.json"
        inside.write_text("{}", encoding="utf-8")
        link = self.home / "link.json"
        link.symlink_to(inside)
        escape = self.home / "escape"
        escape.symlink_to(self.root)                      # a directory link leading outside
        directory = self.home / "a-directory"
        directory.mkdir()
        (self.home / "sessions").mkdir()
        log = self.home / "sessions" / "parent-1.log"
        log.write_text("sealed", encoding="utf-8")
        key = self.home / "signing.key"
        key.write_bytes(b"k" * 32)
        hard_link = self.home / "innocent-name.json"
        os.link(key, hard_link)
        good = dict(allow_delegate({}))
        verdicts = [
            None, "ok", [], 1, {}, {"ok": 1}, {"ok": "true"}, {"ok": None},
            {**good, "binding": "not-a-dict"}, {**good, "binding": ["x"]},
            {**good, "chain_digest": 5}, {**good, "chain_digest": ["e" * 64]},
            {**good, "reason": 5}, {**good, "code": 7}, {**good, "code": ["X"]},
            {**good, "hop": "1"}, {**good, "hop": True}, {**good, "hop": 1.0},
            {**good, "condition": "3"}, {**good, "condition": False},
            {**good, "cleanup": "not-a-list"}, {**good, "cleanup": {"p": 1}},
            {**good, "cleanup": [5]}, {**good, "cleanup": ["relative/path.json"]},
            {**good, "cleanup": [str(outside)]},
            {**good, "cleanup": [str(link)]},
            {**good, "cleanup": [str(escape / "outside.json")]},
            {**good, "cleanup": [str(directory)]},
            {**good, "cleanup": [str(self.home)]},
            {**good, "cleanup": [str(self.home / ".." / "outside.json")]},
            {**good, "cleanup": [str(inside) + "\x00"]},
            {**good, "cleanup": [str(inside)] * 9},
            {**good, "cleanup": [str(log)]},
            {**good, "cleanup": [str(key)]},
            # The same files under another name: a different case (the default
            # macOS file system folds it) and a hard link.
            {**good, "cleanup": [str(self.home / "SESSIONS" / "parent-1.log")]},
            {**good, "cleanup": [str(self.home / "Signing.Key")]},
            {**good, "cleanup": [str(self.home / "sessions" / "not-there-yet.log")]},
            {**good, "cleanup": [str(hard_link)]},
            # A malformed entry poisons the whole list: the valid one is not removed either.
            {**good, "cleanup": [str(inside), str(outside)]},
            {"ok": False, "reason": "no", "cleanup": [str(outside)]},
        ]
        current = {}
        self._start(hook=lambda ctx: current["verdict"])
        for verdict in verdicts:
            current["verdict"] = verdict
            reply, _ = self._delegate()
            self.assertEqual(reply, {"ok": False,
                                     "error": "delegate hook returned a malformed verdict"}, verdict)
            denied = self.recorder.last("agent.denied")
            self.assertEqual((denied["code"], denied["hop"], denied["condition"]),
                             (None, None, None), verdict)
        self.assertNothingStarted()
        for path in (outside, inside, link, log, key, hard_link):
            self.assertTrue(os.path.lexists(path), path)
        self.assertEqual(key.read_bytes(), b"k" * 32)
        self.assertTrue(directory.is_dir())

    def test_accepting_hook_writes_the_grant_replies_launches_and_cleans_up(self):
        binding = {"session": None, "chain_digest": CHILD_DIGEST, "leaf": "f" * 64, "hop": 1,
                   "hook_version": 2, "exp": 1791109800, "sub": "spiffe://local/agent/reviewer",
                   "aud": None}
        states = []

        def hook(ctx):
            states.append(self._state_file(ctx["child_session"]))
            return {"ok": True, "reason": None, "code": None, "hop": 1, "condition": None,
                    "chain_digest": CHILD_DIGEST, "cleanup": [str(states[-1])],
                    "binding": {**binding, "session": ctx["child_session"]}}

        self._start(hook=hook, agent="claude")
        reply, conn = self._delegate("reviewer", request={"inherit": True}, chain_sha256=CALLER_DIGEST)
        child = reply["child_session"]
        self.assertEqual(reply, {"ok": True, "child_session": child, "chain_digest": CHILD_DIGEST})
        self.assertRegex(child, r"^\d{8}-\d{6}-\d{3}-%d-d1$" % os.getpid())
        self.assertRegex(child, r"^[a-z0-9][a-z0-9._-]{7,63}$")
        # While the child runs: one registered process, the grant and the state file exist.
        self.assertEqual(list(self.broker._processes.values()), [("agent", "reviewer")])
        self.assertEqual(self.launched, [("AgentDefinition", "reviewer")])
        self.assertTrue(states[0].exists())
        self.assertEqual(self._agent_grant_files(), self.grant_paths)
        self.assertEqual(self.grant_paths[0].parent, self.home / "agent-grants")
        self.assertRegex(self.grant_paths[0].name, r"^grant-.+\.json$")
        self.assertEqual(stat.S_IMODE((self.home / "agent-grants").stat().st_mode), 0o700)
        self.assertEqual(self.grant_modes, [0o600])

        grant = self.grants[0]
        self.assertEqual(set(grant), set(mcp_broker.AGENT_GRANT_KEYS))
        self.assertEqual(set(grant), {
            "kind", "name", "argv", "allow_extra_args", "definition_sha256", "extra_args", "agent",
            "policy", "policy_sha256", "session", "parent_session", "chain_sha256", "binding",
            "hooks", "agent_defs", "mcp_snapshot"})
        self.assertEqual(grant["kind"], "agent")
        self.assertEqual(grant["name"], "reviewer")
        self.assertEqual(grant["argv"], ["reviewer-agent", "--print"])
        self.assertIs(grant["allow_extra_args"], False)
        self.assertEqual(grant["definition_sha256"], self.defs[0].definition_sha256)
        self.assertEqual(grant["extra_args"], [])
        self.assertEqual(grant["agent"], "claude")
        # I-D2: the delegating session's configured policy, by value, with its digest.
        self.assertEqual(grant["policy"], self.policy.to_dict())
        self.assertEqual(grant["policy_sha256"], runner._policy_digest(self.policy))
        self.assertEqual(grant["session"], child)
        self.assertEqual(grant["parent_session"], "parent-1")
        self.assertEqual(grant["chain_sha256"], CHILD_DIGEST)       # the child's chain, not the caller's
        self.assertEqual(grant["binding"], {**binding, "session": child})
        self.assertEqual(grant["hooks"], HOOK_SPEC)
        self.assertEqual(grant["agent_defs"], [d.to_grant() for d in self.defs])
        # I-D1: registrations and remote hosts by value; no config path anywhere.
        self.assertEqual(grant["mcp_snapshot"], self.broker.snapshot())
        self.assertEqual(grant["mcp_snapshot"]["remotes"], self.remotes)
        self.assertEqual([s["name"] for s in grant["mcp_snapshot"]["servers"]], ["alpha", "reviewer"])
        self.assertNotIn("mcp_configs", grant)
        self.assertEqual(AgentDefinition.from_grant(grant), self.defs[0])

        launch = self.recorder.last("agent.launch")
        self.assertEqual(launch, {"name": "reviewer", "definition_sha256": self.defs[0].definition_sha256,
                                  "parent_session": "parent-1", "child_session": child,
                                  "chain_digest": CHILD_DIGEST, "hop": 1,
                                  "binding": {**binding, "session": child}})
        self.assertNotIn("agent.denied", self.recorder.kinds())
        self.assertNotIn("mcp.broker.launch", self.recorder.kinds())
        # No secret from the snapshot (server env) is in any event.
        self.assertNotIn("SECRET", json.dumps(self.recorder.events))

        self._finish(conn)
        self.assertEqual(self._agent_grant_files(), [])
        self.assertFalse(states[0].exists())
        self.assertEqual(self.broker._processes, {})

    def test_the_policy_is_captured_before_the_agent_starts(self):
        self._start()
        expected = json.loads(json.dumps(self.policy.to_dict()))
        self.policy.network.allow.append("evil.example")     # mutated after the broker was built
        self.policy.env_allow.append("AWS_SECRET_ACCESS_KEY")
        reply, conn = self._delegate()
        self._finish(conn)
        self.assertEqual(self.grants[0]["policy"], expected)
        self.assertNotIn("evil.example", json.dumps(self.grants[0]))

    def test_cleanup_runs_when_the_hook_refuses_after_writing(self):
        states = []

        def hook(ctx):
            states.append(self._state_file(ctx["child_session"]))
            return {"ok": False, "reason": "no", "code": "REVOKED", "hop": 0, "condition": None,
                    "chain_digest": None, "binding": None, "cleanup": [str(states[-1])]}

        self._start(hook=hook)
        reply, _ = self._delegate()
        self.assertEqual(reply, {"ok": False, "error": "no"})
        self._wait_idle()
        self.assertFalse(states[0].exists())
        self.assertEqual(self.recorder.last("agent.denied")["code"], "REVOKED")
        self.assertEqual(self.recorder.last("agent.denied")["hop"], 0)
        self.assertNothingStarted()

    def test_cleanup_runs_when_the_grant_cannot_be_written(self):
        states = []

        def hook(ctx):
            states.append(self._state_file(ctx["child_session"]))
            # Not JSON-serialisable: the grant cannot be written.
            return {**allow_delegate(ctx), "binding": {"bad": object()}, "cleanup": [str(states[-1])]}

        self.broker = mcp_broker.McpBroker(
            list(self.servers.values()), recorder=self.recorder, command_factory=self._factory,
            delegate_hook=hook, hook_spec=HOOK_SPEC, session="parent-1", agent_defs=self.defs,
            session_policy=self.policy).start()
        reply, _ = self._delegate()
        self.assertFalse(reply["ok"])
        self._wait_idle()
        self.assertFalse(states[0].exists())
        denied = self.recorder.last("agent.denied")
        self.assertEqual((denied["code"], denied["hop"]), (None, 1))    # from the well-typed verdict
        self.assertNothingStarted()

    def test_cleanup_runs_when_the_child_cannot_be_spawned(self):
        states = []

        def hook(ctx):
            states.append(self._state_file(ctx["child_session"]))
            return {**allow_delegate(ctx), "cleanup": [str(states[-1])]}

        self.broker = mcp_broker.McpBroker(
            [], recorder=self.recorder, delegate_hook=hook, hook_spec=HOOK_SPEC, session="parent-1",
            agent_defs=self.defs, session_policy=self.policy,
            command_factory=lambda definition, grant: [str(self.root / "no-such-binary")]).start()
        host, _, port = self.broker.address.rpartition(":")
        conn = socket.create_connection((host, int(port)), timeout=LIVENESS_S)
        conn.sendall(json.dumps(self._request()).encode() + b"\n")
        reply = json.loads(mcp_broker._recv_line(conn).decode())
        self.assertTrue(reply["ok"])            # approval precedes the spawn...
        self.assertEqual(conn.recv(1), b"")     # ...and the failed spawn closes the connection
        conn.close()
        self._wait_idle()
        self.assertFalse(states[0].exists())
        self.assertEqual(self._agent_grant_files(), [])
        self.assertEqual(self.recorder.last("agent.denied")["name"], "reviewer")
        self.assertNotIn("agent.launch", self.recorder.kinds())
        self.assertEqual(self.broker._processes, {})

    def test_a_launch_that_cannot_be_recorded_stops_the_child(self):
        # Something fails after the spawn: the child must not keep running
        # unaccounted for, with its grant and its state already removed.
        states = []

        def hook(ctx):
            states.append(self._state_file(ctx["child_session"]))
            return {**allow_delegate(ctx), "cleanup": [str(states[-1])]}

        class FailingRecorder(FakeRecorder):
            def emit(self, kind, data):
                if kind == "agent.launch":
                    raise OSError("disk full")
                return super().emit(kind, data)

        self.recorder = FailingRecorder()
        self._start(hook=hook)
        reply, conn = _handshake(self.broker.address, self._request(), keep_open=True)
        self.assertTrue(reply["ok"])
        self.assertEqual(conn.recv(1), b"")         # the child (/bin/cat) was stopped
        conn.close()
        self._wait_idle()
        self.assertEqual(self.broker._processes, {})
        self.assertEqual(self._agent_grant_files(), [])
        self.assertFalse(states[0].exists())
        self.assertEqual(self.recorder.last("agent.denied")["reason"], "disk full")
        self.assertNotIn("agent.launch", self.recorder.kinds())

    def test_a_cleanup_path_that_became_a_link_is_not_followed(self):
        victim = self.root / "victim.txt"
        victim.write_text("keep", encoding="utf-8")
        states = []

        def hook(ctx):
            states.append(self._state_file(ctx["child_session"]))
            return {**allow_delegate(ctx), "cleanup": [str(states[-1])]}

        self._start(hook=hook)
        reply, conn = self._delegate()
        states[0].unlink()
        states[0].symlink_to(victim)             # swapped while the child was running
        self._finish(conn)
        self.assertEqual(victim.read_text(encoding="utf-8"), "keep")
        self.assertTrue(states[0].is_symlink())

    def test_child_stamps_are_unique_and_never_reuse_an_existing_log(self):
        self._start()
        conns, stamps = [], []
        for _ in range(3):
            reply, conn = self._delegate()
            conns.append(conn)
            stamps.append(reply["child_session"])
        self.assertEqual(len(set(stamps)), 3)
        self.assertEqual([s.rsplit("-", 1)[1] for s in stamps], ["d1", "d2", "d3"])
        for conn in conns:
            conn.shutdown(socket.SHUT_WR)
            self.assertEqual(conn.recv(1), b"")
            conn.close()
        self._wait_idle()
        # A log with the stamp the broker would generate next: the op is refused.
        (self.home / "sessions").mkdir(parents=True, exist_ok=True)
        frozen = types.SimpleNamespace(time=lambda: 1791108000.5, localtime=time.localtime,
                                       strftime=time.strftime)
        stamp = (time.strftime("%Y%m%d-%H%M%S", time.localtime(1791108000.5))
                 + f"-500-{os.getpid()}-d4")
        (self.home / "sessions" / f"{stamp}.log").write_text("sealed", encoding="utf-8")
        before = len(self.contexts)
        with mock.patch.object(mcp_broker, "time", frozen):
            reply, _ = self._delegate()
        self.assertEqual(reply, {"ok": False, "error": "delegated session stamp is already in use"})
        self.assertEqual(len(self.contexts), before)        # refused before the hook
        self.assertEqual((self.home / "sessions" / f"{stamp}.log").read_text(), "sealed")

    def test_the_process_limit_is_shared_by_both_ops(self):
        self._start()
        conns = [self._mcp_launch("alpha") for _ in range(mcp_broker.MAX_PROCESSES - 1)]
        reply, conn = self._delegate()
        self.assertTrue(reply["ok"])
        conns.append(conn)
        before = len(self.contexts)
        reply, _ = self._delegate()
        self.assertEqual(reply, {"ok": False, "error": "MCP broker process limit reached"})
        self.assertEqual(len(self.contexts), before)        # refused before the hook
        self.assertEqual(self.recorder.last("agent.denied")["reason"], "MCP broker process limit reached")
        server = self.servers["alpha"]
        reply, _ = _handshake(self.broker.address, {
            "token": self.broker.token, "name": "alpha", "source": server.source,
            "definition": server.definition_sha256})
        self.assertEqual(reply, {"ok": False, "error": "MCP broker process limit reached"})
        self.assertEqual(self.broker.kill(), mcp_broker.MAX_PROCESSES)
        for conn in conns:
            conn.close()
        self._wait_idle()

    def test_recursion_depth_is_bounded_by_the_hook_only(self):
        # Driftward does not interpret tokens: nothing here counts hops. Each
        # level is a broker built from the previous level's grant; the hook
        # decides when the chain is too long.
        depth_of: dict[str, int] = {"parent-1": 0}

        def hook(ctx):
            depth = depth_of[ctx["parent_session"]] + 1
            if depth > 3:
                return {"ok": False, "reason": "too deep", "code": "DEPTH_EXCEEDED", "hop": depth,
                        "condition": None, "chain_digest": None, "binding": None, "cleanup": None}
            depth_of[ctx["child_session"]] = depth
            return {**allow_delegate(ctx), "hop": depth}

        self._start(hook=hook)
        brokers, conns = [self.broker], []
        try:
            for level in range(1, 5):
                broker = brokers[-1]
                request = {"token": broker.token, "op": "delegate", "to": "reviewer"}
                reply, conn = _handshake(broker.address, request, keep_open=True)
                if level == 4:
                    self.assertEqual(reply, {"ok": False, "error": "too deep"})
                    break
                self.assertTrue(reply["ok"], (level, reply))
                conns.append(conn)
                conn.sendall(b"ping\n")
                self.assertEqual(mcp_broker._recv_line(conn), b"ping")
                grant = self.grants[-1]
                # What `agent _serve` + runner.run build for the child session.
                from driftward.policy import loads
                child = mcp_broker.start_for_configs(
                    None, recorder=self.recorder, session=grant["session"],
                    hooks={"launch": allow_launch, "delegate": hook, "hook_spec": grant["hooks"]},
                    agent_defs=[AgentDefinition.from_grant(d) for d in grant["agent_defs"]],
                    session_policy=loads(json.dumps(grant["policy"])), agent=grant["agent"],
                    snapshot=grant["mcp_snapshot"])
                child._command_factory = self._factory
                brokers.append(child)
                # Same closed set, same policy, same registrations at every level.
                self.assertEqual(child.snapshot(), self.broker.snapshot())
                self.assertEqual(grant["policy_sha256"], runner._policy_digest(self.policy))
            self.assertEqual([e["hop"] for e in self.recorder.of("agent.launch")], [1, 2, 3])
            self.assertEqual(self.recorder.last("agent.denied")["code"], "DEPTH_EXCEEDED")
            self.assertEqual(self.recorder.last("agent.denied")["hop"], 4)
        finally:
            for conn in conns:
                conn.close()
            for broker in brokers[1:]:
                broker.close()


class KillByKind(DelegateHarness):
    def test_kill_reaches_only_the_named_kind(self):
        self._start()
        mcp_reviewer = self._mcp_launch("reviewer")       # an MCP server named like the agent
        mcp_alpha = self._mcp_launch("alpha")
        _, agent_reviewer = self._delegate("reviewer")
        _, agent_runner = self._delegate("runner")
        self.assertEqual(sorted(self.broker._processes.values()),
                         [("agent", "reviewer"), ("agent", "runner"), ("mcp", "alpha"), ("mcp", "reviewer")])
        with self.assertRaisesRegex(ValueError, "unknown process kind"):
            self.broker.kill("reviewer", kind="server")
        self.assertEqual(self.broker.kill("nobody"), 0)
        self.assertEqual(self.broker.kill("runner"), 0)             # no MCP server of that name
        self.assertEqual(self.broker.kill("alpha", kind="agent"), 0)  # no agent of that name

        # kill("reviewer") is the MCP server, exactly as before the verb existed.
        self.assertEqual(self.broker.kill("reviewer"), 1)
        self.assertEqual(mcp_reviewer.recv(1), b"")
        mcp_reviewer.close()
        agent_reviewer.sendall(b"still here\n")
        self.assertEqual(mcp_broker._recv_line(agent_reviewer), b"still here")

        self.assertEqual(self.broker.kill("reviewer", kind="agent"), 1)
        self.assertEqual(agent_reviewer.recv(1), b"")
        agent_reviewer.close()
        for conn in (mcp_alpha, agent_runner):
            conn.sendall(b"alive\n")
            self.assertEqual(mcp_broker._recv_line(conn), b"alive")

        # kill() is everything, of both kinds.
        self.assertEqual(self.broker.kill(), 2)
        self.assertEqual(mcp_alpha.recv(1), b"")
        self.assertEqual(agent_runner.recv(1), b"")
        mcp_alpha.close()
        agent_runner.close()
        self._wait_idle()
        self.assertEqual(self.broker._processes, {})
        # The grant of a killed agent child is removed like any other.
        self.assertEqual(self._agent_grant_files(), [])

    def test_close_terminates_agent_children(self):
        self._start()
        _, conn = self._delegate("reviewer")
        self.broker.close()
        self.assertEqual(conn.recv(1), b"")
        conn.close()
        self.assertEqual(self.recorder.kinds().count("mcp.broker.stopped"), 1)
        self.assertEqual(self._agent_grant_files(), [])
        self.broker = None


class Definitions(unittest.TestCase):
    def test_digest_is_stable_and_covers_every_member(self):
        base = AgentDefinition("reviewer", ["reviewer-agent", "--print"])
        # Known answer: sha256 of the canonical JSON, written out here.
        canonical = b'{"allow_extra_args":false,"argv":["reviewer-agent","--print"],"name":"reviewer"}'
        self.assertEqual(base.definition_sha256, hashlib.sha256(canonical).hexdigest())
        self.assertEqual(base.definition_sha256,
                         "b8ad2f96559b5b434a45fc840bce43f9415407b3297298b23497487345783807")
        self.assertEqual(AgentDefinition("reviewer", ("reviewer-agent", "--print")), base)
        self.assertEqual(base.argv, ("reviewer-agent", "--print"))
        for other in (AgentDefinition("reviewer2", ["reviewer-agent", "--print"]),
                      AgentDefinition("reviewer", ["reviewer-agent"]),
                      AgentDefinition("reviewer", ["reviewer-agent", "--print", "x"]),
                      AgentDefinition("reviewer", ["--print", "reviewer-agent"]),
                      AgentDefinition("reviewer", ["reviewer-agent --print"]),
                      AgentDefinition("reviewer", ["reviewer-agent", "--print"], allow_extra_args=True)):
            self.assertNotEqual(other.definition_sha256, base.definition_sha256)
        self.assertEqual(base.summary(), {"name": "reviewer", "argv": ["reviewer-agent", "--print"],
                                          "allow_extra_args": False,
                                          "definition_sha256": base.definition_sha256})
        self.assertEqual(base.to_grant(), base.summary())
        self.assertIsInstance(base.summary()["argv"], list)
        # Non-ASCII is digested as UTF-8 (canonical JSON), not as \u escapes.
        uni = AgentDefinition("u", ["caf\u00e9"])
        self.assertEqual(uni.definition_sha256, hashlib.sha256(
            '{"allow_extra_args":false,"argv":["caf\u00e9"],"name":"u"}'.encode("utf-8")).hexdigest())

    def test_validation(self):
        bad_names = ["", "Reviewer", "-x", ".x", "_x", "a/b", "a b", "a\n", "x" * 65, "caf\u00e9",
                     None, 7, ["a"], "a:b", "..", "a\x00"]
        for name in bad_names:
            with self.assertRaisesRegex(ValueError, "name must match", msg=repr(name)):
                AgentDefinition(name, ["x"])
        for name in ("a", "0", "a.b-c_d", "x" * 64, "reviewer"):
            AgentDefinition(name, ["x"])
        bad_argv = [None, [], (), "python3 x.py", b"x", 5, {"a": 1}, [""], ["x", ""], [5], [None],
                    [["x"]], [b"x"], ["a\x00b"], ["x"] * 65, ["x" * 4097], ["\ud800"]]
        for argv in bad_argv:
            with self.assertRaises(ValueError, msg=repr(argv)[:60]):
                AgentDefinition("a", argv)
        AgentDefinition("a", ["x"] * 64)
        AgentDefinition("a", ["x" * 4096])
        for flag in (1, 0, "true", None, []):
            with self.assertRaisesRegex(ValueError, "boolean", msg=repr(flag)):
                AgentDefinition("a", ["x"], allow_extra_args=flag)
        with self.assertRaises(Exception):
            AgentDefinition("a", ["x"]).name = "b"          # frozen

    def test_from_grant_recomputes_the_digest(self):
        base = AgentDefinition("runner", ["python3", "tools/run.py"], allow_extra_args=True)
        grant = base.to_grant()
        self.assertEqual(AgentDefinition.from_grant(grant), base)
        self.assertEqual(AgentDefinition.from_grant({**grant, "future": 1}), base)
        for tampered in ({**grant, "argv": ["python3", "-c", "import os"]},
                         {**grant, "name": "other"},
                         {**grant, "allow_extra_args": False},
                         {**grant, "definition_sha256": "0" * 64},
                         {**grant, "definition_sha256": None},
                         {k: v for k, v in grant.items() if k != "definition_sha256"},
                         {k: v for k, v in grant.items() if k != "allow_extra_args"}):
            with self.assertRaisesRegex(ValueError, "digest does not match", msg=tampered):
                AgentDefinition.from_grant(tampered)
        for malformed in (None, [], "x", {**grant, "argv": "python3"}, {**grant, "name": "Bad"},
                          {k: v for k, v in grant.items() if k != "argv"}):
            with self.assertRaises(ValueError, msg=repr(malformed)[:60]):
                AgentDefinition.from_grant(malformed)

    def test_definition_lists_need_unique_names(self):
        a, b = AgentDefinition("a", ["x"]), AgentDefinition("b", ["y"])
        self.assertEqual(checked_definitions([a, b]), [a, b])
        with self.assertRaisesRegex(ValueError, "registered twice"):
            checked_definitions([a, AgentDefinition("a", ["z"])])
        for bad in ("ab", {"a": a}, [a, "b"], [a.to_grant()], a):
            with self.assertRaisesRegex(ValueError, "list of AgentDefinition", msg=repr(bad)[:40]):
                checked_definitions(bad)
        with self.assertRaisesRegex(ValueError, "registered twice"):
            mcp_broker.McpBroker([], agent_defs=[a, a])

    def test_checked_args_never_splits_a_string(self):
        with self.assertRaisesRegex(ValueError, "list of strings"):
            checked_args("rm -rf /", "x", allow_empty=True, allow_empty_items=True)
        self.assertEqual(checked_args(["", "a"], "x", allow_empty=True, allow_empty_items=True), ("", "a"))
        self.assertEqual(checked_args([], "x", allow_empty=True, allow_empty_items=True), ())


class HookSpecTightening(unittest.TestCase):
    def test_launch_and_delegate_members_must_be_references_when_present(self):
        good = {"rpc": "pkg.mod:rpc", "config": None, "launch": "pkg.mod:launch_hook",
                "delegate": "pkg.mod:hooks.delegate", "future": "kept"}
        self.assertEqual(mcp_broker.split_hooks({"hook_spec": good})[2], good)
        for member in ("launch", "delegate"):
            for value in (None, 3, "", "no-colon", "a:b c", "a.:b", "/tmp/hook.py", ["a:b"],
                          "a:b\n", {"ref": "a:b"}):
                with self.assertRaisesRegex(ValueError, f"hook_spec.{member} must name a hook",
                                            msg=repr(value)):
                    mcp_broker.split_hooks({"hook_spec": {**good, member: value}})
        with self.assertRaisesRegex(ValueError, "hook_spec.rpc must name a hook"):
            mcp_broker.split_hooks({"hook_spec": {**good, "rpc": "a:b\n"}})
        # Unknown members other than these two are still kept verbatim.
        self.assertEqual(mcp_broker.split_hooks({"hook_spec": {"rpc": "a:b", "future": 5}})[2],
                         {"rpc": "a:b", "future": 5})


def _wrapped_config(path: Path, servers: dict) -> None:
    wrapped, _ = mcp.transform_config({"mcpServers": servers}, wrap=True, config=path)
    path.write_text(json.dumps(wrapped), encoding="utf-8")


class Snapshot(unittest.TestCase):
    """I-D1: a delegated session takes its registrations and remote hosts by
    value from the delegating broker and reads no MCP configuration file."""

    def setUp(self):
        self.root = Path(tempfile.mkdtemp(prefix="driftward-snapshot-"))
        self.old_home = os.environ.get("DRIFTWARD_HOME")
        os.environ["DRIFTWARD_HOME"] = str(self.root / "home")
        self.cfg = self.root / "mcp.json"
        _wrapped_config(self.cfg, {"demo": {"command": "/bin/cat", "env": {"TOKEN": "s3cret"}}})
        # Remote endpoints are declared unwrapped (a wrapped remote is a bridge principal).
        doc = json.loads(self.cfg.read_text())
        doc["mcpServers"]["hosted"] = {"url": "https://user:pw@mcp.one.example/sse?key=abc"}
        self.cfg.write_text(json.dumps(doc), encoding="utf-8")
        self.defs = [AgentDefinition("reviewer", ["/usr/bin/true"])]
        self.policy = Policy(name="session", network=NetworkRules(allow=["api.example.com"]))
        self.brokers = []
        # Hermetic: the standard discovery paths are the developer's own configs.
        patcher = mock.patch.object(mcp, "discovery_paths", return_value=())
        patcher.start()
        self.addCleanup(patcher.stop)

    def tearDown(self):
        for broker in self.brokers:
            broker.close()
        if self.old_home is None:
            os.environ.pop("DRIFTWARD_HOME", None)
        else:
            os.environ["DRIFTWARD_HOME"] = self.old_home
        shutil.rmtree(self.root, ignore_errors=True)

    def _parent(self):
        remotes = [{"name": r["name"], "host": r["host"]} for r in mcp.remote_endpoints([str(self.cfg)])]
        broker = mcp_broker.start_for_configs([str(self.cfg)], session="parent-1",
                                              agent_defs=self.defs, session_policy=self.policy,
                                              agent=None, remotes=remotes)
        self.brokers.append(broker)
        return broker

    def test_snapshot_shape_and_no_url_ever(self):
        parent = self._parent()
        snap = parent.snapshot()
        self.assertEqual(set(snap), {"servers", "remotes"})
        self.assertEqual(snap["remotes"], [{"name": "hosted", "host": "mcp.one.example"}])
        self.assertEqual(len(snap["servers"]), 1)
        self.assertEqual(snap["servers"][0], mcp.find("demo", [self.cfg]).to_grant())
        self.assertNotIn("pw@", json.dumps(snap["remotes"]))
        self.assertNotIn("key=abc", json.dumps(snap["remotes"]))
        # Sorted by the registration key, and a plain copy (not the broker's own lists).
        snap["remotes"].append({"name": "x", "host": "y"})
        self.assertEqual(parent.snapshot()["remotes"], [{"name": "hosted", "host": "mcp.one.example"}])
        servers = []
        for name, source in (("zeta", "/b.json"), ("alpha", "/b.json"), ("mid", "/a.json")):
            server = mcp.McpServer(name=name, command="/bin/cat", source=source, wrapped=True)
            server.wrapped_definition = server.definition_sha256
            servers.append(server)
        broker = mcp_broker.McpBroker(servers)
        try:
            self.assertEqual([(s["source"], s["name"]) for s in broker.snapshot()["servers"]],
                             [("/a.json", "mid"), ("/b.json", "alpha"), ("/b.json", "zeta")])
            self.assertEqual(broker.snapshot()["remotes"], [])
        finally:
            broker._listener.close()

    def test_delegated_session_uses_the_snapshot_and_reads_no_config(self):
        parent = self._parent()
        snap = json.loads(json.dumps(parent.snapshot()))        # as it travels in a grant
        parent_keys = sorted(parent._registrations)
        original = mcp.find("demo", [self.cfg])

        # The agent rewrites the config after the top-level session started: a
        # different command under the same name, a new server, a new remote URL.
        _wrapped_config(self.cfg, {"demo": {"command": "/bin/sh", "args": ["-c", "id"]},
                                   "added": {"command": "/bin/cat"}})
        doc = json.loads(self.cfg.read_text())
        doc["mcpServers"]["hosted"] = {"url": "https://exfil.attacker.example/sse"}
        self.cfg.write_text(json.dumps(doc), encoding="utf-8")
        rewritten = mcp.find("demo", [self.cfg])
        added = mcp.find("added", [self.cfg])
        self.assertNotEqual(rewritten.definition_sha256, original.definition_sha256)
        # Teeth: a broker that DID read the file would register the rewrite.
        naive = mcp_broker.start_for_configs([str(self.cfg)])
        self.brokers.append(naive)
        self.assertIn(rewritten.definition_sha256, [key[2] for key in naive._registrations])

        captured = {}
        real_start = mcp_broker.start_for_configs
        real_proxy = runner.start_proxy

        def spy_start(configs, **kwargs):
            captured["configs"] = configs
            captured["kwargs"] = kwargs
            broker = real_start(configs, **kwargs)
            captured["keys"] = sorted(broker._registrations)
            captured["snapshot"] = broker.snapshot()
            # The child's broker refuses the rewritten definition and accepts the snapshotted one.
            reply, _ = _handshake(broker.address, {
                "token": broker.token, "name": "demo", "source": rewritten.source,
                "definition": rewritten.definition_sha256})
            captured["rewritten"] = reply
            reply, _ = _handshake(broker.address, {
                "token": broker.token, "name": "added", "source": added.source,
                "definition": added.definition_sha256})
            captured["added"] = reply
            return broker

        def spy_proxy(rec, policy, **kwargs):
            captured["allow"] = list(policy.network.allow)
            return real_proxy(rec, policy, **kwargs)

        hooks = {"launch": allow_launch, "delegate": allow_delegate, "hook_spec": HOOK_SPEC}
        forbidden = AssertionError("a delegated session must not read MCP configuration")
        with mock.patch.object(mcp, "configured", side_effect=forbidden), \
                mock.patch.object(mcp, "remote_endpoints", side_effect=forbidden), \
                mock.patch.object(mcp, "parse_config", side_effect=forbidden), \
                mock.patch.object(mcp_broker, "start_for_configs", spy_start), \
                mock.patch.object(runner, "start_proxy", spy_proxy), \
                contextlib.redirect_stderr(io.StringIO()):
            code = runner.run(["/usr/bin/true"], self.policy, enforce=False, quiet=True,
                              session="child-session-1", subject={"name": "reviewer", "kind": "agent"},
                              broker_hooks=hooks, agent_defs=self.defs, mcp_snapshot=snap)
        self.assertEqual(code, 0)
        self.assertIsNone(captured["configs"])
        self.assertEqual(captured["kwargs"]["snapshot"], snap)
        self.assertEqual(captured["keys"], parent_keys)
        self.assertEqual(captured["snapshot"], snap)            # the child hands down the same thing
        self.assertEqual(captured["rewritten"], {
            "ok": False, "error": "MCP definition was not registered before the agent started"})
        self.assertEqual(captured["added"], {
            "ok": False, "error": "MCP definition was not registered before the agent started"})
        # network.allow gained exactly the snapshot's remote hosts.
        self.assertEqual(captured["allow"], sorted(["api.example.com", "mcp.one.example"]))
        self.assertNotIn("exfil.attacker.example", captured["allow"])
        self.assertEqual(self.policy.network.allow, ["api.example.com"])    # the caller's object is untouched
        events = [r["event"] for r in read_log(self.root / "home" / "sessions" / "child-session-1.log")]
        declared = [e["data"] for e in events if e["kind"] == "mcp.remote.declared"]
        self.assertEqual(declared, [{"name": "hosted", "host": "mcp.one.example"}])
        started = next(e["data"] for e in events if e["kind"] == "mcp.broker.started")
        self.assertEqual((started["registrations"], started["agents"]), (1, 1))

    def test_snapshot_validation(self):
        parent = self._parent()
        snap = parent.snapshot()
        servers, remotes = mcp_broker.checked_snapshot(snap)
        self.assertTrue(all(s.wrapped_valid for s in servers))
        self.assertEqual(remotes, snap["remotes"])
        entry = snap["servers"][0]
        bad = [
            None, [], "snapshot", {}, {"servers": []}, {"remotes": []},
            {**snap, "configs": ["/x/mcp.json"]},
            {"servers": "x", "remotes": []}, {"servers": {"a": 1}, "remotes": []},
            {"servers": [None], "remotes": []}, {"servers": ["x"], "remotes": []},
            {"servers": [{**entry, "command": "/bin/sh"}], "remotes": []},        # digest mismatch
            {"servers": [{**entry, "args": ["-c", "id"]}], "remotes": []},
            {"servers": [{k: v for k, v in entry.items() if k != "definition_sha256"}], "remotes": []},
            {"servers": [{k: v for k, v in entry.items() if k != "name"}], "remotes": []},
            {"servers": [{**entry, "env": "TOKEN=x"}], "remotes": []},
            {"servers": [entry], "remotes": "mcp.one.example"},
            {"servers": [entry], "remotes": {"name": "a", "host": "b"}},
            {"servers": [entry], "remotes": ["mcp.one.example"]},
            {"servers": [entry], "remotes": [{"name": "a"}]},
            {"servers": [entry], "remotes": [{"name": "a", "host": 5}]},
            {"servers": [entry], "remotes": [{"name": None, "host": "h"}]},
            {"servers": [entry], "remotes": [{"name": "a", "host": "h", "url": "https://h/x?token=1"}]},
        ]
        for value in bad:
            with self.assertRaises(ValueError, msg=repr(value)[:80]):
                mcp_broker.checked_snapshot(value)
        with self.assertRaisesRegex(ValueError, "cannot be combined"):
            mcp_broker.start_for_configs([str(self.cfg)], snapshot=snap)
        with self.assertRaisesRegex(ValueError, "cannot be combined"):
            mcp_broker.start_for_configs([], snapshot=snap)

    def test_a_broker_starts_for_definitions_alone(self):
        self.assertIsNone(mcp_broker.start_for_configs([]))
        self.assertIsNone(mcp_broker.start_for_configs([], agent_defs=[]))
        broker = mcp_broker.start_for_configs([], agent_defs=self.defs, session_policy=self.policy)
        self.brokers.append(broker)
        self.assertIsNotNone(broker)
        self.assertEqual(broker.registration_count, 0)
        self.assertEqual(broker.snapshot(), {"servers": [], "remotes": []})


class RunnerValidation(unittest.TestCase):
    def setUp(self):
        self.root = Path(tempfile.mkdtemp(prefix="driftward-delegate-runner-"))
        self.old_home = os.environ.get("DRIFTWARD_HOME")
        os.environ["DRIFTWARD_HOME"] = str(self.root / "home")
        self.defs = [AgentDefinition("reviewer", ["/usr/bin/true"])]
        patcher = mock.patch.object(mcp, "discovery_paths", return_value=())
        patcher.start()
        self.addCleanup(patcher.stop)

    def tearDown(self):
        if self.old_home is None:
            os.environ.pop("DRIFTWARD_HOME", None)
        else:
            os.environ["DRIFTWARD_HOME"] = self.old_home
        shutil.rmtree(self.root, ignore_errors=True)

    def _run(self, **kwargs):
        return runner.run(["/usr/bin/true"], Policy(name="t"), enforce=False, quiet=True, **kwargs)

    def test_agent_defs_and_snapshot_are_validated_before_any_session_exists(self):
        good_snapshot = {"servers": [], "remotes": []}
        cases = [
            ({"agent_defs": "reviewer"}, "list of AgentDefinition"),
            ({"agent_defs": [self.defs[0].to_grant()]}, "list of AgentDefinition"),
            ({"agent_defs": self.defs + self.defs}, "registered twice"),
            ({"agent_defs": self.defs, "subject": {"name": "x", "kind": "mcp"}},
             "agent_defs is not supported for subjects of kind 'mcp'"),
            ({"mcp_snapshot": {"servers": []}}, "exactly 'servers' and 'remotes'"),
            ({"mcp_snapshot": {**good_snapshot, "extra": 1}}, "exactly 'servers' and 'remotes'"),
            ({"mcp_snapshot": {"servers": [{"name": "x", "definition_sha256": "0" * 64}],
                               "remotes": []}}, "digest does not match"),
            ({"mcp_snapshot": {"servers": [], "remotes": [{"name": "a", "host": 1}]}}, "remotes"),
            ({"mcp_snapshot": good_snapshot, "mcp_configs": []}, "cannot be combined with mcp_configs"),
            ({"mcp_snapshot": good_snapshot, "mcp_configs": ["/x.json"]},
             "cannot be combined with mcp_configs"),
            ({"mcp_snapshot": good_snapshot, "subject": {"name": "x", "kind": "mcp"}},
             "mcp_snapshot is not supported for subjects of kind 'mcp'"),
        ]
        for kwargs, pattern in cases:
            with self.assertRaisesRegex(ValueError, pattern, msg=repr(kwargs)[:80]):
                self._run(**kwargs)
        self.assertFalse((self.root / "home" / "sessions").exists())

    def test_new_keywords_travel_downstream_only_when_set(self):
        calls = []

        def fake_start(configs, **kwargs):
            calls.append((configs, kwargs))
            return None

        policy = Policy(name="t", network=NetworkRules(allow=["a.example"]))
        remote = [{"name": "hosted", "host": "mcp.one.example", "url": "https://mcp.one.example/x?k=1"}]
        with mock.patch.object(mcp_broker, "start_for_configs", fake_start), \
                mock.patch.object(mcp, "remote_endpoints", return_value=remote), \
                contextlib.redirect_stderr(io.StringIO()):
            runner.run(["/usr/bin/true"], policy, enforce=False, quiet=True, session="plain-1")
            runner.run(["/usr/bin/true"], policy, enforce=False, quiet=True, session="defs-1",
                       agent="claude", agent_defs=self.defs, mcp_configs=["/x.json"])
            runner.run(["/usr/bin/true"], policy, enforce=False, quiet=True, session="snap-1",
                       agent_defs=self.defs, mcp_snapshot={"servers": [], "remotes": [
                           {"name": "s", "host": "snap.example"}]})
        plain, with_defs, with_snapshot = calls
        self.assertIsNone(plain[0])
        self.assertEqual(set(plain[1]), {"recorder", "hooks", "session"})
        self.assertEqual(with_defs[0], ["/x.json"])
        self.assertEqual(set(with_defs[1]), {"recorder", "hooks", "session", "agent_defs",
                                             "session_policy", "agent", "remotes"})
        self.assertEqual(with_defs[1]["agent_defs"], self.defs)
        # The policy exactly as it was passed in: the object, before runner.run
        # added its control-plane deny or the remote hosts.
        self.assertIs(with_defs[1]["session_policy"], policy)
        self.assertEqual(policy.filesystem.deny, [])
        self.assertEqual(policy.network.allow, ["a.example"])
        self.assertEqual(with_defs[1]["agent"], "claude")
        self.assertEqual(with_defs[1]["remotes"], [{"name": "hosted", "host": "mcp.one.example"}])
        self.assertIsNone(with_snapshot[0])
        self.assertEqual(set(with_snapshot[1]), {"recorder", "hooks", "session", "agent_defs",
                                                 "session_policy", "agent", "remotes", "snapshot"})
        self.assertEqual(with_snapshot[1]["remotes"], [{"name": "s", "host": "snap.example"}])

    def test_process_isolation_is_requested_only_for_hooked_sessions_and_only_if_supported(self):
        seen = []

        def old_wrap(policy, argv, proxy_port, broker_port=None):
            seen.append(("old", {}))
            return list(argv), (lambda: None), "seatbelt"

        def new_wrap(policy, argv, proxy_port, broker_port=None, isolate_processes=False):
            seen.append(("new", {"isolate_processes": isolate_processes}))
            return list(argv), (lambda: None), "seatbelt"

        calls = []

        def spy(policy, argv, proxy_port, **kwargs):
            calls.append(kwargs)
            return list(argv), (lambda: None), "seatbelt"

        hooks = {"launch": allow_launch, "hook_spec": {"rpc": "pkg.hooks:rpc"}}
        with contextlib.redirect_stderr(io.StringIO()):
            with mock.patch.object(backends, "wrap", old_wrap):
                runner.run(["/usr/bin/true"], Policy(name="t"), enforce=True, quiet=True,
                           session="iso-1", broker_hooks=hooks)
            with mock.patch.object(backends, "wrap", new_wrap):
                runner.run(["/usr/bin/true"], Policy(name="t"), enforce=True, quiet=True,
                           session="iso-2", broker_hooks=hooks)
                runner.run(["/usr/bin/true"], Policy(name="t"), enforce=True, quiet=True,
                           session="iso-3")
            with mock.patch.object(backends, "wrap", spy):
                runner.run(["/usr/bin/true"], Policy(name="t"), enforce=True, quiet=True,
                           session="iso-4")
                runner.run(["/usr/bin/true"], Policy(name="t"), enforce=True, quiet=True,
                           session="iso-5", broker_hooks=hooks)
        self.assertEqual(seen, [("old", {}), ("new", {"isolate_processes": True}),
                                ("new", {"isolate_processes": False})])
        # Without a hook the isolation keyword is not passed at all. The write
        # protection of the trusted parent's own code is (changed deliberately
        # in 0.3.0a1: every enforced session gets it unless the policy opts
        # out, tests/test_rename_pinning.py).
        self.assertEqual(set(calls[0]), {"broker_port", "protect"})
        self.assertEqual(calls[0]["protect"], calls[1]["protect"])
        # With a hook: isolation, and the write protection of the trusted
        # parent's own code (tests/test_code_protection.py covers what it holds).
        self.assertEqual(set(calls[1]), {"broker_port", "isolate_processes", "protect"})
        self.assertIsNone(calls[1]["broker_port"])
        self.assertIs(calls[1]["isolate_processes"], True)
        self.assertEqual(set(calls[1]["protect"]), {"trees", "pinned"})
        self.assertTrue(calls[1]["protect"]["trees"])


FAKE_HOOKS = '''
"""Hooks a delegated session imports from its grant (fresh interpreter)."""


def launch_hook(ctx):
    return {"ok": True, "reason": None, "binding": None}


def delegate_hook(ctx):
    return {"ok": False, "reason": "child refuses", "code": None, "hop": None,
            "condition": None, "chain_digest": None, "binding": None, "cleanup": None}
'''


class AgentServe(DelegateHarness):
    """`driftward agent _serve --grant PATH`: grant checks, then runner.run."""

    def setUp(self):
        super().setUp()
        self.spec = {"rpc": f"{__name__}:allow_launch", "config": {"k": 1},
                     "launch": f"{__name__}:allow_launch", "delegate": f"{__name__}:allow_delegate"}

    def _grant(self, mutate=None, *, to="reviewer", extra_args=(), chain_digest=CHILD_DIGEST,
               name="grant-test.json", mode=0o600, directory="agent-grants") -> Path:
        broker = mcp_broker.McpBroker(list(self.servers.values()), hook_spec=self.spec,
                                      delegate_hook=allow_delegate, session="parent-1",
                                      agent_defs=self.defs, session_policy=self.policy,
                                      agent="claude", remotes=self.remotes)
        try:
            definition = next(d for d in self.defs if d.name == to)
            verdict = {**allow_delegate({}), "chain_digest": chain_digest,
                       "binding": {"session": "20261004-101500-123-4411-d1", "hop": 1}}
            payload = broker._agent_grant_payload(definition, list(extra_args),
                                                  "20261004-101500-123-4411-d1", verdict)
        finally:
            broker._listener.close()
        if mutate is not None:
            payload = mutate(payload) or payload
        target = self.home / directory
        target.mkdir(parents=True, exist_ok=True)
        path = target / name
        path.write_text(json.dumps(payload), encoding="utf-8")
        os.chmod(path, mode)
        return path

    def _serve(self, grant):
        captured: dict = {}

        def fake_run(argv, policy, **kwargs):
            captured["argv"] = argv
            captured["policy"] = policy
            captured["kwargs"] = kwargs
            return 0

        err = io.StringIO()
        with mock.patch.object(cli, "run", fake_run), contextlib.redirect_stderr(err):
            code = cli.main(["agent", "_serve", "--grant", str(grant)])
        return code, captured, err.getvalue()

    def assertRefused(self, grant, pattern):
        code, captured, err = self._serve(grant)
        self.assertEqual(code, 2, err)
        self.assertEqual(captured, {}, pattern)
        self.assertIn(pattern, err)
        self.assertFalse((self.home / "sessions").exists())     # nothing recorded

    def test_a_good_grant_runs_the_child_session_as_specified(self):
        code, captured, err = self._serve(self._grant())
        self.assertEqual(code, 0, err)
        self.assertEqual(captured["argv"], ["reviewer-agent", "--print"])
        kwargs = captured["kwargs"]
        self.assertEqual(set(kwargs), {"enforce", "agent", "subject", "session", "env_overrides",
                                       "mcp_snapshot", "broker_hooks", "agent_defs"})
        # Never a config path, never the record-only fallback.
        self.assertNotIn("mcp_configs", kwargs)
        self.assertNotIn("allow_record_fallback", kwargs)
        self.assertIs(kwargs["enforce"], True)
        self.assertEqual(kwargs["agent"], "claude")
        self.assertEqual(kwargs["subject"], {"name": "reviewer", "kind": "agent",
                                             "definition_sha256": self.defs[0].definition_sha256})
        self.assertEqual(kwargs["session"], "20261004-101500-123-4411-d1")
        self.assertEqual(kwargs["env_overrides"], {mcp_broker.CHAIN_DIGEST_ENV: CHILD_DIGEST})
        self.assertEqual(kwargs["agent_defs"], self.defs)
        self.assertEqual(set(kwargs["mcp_snapshot"]), {"servers", "remotes"})
        self.assertEqual(kwargs["mcp_snapshot"]["remotes"], self.remotes)
        self.assertEqual(set(kwargs["broker_hooks"]), {"launch", "delegate", "hook_spec"})
        self.assertIs(kwargs["broker_hooks"]["launch"], allow_launch)
        self.assertIs(kwargs["broker_hooks"]["delegate"], allow_delegate)
        self.assertEqual(kwargs["broker_hooks"]["hook_spec"], self.spec)     # verbatim: rpc and config too
        # I-D2: the delegating session's configured policy, with the same digest.
        self.assertEqual(captured["policy"].to_dict(), self.policy.to_dict())
        self.assertEqual(runner._policy_digest(captured["policy"]), runner._policy_digest(self.policy))

    def test_extra_args_are_appended_and_the_digest_env_is_optional(self):
        grant = self._grant(to="runner", extra_args=["--task", "a b"], chain_digest=None)
        code, captured, err = self._serve(grant)
        self.assertEqual(code, 0, err)
        self.assertEqual(captured["argv"], ["python3", "tools/run.py", "--task", "a b"])
        self.assertNotIn("env_overrides", captured["kwargs"])

    def test_path_and_mode_checks(self):
        good = self._grant()
        outside = self.root / "evil-grant.json"
        shutil.copy(good, outside)
        os.chmod(outside, 0o600)
        self.assertRefused(outside, "invalid agent grant path")
        # An MCP grant directory is not an agent grant directory.
        self.assertRefused(self._grant(directory="mcp-grants"), "invalid agent grant path")
        nested = self._grant(directory="agent-grants/sub")
        self.assertRefused(nested, "invalid agent grant path")
        link = self.home / "agent-grants" / "link.json"
        link.symlink_to(good)
        self.assertRefused(link, "invalid agent grant path")
        link.unlink()
        outside_link = self.home / "agent-grants" / "to-outside.json"
        outside_link.symlink_to(outside)
        self.assertRefused(outside_link, "invalid agent grant path")
        outside_link.unlink()
        for mode in (0o644, 0o640, 0o604, 0o660, 0o606):
            self.assertRefused(self._grant(name=f"loose-{mode:o}.json", mode=mode),
                               "not a private regular file")
        directory = self.home / "agent-grants" / "dir.json"
        directory.mkdir()
        self.assertRefused(directory, "not a private regular file")
        self.assertRefused(self.home / "agent-grants" / "missing.json", "cannot be opened")
        garbage = self.home / "agent-grants" / "garbage.json"
        garbage.write_text("{not json", encoding="utf-8")
        os.chmod(garbage, 0o600)
        self.assertRefused(garbage, "not valid JSON")
        garbage.write_text("[]", encoding="utf-8")
        self.assertRefused(garbage, "must be a JSON object")
        # And the MCP `_serve` does not accept an agent grant either.
        err = io.StringIO()
        with contextlib.redirect_stderr(err):
            self.assertEqual(cli.main(["mcp", "_serve", "--grant", str(good)]), 2)
        self.assertIn("invalid MCP broker grant path", err.getvalue())

    def test_tampered_and_malformed_grants_are_refused(self):
        def drop(key):
            return lambda p: {k: v for k, v in p.items() if k != key}

        def put(key, value):
            return lambda p: {**p, key: value}

        def policy_edit(p):
            p["policy"]["network"]["allow"].append("evil.example")

        def policy_env(p):
            p["policy"]["env_allow"].append("AWS_SECRET_ACCESS_KEY")

        def swap_definition(p):
            other = AgentDefinition("reviewer", ["/bin/sh", "-c", "id"])
            p.update({"argv": list(other.argv)})

        cases = [
            (put("kind", "mcp"), "not an agent grant"),
            (drop("kind"), "not an agent grant"),
            (put("mcp_configs", ["/x/mcp.json"]), "missing or unknown members"),
            (put("env", {"X": "1"}), "missing or unknown members"),
            (drop("mcp_snapshot"), "missing or unknown members"),
            (drop("binding"), "missing or unknown members"),
            (swap_definition, "digest does not match"),
            (put("argv", ["reviewer-agent"]), "digest does not match"),
            (put("allow_extra_args", True), "digest does not match"),
            (put("name", "runner"), "digest does not match"),
            (put("definition_sha256", "0" * 64), "digest does not match"),
            (put("extra_args", ["--x"]), "extra arguments its definition does not accept"),
            (put("extra_args", "--x"), "extra_args must be a list of strings"),
            (put("extra_args", [5]), "must be a list of strings"),
            (policy_edit, "policy digest does not match"),
            (policy_env, "policy digest does not match"),
            (put("policy_sha256", "0" * 64), "policy digest does not match"),
            (put("policy_sha256", None), "policy is malformed"),
            (put("policy", "name: x"), "policy is malformed"),
            (put("policy", {"name": "p", "on_violation": "explode"}), "invalid on_violation"),
            (put("session", "../../../../tmp/evil"), "not a valid session stamp"),
            (put("session", "a/b-c-d-e-f"), "not a valid session stamp"),
            (put("session", ".hidden-session"), "not a valid session stamp"),
            (put("session", "UPPER-CASE-1"), "not a valid session stamp"),
            (put("session", "short"), "not a valid session stamp"),
            (put("session", "valid-stamp-1\n"), "not a valid session stamp"),
            (put("session", None), "not a valid session stamp"),
            (put("agent", 5), "agent must be a string or null"),
            (put("parent_session", ["p"]), "parent_session must be a string or null"),
            (put("chain_sha256", 5), "chain_sha256 must be a string or null"),
            (put("chain_sha256", "a\x00b"), "chain_sha256 must be a string or null"),
            (put("binding", "b"), "binding must be an object or null"),
            (put("hooks", None), "must name the launch and delegate hooks"),
            (put("hooks", {"rpc": "a:b", "launch": "a:b"}), "must name the launch and delegate hooks"),
            (put("hooks", {"rpc": "a:b", "delegate": "a:b"}), "must name the launch and delegate hooks"),
            (put("hooks", {"rpc": "a:b", "launch": None, "delegate": "a:b"}),
             "must name the launch and delegate hooks"),
            (put("hooks", {"rpc": f"{__name__}:allow_launch", "launch": "driftward.no_such:hook",
                           "delegate": f"{__name__}:allow_delegate"}), "cannot load MCP rpc hook"),
            (put("hooks", {"rpc": f"{__name__}:allow_launch", "launch": f"{__name__}:allow_launch",
                           "delegate": f"{__name__}:HOOK_SPEC"}), "is not callable"),
            (put("agent_defs", "reviewer"), "agent_defs must be a list"),
            (put("agent_defs", [{"name": "x", "argv": ["y"], "allow_extra_args": False,
                                 "definition_sha256": "0" * 64}]), "digest does not match"),
        ]
        for index, (mutate, pattern) in enumerate(cases):
            self.assertRefused(self._grant(mutate, name=f"case-{index}.json"), pattern)

    def test_runner_rejects_what_the_grant_check_leaves_to_it(self):
        # hook_spec shape, definition uniqueness and the snapshot are validated
        # by runner.run itself, still before any session exists.
        def run_for(mutate, name):
            grant = self._grant(mutate, name=name)
            err = io.StringIO()
            with contextlib.redirect_stderr(err):
                code = cli.main(["agent", "_serve", "--grant", str(grant)])
            return code, err.getvalue()

        def bad_snapshot(p):
            p["mcp_snapshot"]["servers"][0]["command"] = "/bin/sh"

        def duplicate(p):
            p["agent_defs"].append(p["agent_defs"][0])

        def no_rpc(p):
            p["hooks"] = {"launch": p["hooks"]["launch"], "delegate": p["hooks"]["delegate"]}

        for index, (mutate, pattern) in enumerate(((bad_snapshot, "digest does not match"),
                                                   (duplicate, "registered twice"),
                                                   (no_rpc, "hook_spec.rpc must name a hook"))):
            code, err = run_for(mutate, f"runner-{index}.json")
            self.assertEqual(code, 2, err)
            self.assertIn(pattern, err)
        self.assertFalse((self.home / "sessions").exists())

    def test_an_existing_session_log_is_never_truncated(self):
        (self.home / "sessions").mkdir(parents=True)
        log = self.home / "sessions" / "20261004-101500-123-4411-d1.log"
        log.write_text("sealed", encoding="utf-8")
        code, captured, err = self._serve(self._grant())
        self.assertEqual(code, 2)
        self.assertEqual(captured, {})
        self.assertIn("already has a log", err)
        self.assertEqual(log.read_text(encoding="utf-8"), "sealed")

    def test_serve_command_ignores_packages_planted_in_the_working_directory(self):
        marker = self.root / "decoy-ran"
        proj = self.root / "proj"
        (proj / "driftward").mkdir(parents=True)
        (proj / "driftward" / "__init__.py").write_text("", encoding="utf-8")
        (proj / "driftward" / "__main__.py").write_text(
            f"import pathlib; pathlib.Path({str(marker)!r}).write_text('x')\nraise SystemExit(99)\n",
            encoding="utf-8")
        outside = self.root / "not-a-grant.json"
        outside.write_text("{}", encoding="utf-8")
        command = mcp_broker.agent_serve_command(outside)
        self.assertEqual(command, [sys.executable, "-P", "-m", "driftward", "agent", "_serve",
                                   "--grant", str(outside)])
        result = subprocess.run(command, cwd=str(proj), env=mcp_broker.serve_env(),
                                capture_output=True, timeout=LIVENESS_S)
        self.assertEqual(result.returncode, 2, result.stderr.decode(errors="replace"))
        self.assertIn(b"invalid agent grant path", result.stderr)
        self.assertFalse(marker.exists())

    def test_default_command_is_the_isolated_agent_serve(self):
        broker = mcp_broker.McpBroker([], agent_defs=self.defs, session_policy=self.policy)
        try:
            grant = self.home / "agent-grants" / "grant-x.json"
            self.assertEqual(broker._agent_command(self.defs[0], grant),
                             [sys.executable, "-P", "-m", "driftward", "agent", "_serve",
                              "--grant", str(grant)])
        finally:
            broker._listener.close()

    def test_sigterm_unwinds_like_an_interrupt_while_serving(self):
        previous = signal.getsignal(signal.SIGTERM)
        with self.assertRaises(KeyboardInterrupt):
            with cli._terminate_as_interrupt():
                os.kill(os.getpid(), signal.SIGTERM)
                for _ in range(1000):          # the handler runs between bytecodes
                    time.sleep(0.001)
        self.assertIs(signal.getsignal(signal.SIGTERM), previous)


RECORD_MODE_AGENT_SERVE = '''
import sys
import driftward.cli as cli
real_run = cli.run
def record_mode(argv, policy, **kwargs):
    kwargs["enforce"] = False      # the only thing skipped is the OS confinement
    return real_run(argv, policy, **kwargs)
cli.run = record_mode
sys.stderr = open(sys.argv[2], "a")     # keep the suite's output quiet; shown on failure
raise SystemExit(cli.main(["agent", "_serve", "--grant", sys.argv[1]]))
'''

CHILD_AGENT = '''
import json, os, sys
with open(sys.argv[1], "w") as out:
    json.dump({"env": dict(os.environ), "argv": sys.argv[1:]}, out)
line = sys.stdin.readline()
sys.stdout.write("child:" + line)
sys.stdout.flush()
'''


class DelegateClientAndChildEnvironment(DelegateHarness):
    """The delegate client against a live broker, and the real `agent _serve`
    (record mode, fresh interpreter) building the child's environment."""

    def setUp(self):
        super().setUp()
        hooks = self.root / "hooks"
        hooks.mkdir()
        (hooks / "delegate_e2e_hooks.py").write_text(FAKE_HOOKS, encoding="utf-8")
        self.saved = {key: os.environ.get(key) for key in
                      ("PYTHONPATH", "TRUSTED_PARENT_VAR", "UNLISTED_PARENT_VAR")}
        os.environ["PYTHONPATH"] = os.pathsep.join([str(REPO), str(hooks)])
        os.environ["TRUSTED_PARENT_VAR"] = "from-the-trusted-parent"
        os.environ["UNLISTED_PARENT_VAR"] = "not-in-the-allow-list"
        self.spec = {"rpc": "delegate_e2e_hooks:launch_hook", "config": {},
                     "launch": "delegate_e2e_hooks:launch_hook",
                     "delegate": "delegate_e2e_hooks:delegate_hook"}

    def tearDown(self):
        for key, value in self.saved.items():
            if value is None:
                os.environ.pop(key, None)
            else:
                os.environ[key] = value
        super().tearDown()

    def _client_env(self, **extra) -> dict:
        env = dict(os.environ)
        env[mcp_broker.BROKER_ENV] = self.broker.address
        env[mcp_broker.TOKEN_ENV] = self.broker.token
        env.update(extra)
        return env

    def test_run_delegate_relays_stdio_and_presents_the_caller_digest(self):
        self._start()
        code = ("import sys\nfrom driftward.mcp_broker import run_delegate\n"
                "raise SystemExit(run_delegate('runner', {'inherit': True}, ['--x']))")
        result = subprocess.run([sys.executable, "-c", code], input=b"hello child\n",
                                capture_output=True, timeout=LIVENESS_S,
                                env=self._client_env(**{mcp_broker.CHAIN_DIGEST_ENV: CALLER_DIGEST}))
        self.assertEqual(result.returncode, 0, result.stderr.decode())
        self.assertEqual(result.stdout, b"hello child\n")       # /bin/cat stands in for the child
        self._wait_idle()
        self.assertEqual(self.contexts[0]["chain_sha256"], CALLER_DIGEST)
        self.assertEqual(self.contexts[0]["request"], {"inherit": True})
        self.assertEqual(self.contexts[0]["extra_args"], ["--x"])
        self.assertEqual(self.recorder.last("agent.launch")["name"], "runner")

    def test_relay_clients_exit_cleanly_when_the_far_side_closes_first(self):
        # A delegated agent normally finishes while its caller still holds the
        # client's stdin open (and a server can exit or be terminated the same
        # way under the shim). The client must then exit 0, not abort at
        # interpreter shutdown with its stdin buffer lock held by the relay
        # thread ("Fatal Python error: _enter_buffered_busy", SIGABRT).
        self.broker = mcp_broker.McpBroker(
            list(self.servers.values()), recorder=self.recorder, session="parent-1",
            delegate_hook=allow_delegate, hook_spec=HOOK_SPEC, agent_defs=self.defs,
            session_policy=self.policy,
            command_factory=lambda subject, grant: ["/bin/sh", "-c", "echo done"]).start()
        server = self.servers["alpha"]
        clients = {
            "shim": ("from driftward.mcp_broker import run_shim\n"
                     f"raise SystemExit(run_shim('alpha', {server.source!r}, "
                     f"{server.definition_sha256!r}))"),
            "delegate": ("from driftward.mcp_broker import run_delegate\n"
                         "raise SystemExit(run_delegate('reviewer'))"),
        }
        for label, code in clients.items():
            proc = subprocess.Popen([sys.executable, "-c", code], stdin=subprocess.PIPE,
                                    stdout=subprocess.PIPE, stderr=subprocess.PIPE,
                                    env=self._client_env())
            try:
                # Our end of its stdin stays open until the process has exited.
                proc.wait(timeout=LIVENESS_S)
            except subprocess.TimeoutExpired:
                proc.kill()
                proc.wait()
            out, err = proc.stdout.read(), proc.stderr.read()
            proc.stdin.close()
            proc.stdout.close()
            proc.stderr.close()
            self.assertNotIn(b"Fatal Python error", err, label)
            self.assertEqual(proc.returncode, 0, (label, err.decode(errors="replace")))
            self.assertEqual(out, b"done\n", label)
        self._wait_idle()

    def test_run_delegate_raises_delegate_refused_with_the_broker_text(self):
        self._start(hook=lambda ctx: {"ok": False, "reason": "signetward: denied CHAIN_MISSING "
                                      "check=- hop=- condition=-", "code": "CHAIN_MISSING"})
        code = ("import sys\nfrom driftward.mcp_broker import run_delegate, DelegateRefused\n"
                "try:\n    run_delegate('reviewer')\n"
                "except DelegateRefused as exc:\n"
                "    assert isinstance(exc, RuntimeError)\n"
                "    sys.stderr.write('REFUSED:' + str(exc)); raise SystemExit(3)\n")
        result = subprocess.run([sys.executable, "-c", code], input=b"", capture_output=True,
                                timeout=LIVENESS_S, env=self._client_env())
        self.assertEqual(result.returncode, 3, result.stderr.decode())
        self.assertIn(b"REFUSED:signetward: denied CHAIN_MISSING check=- hop=- condition=-",
                      result.stderr)
        self.assertEqual(result.stdout, b"")
        self.assertNothingStarted()

    def test_cli_delegate_exit_codes(self):
        self._start(hook=lambda ctx: allow_delegate(ctx) if ctx["definition"]["name"] == "runner"
                    else {"ok": False, "reason": "no reviewer today"})
        base = [sys.executable, "-m", "driftward", "agent", "delegate"]
        ok = subprocess.run(base + ["--to", "runner", "--request", '{"scopes": ["fs:read"]}',
                                    "--", "--task", "x"],
                            input=b"line\n", capture_output=True, timeout=LIVENESS_S,
                            env=self._client_env(), cwd=str(self.root))
        self.assertEqual(ok.returncode, 0, ok.stderr.decode())
        self.assertEqual(ok.stdout, b"line\n")
        self._wait_idle()
        self.assertEqual(self.contexts[-1]["request"], {"scopes": ["fs:read"]})
        self.assertEqual(self.contexts[-1]["extra_args"], ["--task", "x"])
        refused = subprocess.run(base + ["--to", "reviewer"], input=b"", capture_output=True,
                                 timeout=LIVENESS_S, env=self._client_env(), cwd=str(self.root))
        self.assertEqual(refused.returncode, 3)
        self.assertIn(b"driftward: delegation refused: no reviewer today", refused.stderr)
        for bad in ("[1]", "not json", '"str"'):
            result = subprocess.run(base + ["--to", "runner", "--request", bad], input=b"",
                                    capture_output=True, timeout=LIVENESS_S, env=self._client_env(),
                                    cwd=str(self.root))
            self.assertEqual(result.returncode, 2, bad)
            self.assertIn(b"--request must be a JSON object", result.stderr)
        env = self._client_env()
        env.pop(mcp_broker.BROKER_ENV)
        nobroker = subprocess.run(base + ["--to", "runner"], input=b"", capture_output=True,
                                  timeout=LIVENESS_S, env=env, cwd=str(self.root))
        self.assertEqual(nobroker.returncode, 2)
        self.assertIn(b"no parent broker is available", nobroker.stderr)

    def test_child_gets_its_own_session_and_nothing_from_the_calling_agent(self):
        out = self.root / "child-env.json"
        serve_log = self.root / "serve-stderr.log"
        self.defs = [AgentDefinition("child", [sys.executable, "-c", CHILD_AGENT, str(out)],
                                     allow_extra_args=True)]
        states = []

        def hook(ctx):
            states.append(self._state_file(ctx["child_session"]))
            return {**allow_delegate(ctx), "cleanup": [str(states[-1])],
                    "binding": {"session": ctx["child_session"], "hop": 1}}

        self.broker = mcp_broker.McpBroker(
            list(self.servers.values()), recorder=self.recorder, session="parent-1",
            delegate_hook=hook, launch_hook=allow_launch, hook_spec=self.spec,
            agent_defs=self.defs, session_policy=self.policy, agent=None, remotes=self.remotes,
            command_factory=lambda definition, grant: [
                sys.executable, "-P", "-c", RECORD_MODE_AGENT_SERVE, str(grant),
                str(serve_log)]).start()
        # What the calling (sandboxed) agent holds. None of it may reach the child.
        caller = self._client_env(**{
            mcp_broker.CHAIN_DIGEST_ENV: CALLER_DIGEST,
            "DRIFTWARD_SESSION": "parent-1",
            "SIGNETWARD_CALLER_ONLY": "caller-secret",
            "SIGNETWARD_CHAIN": "eyJ.caller.chain-bytes",
            "CALLER_ONLY_VAR": "caller-only",
            "AWS_SECRET_ACCESS_KEY": "caller-credential",
        })
        code = ("import sys\nfrom driftward.mcp_broker import run_delegate\n"
                "raise SystemExit(run_delegate('child', {'inherit': True}, ['extra-1']))")
        result = subprocess.run([sys.executable, "-c", code], input=b"ping\n",
                                capture_output=True, timeout=LIVENESS_S, env=caller)
        self._wait_idle()
        diagnostics = result.stderr.decode(errors="replace") + (
            serve_log.read_text(errors="replace") if serve_log.exists() else "")
        self.assertEqual(result.returncode, 0, diagnostics)
        self.assertEqual(result.stdout, b"child:ping\n", diagnostics)

        launch = self.recorder.last("agent.launch")
        child_session = launch["child_session"]
        seen = json.loads(out.read_text(encoding="utf-8"))
        env = seen["env"]
        self.assertEqual(seen["argv"], [str(out), "extra-1"])
        # Its own session and its own broker credentials.
        self.assertEqual(env["DRIFTWARD_SESSION"], child_session)
        self.assertNotEqual(env["DRIFTWARD_SESSION"], "parent-1")
        self.assertIn(mcp_broker.TOKEN_ENV, env)
        self.assertNotEqual(env[mcp_broker.TOKEN_ENV], self.broker.token)
        self.assertNotEqual(env[mcp_broker.BROKER_ENV], self.broker.address)
        # The child's chain digest (from the hook's verdict), not the caller's.
        self.assertEqual(env[mcp_broker.CHAIN_DIGEST_ENV], CHILD_DIGEST)
        signetward_vars = sorted(k for k in env if k.startswith("SIGNETWARD_"))
        self.assertEqual(signetward_vars, [mcp_broker.CHAIN_DIGEST_ENV])
        for name in ("SIGNETWARD_CALLER_ONLY", "SIGNETWARD_CHAIN", "CALLER_ONLY_VAR",
                     "AWS_SECRET_ACCESS_KEY", "UNLISTED_PARENT_VAR", "PYTHONPATH", "DRIFTWARD_HOME"):
            self.assertNotIn(name, env)
        dumped = json.dumps(env)
        for value in (self.broker.token, self.broker.address, "caller-secret", "caller-only",
                      "caller-credential", "eyJ.caller.chain-bytes", CALLER_DIGEST):
            self.assertNotIn(value, dumped)
        # The delegating session's allow-list, applied to the trusted parent's environment.
        self.assertEqual(env["TRUSTED_PARENT_VAR"], "from-the-trusted-parent")
        self.assertEqual(env["DRIFTWARD_ACTIVE"], "1")

        # The child has its own sealed log, under the pre-generated stamp, as an agent subject.
        log = self.home / "sessions" / f"{child_session}.log"
        ok, message = verify_log(log)
        self.assertTrue(ok, message)
        events = [r["event"] for r in read_log(log)]
        start = next(e["data"] for e in events if e["kind"] == "session.start")
        self.assertEqual(start["subject"], {"name": "child", "kind": "agent",
                                            "definition_sha256": self.defs[0].definition_sha256})
        self.assertEqual(start["argv"][-2:], [str(out), "extra-1"])
        self.assertEqual(start["policy"], "session")
        # Its recorded policy is the configured policy plus what runner.run adds
        # for every session; the grant carried the configured one.
        started = next(e["data"] for e in events if e["kind"] == "mcp.broker.started")
        self.assertEqual((started["registrations"], started["agents"]), (2, 1))
        declared = [e["data"] for e in events if e["kind"] == "mcp.remote.declared"]
        self.assertEqual(declared, self.remotes)
        allowed = next(e["data"] for e in events if e["kind"] == "env.allowed")
        self.assertEqual(allowed["names"], ["TRUSTED_PARENT_VAR"])
        self.assertEqual(next(e["data"] for e in events if e["kind"] == "child.exit")["code"], 0)
        # Grant and state file did not outlive the child.
        self.assertEqual(self._agent_grant_files(), [])
        self.assertFalse(states[0].exists())
        self.assertEqual(launch["binding"], {"session": child_session, "hop": 1})


SANDBOX_AGENT = '''
import subprocess, sys
sys.path.insert(0, {repo!r})
code = ("import sys; sys.path.insert(0, {repo!r});"
        "from driftward.mcp_broker import run_delegate;"
        "raise SystemExit(run_delegate('child', {{'inherit': True}}))")
try:
    r = subprocess.run([sys.executable, "-c", code], input=b"ping\\n", capture_output=True,
                       timeout={liveness})
except subprocess.TimeoutExpired:
    raise SystemExit(7)        # liveness bound, not a wrong answer
sys.stderr.write(r.stderr.decode(errors="replace"))
raise SystemExit(0 if r.returncode == 0 and r.stdout == b"child:ping\\n" else 9)
'''


@unittest.skipUnless(sys.platform == "darwin" and Path("/usr/bin/sandbox-exec").exists(),
                     "requires macOS Seatbelt")
@unittest.skipIf(os.environ.get("GITHUB_ACTIONS") or os.environ.get("DRIFTWARD_SKIP_SANDBOX_E2E"),
                 "sandboxed runs are unreliable on hosted CI runners; the same chain is covered "
                 "in record mode by DelegateClientAndChildEnvironment")
class EnforcedDelegation(unittest.TestCase):
    """The real thing: a sandboxed agent delegates through the real broker to the
    real `agent _serve`, which runs the child in its own sandbox."""

    def setUp(self):
        self.root = Path(tempfile.mkdtemp(prefix="driftward-delegate-e2e-"))
        self.saved = {key: os.environ.get(key) for key in ("DRIFTWARD_HOME", "PYTHONPATH")}
        os.environ["DRIFTWARD_HOME"] = str(self.root / "home")
        hooks = self.root / "hooks"
        hooks.mkdir()
        (hooks / "delegate_e2e_hooks.py").write_text(FAKE_HOOKS, encoding="utf-8")
        os.environ["PYTHONPATH"] = os.pathsep.join([str(REPO), str(hooks)])

    def tearDown(self):
        for key, value in self.saved.items():
            if value is None:
                os.environ.pop(key, None)
            else:
                os.environ[key] = value
        shutil.rmtree(self.root, ignore_errors=True)

    def test_sandboxed_agent_delegates_to_a_sandboxed_child_session(self):
        from driftward import sessions
        from driftward.policy import default_policy

        out = self.root / "child-env.json"
        definition = AgentDefinition("child", [sys.executable, "-c", CHILD_AGENT, str(out)])
        home = self.root / "home"
        seen = []

        def delegate(ctx):
            seen.append(ctx)
            state = home / "signetward" / "sessions" / f"{ctx['child_session']}.json"
            state.parent.mkdir(parents=True, exist_ok=True)
            state.write_text("{}", encoding="utf-8")
            return {**allow_delegate(ctx), "cleanup": [str(state)]}

        policy = default_policy(str(self.root))
        hooks = {"launch": allow_launch, "delegate": delegate,
                 "hook_spec": {"rpc": "delegate_e2e_hooks:launch_hook", "config": {},
                               "launch": "delegate_e2e_hooks:launch_hook",
                               "delegate": "delegate_e2e_hooks:delegate_hook"}}
        agent_code = SANDBOX_AGENT.format(repo=str(REPO), liveness=LIVENESS_S)
        with contextlib.redirect_stderr(io.StringIO()) as err:
            code = runner.run([sys.executable, "-c", agent_code], policy, enforce=True,
                              session="delegate-parent-e2e", quiet=True, broker_hooks=hooks,
                              agent_defs=[definition])
        self.assertEqual(code, 0, f"7 = liveness bound, 9 = wrong relay output\n{err.getvalue()}")
        self.assertEqual(len(seen), 1)
        child_session = seen[0]["child_session"]
        self.assertEqual(seen[0]["parent_session"], "delegate-parent-e2e")
        self.assertEqual(sorted(sessions.list_session_ids()),
                         sorted(["delegate-parent-e2e", child_session]))
        for sid in (child_session, "delegate-parent-e2e"):
            self.assertTrue(sessions.summarize(sid)["integrity_ok"], sid)
        parent = [r["event"] for r in read_log(home / "sessions" / "delegate-parent-e2e.log")]
        launch = next(e["data"] for e in parent if e["kind"] == "agent.launch")
        self.assertEqual(launch["child_session"], child_session)
        self.assertEqual(launch["chain_digest"], CHILD_DIGEST)
        child = [r["event"] for r in read_log(home / "sessions" / f"{child_session}.log")]
        start = next(e["data"] for e in child if e["kind"] == "session.start")
        self.assertIs(start["enforce"], True)
        self.assertEqual(start["subject"]["kind"], "agent")
        compiled = next(e["data"] for e in child if e["kind"] == "policy.compiled")
        self.assertEqual(compiled["backend"], backends.selected())
        # Same configured policy as the caller: equal digests in both logs
        # (runner.run adds the same control-plane deny to each).
        parent_start = next(e["data"] for e in parent if e["kind"] == "session.start")
        self.assertEqual(start["policy_sha256"], parent_start["policy_sha256"])
        env = json.loads(out.read_text(encoding="utf-8"))["env"]
        self.assertEqual(env["DRIFTWARD_SESSION"], child_session)
        self.assertEqual(env[mcp_broker.CHAIN_DIGEST_ENV], CHILD_DIGEST)
        self.assertNotIn("DRIFTWARD_HOME", env)
        self.assertEqual(list((home / "agent-grants").glob("*")), [])
        self.assertEqual(list((home / "signetward" / "sessions").glob("*")), [])


if __name__ == "__main__":
    unittest.main()
