"""Broker launch hook, grant hooks/binding, op dispatch, kill(), policy
extensions and the compiled-profile digest (PR-3, M0 scope)."""

from __future__ import annotations

import hashlib
import json
import os
import random
import shutil
import socket
import subprocess
import sys
import tempfile
import time
import unittest
from pathlib import Path
from unittest import mock

sys.path.insert(0, str(Path(__file__).resolve().parent.parent))
sys.path.insert(0, str(Path(__file__).resolve().parent))
import _support  # noqa: E402,F401  (private suite home; shared liveness bound)

from driftward import backends, mcp, mcp_broker, policy as policy_mod, runner
from driftward.policy import Policy, PolicyError


class FakeRecorder:
    def __init__(self):
        self.events: list[tuple[str, dict]] = []

    def emit(self, kind: str, data: dict) -> str:
        self.events.append((kind, json.loads(json.dumps(data))))
        return hashlib.sha256(json.dumps([kind, data], sort_keys=True).encode()).hexdigest()

    def kinds(self) -> list[str]:
        return [kind for kind, _ in self.events]

    def last(self, kind: str) -> dict:
        return next(data for k, data in reversed(self.events) if k == kind)


def _handshake(address: str, request: dict, *, keep_open: bool = False):
    """Speak the broker's line protocol directly; returns (reply, socket|None)."""
    host, _, port = address.rpartition(":")
    conn = socket.create_connection((host, int(port)), timeout=_support.LIVENESS_S)
    conn.sendall(json.dumps(request).encode("utf-8") + b"\n")
    reply = json.loads(mcp_broker._recv_line(conn).decode("utf-8"))
    if keep_open and reply.get("ok"):
        conn.settimeout(_support.LIVENESS_S)
        return reply, conn
    conn.close()
    return reply, None


class BrokerHarness(unittest.TestCase):
    """A real broker on loopback, /bin/cat standing in for `_serve`."""

    def setUp(self):
        self.root = Path(tempfile.mkdtemp(prefix="driftward-broker-hooks-"))
        self.old_home = os.environ.get("DRIFTWARD_HOME")
        os.environ["DRIFTWARD_HOME"] = str(self.root / "driftward-home")
        self.source = self.root / ".mcp.json"
        self.servers = {}
        for name in ("alpha", "beta"):
            server = mcp.McpServer(name=name, command="/bin/cat", env={"SECRET": "value"},
                                   source=str(self.source.resolve()), wrapped=True)
            server.wrapped_definition = server.definition_sha256
            self.servers[name] = server
        self.recorder = FakeRecorder()
        self.grants: list[dict] = []
        self.launched: list[str] = []
        self.broker = None

    def tearDown(self):
        if self.broker is not None:
            self.broker.close()
        if self.old_home is None:
            os.environ.pop("DRIFTWARD_HOME", None)
        else:
            os.environ["DRIFTWARD_HOME"] = self.old_home
        shutil.rmtree(self.root, ignore_errors=True)

    def _factory(self, server, grant):
        # Runs before the reply and the Popen: the one moment the grant exists.
        self.grants.append(json.loads(grant.read_text(encoding="utf-8")))
        self.launched.append(server.name)
        return ["/bin/cat"]

    def _start(self, **kwargs) -> mcp_broker.McpBroker:
        self.broker = mcp_broker.McpBroker(list(self.servers.values()), recorder=self.recorder,
                                           command_factory=self._factory, **kwargs).start()
        return self.broker

    def _request(self, name="alpha", **extra) -> dict:
        server = self.servers[name]
        return {"token": self.broker.token, "name": name, "source": server.source,
                "definition": server.definition_sha256, **extra}

    def _launch(self, name="alpha", **extra):
        reply, conn = _handshake(self.broker.address, self._request(name, **extra), keep_open=True)
        if conn is not None:
            # Round-trip one line through /bin/cat so the process is provably up
            # and the launch event has been emitted before we return.
            conn.sendall(b"ping\n")
            self.assertEqual(mcp_broker._recv_line(conn), b"ping")
        return reply, conn

    def _finish(self, conn):
        conn.shutdown(socket.SHUT_WR)
        self.assertEqual(conn.recv(1), b"")
        conn.close()
        # The launch event is emitted by the handler thread between Popen and
        # wait; only once that thread has finished is every record in place.
        deadline = time.monotonic() + _support.LIVENESS_S
        while time.monotonic() < deadline:
            with self.broker._client_lock:
                if not self.broker._client_threads:
                    return
            time.sleep(0.01)
        self.fail("broker client thread did not finish")


HOOK_SPEC = {"rpc": "signetward.pep:rpc", "config": {"servers": {"alpha": {"tools": ["read"]}}}}


class GrantHooksAndBinding(BrokerHarness):
    def test_grant_carries_hooks_and_binding_and_still_validates(self):
        binding = {"session": "parent-1", "chain_digest": "a" * 64, "leaf": "tok", "hook_version": 1}
        self._start(hook_spec=HOOK_SPEC, session="parent-1",
                    launch_hook=lambda ctx: {"ok": True, "reason": None, "binding": binding})
        reply, conn = self._launch(chain_sha256="a" * 64)
        self.assertEqual(reply, {"ok": True})
        self._finish(conn)

        grant = self.grants[0]
        self.assertEqual(grant["hooks"], HOOK_SPEC)
        self.assertEqual(grant["binding"], binding)
        self.assertEqual(grant["chain_sha256"], "a" * 64)
        self.assertEqual(grant["env"], {"SECRET": "value"})
        # The definition digest is over the server's identity only, so the extra
        # keys neither break nor influence it, and from_grant ignores them.
        restored = mcp.McpServer.from_grant(grant)
        self.assertEqual(restored.definition_sha256, self.servers["alpha"].definition_sha256)
        self.assertEqual(restored.launch_command(), ["/bin/cat"])
        with self.assertRaisesRegex(ValueError, "digest does not match"):
            mcp.McpServer.from_grant({**grant, "args": ["--tampered"]})
        # Grants never outlive the server process.
        self.assertEqual(list((self.root / "driftward-home" / "mcp-grants").glob("*.json")), [])

    def test_hook_spec_alone_is_written_so_the_rpc_hook_works_without_a_launch_gate(self):
        self._start(hook_spec=HOOK_SPEC)
        reply, conn = self._launch()
        self.assertEqual(reply, {"ok": True})
        self._finish(conn)
        self.assertEqual(self.grants[0]["hooks"], HOOK_SPEC)
        self.assertIsNone(self.grants[0]["binding"])
        self.assertIsNone(self.grants[0]["chain_sha256"])

    def test_without_hooks_the_grant_and_events_are_as_before(self):
        self._start()
        reply, conn = self._launch()
        self.assertEqual(reply, {"ok": True})
        self._finish(conn)
        self.assertEqual(self.grants[0], self.servers["alpha"].to_grant())
        self.assertNotIn("hooks", self.grants[0])
        launch = self.recorder.last("mcp.broker.launch")
        self.assertEqual(launch, {"name": "alpha",
                                  "definition_sha256": self.servers["alpha"].definition_sha256,
                                  "chain_digest": None, "binding": None})

    def test_grant_hooks_block_is_what_serve_reads(self):
        # PR-2's `_serve` resolves exactly {"hooks": {"rpc", "config"}, "binding"}.
        import driftward.cli as cli
        self._start(hook_spec={"rpc": f"{__name__}:allow_launch", "config": {"k": 1}},
                    launch_hook=lambda ctx: {"ok": True, "reason": None, "binding": {"b": 2}})
        reply, conn = self._launch()
        self.assertTrue(reply["ok"])
        self._finish(conn)
        hook, binding, config = cli._grant_hooks(self.grants[0])
        self.assertIs(hook, allow_launch)
        self.assertEqual(binding, {"b": 2})
        self.assertEqual(config, {"k": 1})


def allow_launch(ctx):
    return {"ok": True, "reason": None, "binding": None}


class LaunchHook(BrokerHarness):
    def test_denial_reaches_the_shim_and_the_log_with_the_presented_digest(self):
        seen = []

        def hook(ctx):
            seen.append(ctx)
            return {"ok": False, "reason": "chain rejected: BINDING_MISMATCH at hop 1",
                    "binding": None}

        self._start(launch_hook=hook, hook_spec=HOOK_SPEC, session="parent-7")
        reply, _ = self._launch(chain_sha256="b" * 64, chain=["t0", "t1"])
        self.assertEqual(reply, {"ok": False, "error": "chain rejected: BINDING_MISMATCH at hop 1"})
        self.assertEqual(self.launched, [])
        self.assertEqual(self.grants, [])
        denied = self.recorder.last("mcp.broker.denied")
        self.assertEqual(denied, {"reason": "chain rejected: BINDING_MISMATCH at hop 1",
                                  "op": "mcp", "chain_digest": "b" * 64})
        self.assertNotIn("mcp.broker.launch", self.recorder.kinds())
        # The context is exactly the published LaunchContext.
        self.assertEqual(set(seen[0]), {"server", "chain_sha256", "chain", "parent_session", "token_ok"})
        self.assertEqual(seen[0]["server"], self.servers["alpha"].to_grant())
        self.assertEqual(seen[0]["chain_sha256"], "b" * 64)
        self.assertEqual(seen[0]["chain"], ["t0", "t1"])
        self.assertEqual(seen[0]["parent_session"], "parent-7")
        self.assertIs(seen[0]["token_ok"], True)

    def test_allow_with_binding_is_recorded_on_the_launch_event(self):
        binding = {"session": "parent-7", "chain_digest": "c" * 64, "leaf": "tok", "hook_version": 1}
        self._start(launch_hook=lambda ctx: {"ok": True, "reason": None, "binding": binding},
                    session="parent-7")
        reply, conn = self._launch(chain_sha256="c" * 64)
        self.assertEqual(reply, {"ok": True})
        self._finish(conn)
        launch = self.recorder.last("mcp.broker.launch")
        self.assertEqual(launch["chain_digest"], "c" * 64)
        self.assertEqual(launch["binding"], binding)
        self.assertEqual(launch["name"], "alpha")
        self.assertEqual(self.launched, ["alpha"])

    def test_absent_chain_is_recorded_as_null_not_omitted(self):
        self._start(launch_hook=lambda ctx: {"ok": True, "reason": None, "binding": None})
        reply, conn = self._launch()
        self.assertTrue(reply["ok"])
        self._finish(conn)
        launch = self.recorder.last("mcp.broker.launch")
        self.assertIn("chain_digest", launch)
        self.assertIsNone(launch["chain_digest"])
        self.assertIsNone(launch["binding"])

    def test_hook_exception_fails_closed(self):
        def hook(ctx):
            raise RuntimeError("revocation list unreadable")

        self._start(launch_hook=hook)
        reply, _ = self._launch()
        self.assertFalse(reply["ok"])
        self.assertIn("launch hook failed: RuntimeError: revocation list unreadable", reply["error"])
        self.assertEqual(self.launched, [])
        self.assertEqual(self.recorder.last("mcp.broker.denied")["op"], "mcp")

    def test_malformed_verdicts_fail_closed(self):
        verdicts = [None, "ok", {}, {"ok": 1}, {"ok": "true"}, {"ok": None},
                    {"ok": True, "binding": "not-a-dict"}, {"ok": True, "binding": ["x"]}, []]
        current = {}

        def hook(ctx):
            return current["verdict"]

        self._start(launch_hook=hook)
        for verdict in verdicts:
            current["verdict"] = verdict
            reply, _ = self._launch()
            self.assertFalse(reply["ok"], verdict)
            self.assertIn("malformed", reply["error"], verdict)
        self.assertEqual(self.launched, [])

    def test_deny_without_reason_still_denies(self):
        self._start(launch_hook=lambda ctx: {"ok": False, "reason": "", "binding": None})
        reply, _ = self._launch()
        self.assertEqual(reply, {"ok": False, "error": "launch denied by hook"})

    def test_hook_runs_only_for_registered_definitions(self):
        calls = []
        self._start(launch_hook=lambda ctx: calls.append(ctx) or {"ok": True, "binding": None})
        reply, _ = self._launch(definition="0" * 64)
        self.assertFalse(reply["ok"])
        self.assertIn("not registered", reply["error"])
        self.assertEqual(calls, [])
        reply, _ = self._launch(token="wrong")
        self.assertIn("authentication failed", reply["error"])
        self.assertEqual(calls, [])
        # Nothing about an unauthenticated handshake is parsed: op stays null.
        self.assertIsNone(self.recorder.last("mcp.broker.denied")["op"])


class OpDispatch(BrokerHarness):
    def test_delegate_is_refused_in_this_version(self):
        calls = []
        self._start(launch_hook=lambda ctx: calls.append(ctx) or {"ok": True, "binding": None},
                    delegate_hook=lambda ctx: calls.append(ctx) or {"ok": True})
        request = {"token": self.broker.token, "op": "delegate", "to": "agent/reviewer",
                   "scopes": ["github:repo.read"], "chain_sha256": "d" * 64}
        reply, _ = _handshake(self.broker.address, request)
        self.assertEqual(reply, {"ok": False,
                                 "error": "delegation is not available in this Driftward version"})
        self.assertEqual(calls, [])
        self.assertEqual(self.launched, [])
        self.assertEqual(self.recorder.last("mcp.broker.denied"),
                         {"reason": "delegation is not available in this Driftward version",
                          "op": "delegate", "chain_digest": "d" * 64})

    def test_unknown_or_non_string_ops_are_refused(self):
        self._start()
        for op in ("launch", "", 7, {"op": "mcp"}, ["mcp"]):
            reply, _ = self._launch(op=op)
            self.assertFalse(reply["ok"], op)
            self.assertIn("unknown MCP broker op", reply["error"])
            self.assertIsNone(self.recorder.last("mcp.broker.denied")["op"])
        self.assertEqual(self.launched, [])

    def test_explicit_mcp_op_and_null_op_are_the_default(self):
        self._start()
        for extra in ({"op": "mcp"}, {"op": None}, {}):
            reply, conn = self._launch(**extra)
            self.assertEqual(reply, {"ok": True}, extra)
            self._finish(conn)
        self.assertEqual(self.launched, ["alpha"] * 3)

    def test_chain_fields_must_be_well_typed(self):
        self._start()
        for extra in ({"chain_sha256": 5}, {"chain_sha256": ["x"]}, {"chain": "t0"},
                      {"chain": [1, 2]}, {"chain": {"t": 1}}, {"chain": ["t0", None]}):
            reply, _ = self._launch(**extra)
            self.assertFalse(reply["ok"], extra)
            self.assertIn("chain", reply["error"])
        self.assertEqual(self.launched, [])
        # Empty digest means "none presented"; an empty chain list is passed as is.
        seen = []
        self.broker.close()
        self.recorder = FakeRecorder()
        self._start(launch_hook=lambda ctx: seen.append(ctx) or {"ok": True, "binding": None})
        reply, conn = self._launch(chain_sha256="", chain=[])
        self.assertTrue(reply["ok"])
        self._finish(conn)
        self.assertIsNone(seen[0]["chain_sha256"])
        self.assertEqual(seen[0]["chain"], [])

    def test_non_object_handshake_is_refused_with_a_reply(self):
        self._start()
        host, _, port = self.broker.address.rpartition(":")
        conn = socket.create_connection((host, int(port)), timeout=_support.LIVENESS_S)
        conn.sendall(b'["not", "an", "object"]\n')
        reply = json.loads(mcp_broker._recv_line(conn).decode("utf-8"))
        conn.close()
        self.assertFalse(reply["ok"])
        self.assertIn("JSON object", reply["error"])


class KillByName(BrokerHarness):
    def test_kill_name_terminates_only_that_server(self):
        self._start()
        _, alpha = self._launch("alpha")
        _, beta = self._launch("beta")
        self.assertEqual(self.broker.kill("alpha"), 1)
        # alpha's cat is gone: its socket reaches EOF once the handler closes it.
        self.assertEqual(alpha.recv(1), b"")
        alpha.close()
        # beta is untouched and still echoing.
        beta.sendall(b"still here\n")
        self.assertEqual(mcp_broker._recv_line(beta), b"still here")
        self.assertEqual(self.broker.kill("nobody"), 0)
        self.assertEqual(self.broker.kill("alpha"), 0)
        self._finish(beta)

    def test_kill_without_name_terminates_everything_and_close_still_works(self):
        self._start()
        _, alpha = self._launch("alpha")
        _, beta = self._launch("beta")
        self.assertEqual(self.broker.kill(), 2)
        self.assertEqual(alpha.recv(1), b"")
        self.assertEqual(beta.recv(1), b"")
        alpha.close()
        beta.close()
        self.broker.close()
        self.assertEqual(self.recorder.kinds().count("mcp.broker.stopped"), 1)
        self.broker = None


class ShimChainForwarding(BrokerHarness):
    def test_run_shim_presents_chain_digest_from_env(self):
        seen = []
        self._start(launch_hook=lambda ctx: seen.append(ctx) or {"ok": True, "binding": None})
        server = self.servers["alpha"]
        env = dict(os.environ)
        env[mcp_broker.BROKER_ENV] = self.broker.address
        env[mcp_broker.TOKEN_ENV] = self.broker.token
        env[mcp_broker.CHAIN_DIGEST_ENV] = "e" * 64
        code = ("from driftward.mcp_broker import run_shim; "
                f"raise SystemExit(run_shim('alpha', {server.source!r}, {server.definition_sha256!r}))")
        result = subprocess.run([sys.executable, "-c", code], input=b"hello\n",
                                capture_output=True, env=env, timeout=_support.LIVENESS_S)
        self.assertEqual(result.returncode, 0, result.stderr.decode())
        self.assertEqual(result.stdout, b"hello\n")
        self.assertEqual(seen[0]["chain_sha256"], "e" * 64)
        env.pop(mcp_broker.CHAIN_DIGEST_ENV)
        result = subprocess.run([sys.executable, "-c", code], input=b"again\n",
                                capture_output=True, env=env, timeout=_support.LIVENESS_S)
        self.assertEqual(result.returncode, 0, result.stderr.decode())
        self.assertIsNone(seen[1]["chain_sha256"])


class HookValidation(unittest.TestCase):
    def test_unknown_hook_names_are_refused_so_a_typo_cannot_disable_the_gate(self):
        with self.assertRaisesRegex(ValueError, "unknown broker hook"):
            mcp_broker.split_hooks({"lanch": lambda ctx: {"ok": True}})
        with self.assertRaisesRegex(ValueError, "mapping"):
            mcp_broker.split_hooks(["launch"])
        self.assertEqual(mcp_broker.split_hooks(None), (None, None, None))
        launch = lambda ctx: {"ok": True}  # noqa: E731
        self.assertEqual(mcp_broker.split_hooks({"launch": launch, "hook_spec": HOOK_SPEC}),
                         (launch, None, HOOK_SPEC))

    def test_hook_spec_shape_is_enforced(self):
        bad = [
            "signetward.pep:rpc",                       # not a mapping
            {"config": {"x": 1}},                       # no rpc: `_serve` would install nothing
            {"rpc": "no-colon"}, {"rpc": "a:b c"}, {"rpc": "a.:b"}, {"rpc": 3},
            {"rpc": "signetward.pep:rpc", "config": ["x"]},
            {"rpc": "signetward.pep:rpc", "config": {"key": object()}},  # not serialisable
        ]
        servers: list = []
        for spec in bad:
            with self.assertRaises(ValueError, msg=repr(spec)):
                mcp_broker.McpBroker(servers, hook_spec=spec)
        for hooks in ({"launch": "not-callable"}, {"delegate": 3}):
            with self.assertRaisesRegex(ValueError, "callable"):
                mcp_broker.split_hooks(hooks)
        with self.assertRaisesRegex(ValueError, "callable"):
            mcp_broker.McpBroker(servers, launch_hook="nope")
        with self.assertRaisesRegex(ValueError, "session"):
            mcp_broker.McpBroker(servers, session=42)
        good = mcp_broker.McpBroker(servers, hook_spec={"rpc": "pkg.mod:attr.inner", "config": None,
                                                        "future": "kept"})
        try:
            self.assertEqual(good._hook_spec, {"rpc": "pkg.mod:attr.inner", "config": None,
                                               "future": "kept"})
        finally:
            good._listener.close()


class RunnerPlumbing(unittest.TestCase):
    def setUp(self):
        self.root = Path(tempfile.mkdtemp(prefix="driftward-broker-runner-"))
        self.old_home = os.environ.get("DRIFTWARD_HOME")
        os.environ["DRIFTWARD_HOME"] = str(self.root / "home")

    def tearDown(self):
        if self.old_home is None:
            os.environ.pop("DRIFTWARD_HOME", None)
        else:
            os.environ["DRIFTWARD_HOME"] = self.old_home
        shutil.rmtree(self.root, ignore_errors=True)

    def test_broker_hooks_and_session_reach_start_for_configs(self):
        captured = {}

        def fake_start(configs, **kwargs):
            captured["configs"] = configs
            captured.update(kwargs)
            return None

        hooks = {"launch": allow_launch, "hook_spec": HOOK_SPEC}
        with mock.patch.object(mcp_broker, "start_for_configs", fake_start):
            code = runner.run(["/usr/bin/true"], Policy(name="t"), enforce=False, quiet=True,
                              session="broker-hooks-1", broker_hooks=hooks,
                              mcp_configs=[str(self.root / "x.json")])
        self.assertEqual(code, 0)
        self.assertEqual(captured["configs"], [str(self.root / "x.json")])
        self.assertIs(captured["hooks"], hooks)
        self.assertEqual(captured["session"], "broker-hooks-1")
        self.assertEqual(captured["recorder"].__class__.__name__, "Recorder")

    def test_malformed_broker_hooks_fail_before_any_session_is_recorded(self):
        with self.assertRaisesRegex(ValueError, "unknown broker hook"):
            runner.run(["/usr/bin/true"], Policy(name="t"), enforce=False, quiet=True,
                       broker_hooks={"lanch": allow_launch})
        self.assertFalse((self.root / "home" / "sessions").exists())

    def test_start_for_configs_builds_a_broker_with_the_hooks(self):
        cfg = self.root / "mcp.json"
        doc = {"mcpServers": {"demo": {"command": "/bin/cat"}}}
        wrapped, _ = mcp.transform_config(doc, wrap=True, config=cfg)
        cfg.write_text(json.dumps(wrapped), encoding="utf-8")
        recorder = FakeRecorder()
        broker = mcp_broker.start_for_configs(
            [str(cfg)], recorder=recorder, session="s-1",
            hooks={"launch": allow_launch, "delegate": allow_launch, "hook_spec": HOOK_SPEC})
        try:
            self.assertIsNotNone(broker)
            self.assertIs(broker._launch_hook, allow_launch)
            self.assertIs(broker._delegate_hook, allow_launch)
            self.assertEqual(broker._hook_spec, HOOK_SPEC)
            self.assertEqual(broker.session, "s-1")
            # An explicit launch_hook wins over the map's "launch".
            other = mcp_broker.start_for_configs([str(cfg)], hooks={"launch": allow_launch},
                                                 launch_hook=lambda ctx: {"ok": False})
            try:
                self.assertIsNot(other._launch_hook, allow_launch)
            finally:
                other.close()
        finally:
            broker.close()


class PolicyExtensions(unittest.TestCase):
    EXT = {"signetward": {"servers": {"github": {"tools": ["get_issue", "list_issues"],
                                                 "resources": True, "prompts": False}},
                          "mode": "allow-list"}}

    def test_json_round_trip_preserves_extensions_verbatim(self):
        doc = {"name": "p", "extensions": self.EXT}
        pol = policy_mod.loads(json.dumps(doc))
        self.assertEqual(pol.extensions, self.EXT)
        self.assertEqual(pol.to_dict()["extensions"], self.EXT)
        self.assertEqual(policy_mod.loads(json.dumps({"name": "p"})).extensions, {})
        self.assertEqual(policy_mod.loads(json.dumps({"name": "p", "extensions": None})).extensions, {})

    def test_yaml_round_trip_preserves_structure(self):
        text = "\n".join([
            "name: p",
            "extensions:",
            "  signetward:",
            "    servers:",
            "      github:",
            "        tools: [get_issue, list_issues]",
            "        resources: true",
            "        prompts: false",
            '    mode: "allow-list"  # quoted: a comment follows',
            "    note: \"a: b\"",
        ])
        pol = policy_mod.loads(text)
        expected = json.loads(json.dumps(self.EXT))
        expected["signetward"]["note"] = "a: b"
        self.assertEqual(pol.extensions, expected)
        again = policy_mod.loads(policy_mod.to_yaml(pol))
        self.assertEqual(again.extensions, expected)
        self.assertEqual(policy_mod.to_yaml(again), policy_mod.to_yaml(pol))
        with self.assertRaisesRegex(PolicyError, "JSON policy"):
            policy_mod.to_yaml(Policy(name="p", extensions={"x": 'has "quotes"'}))

    def test_to_yaml_refuses_values_the_subset_would_retype(self):
        # The subset reads numbers back as strings and `{}` as the string "{}";
        # writing them would silently change the digest on a rewrite, so they
        # are refused loudly, like quotes and newlines already were.
        for ext, pattern in (({"s": {"n": 5}}, "no numbers"),
                             ({"s": {"f": 1.5}}, "no numbers"),
                             ({"s": {"empty": {}}}, "empty mapping"),
                             ({"s": {"nested": [["a"]]}}, "JSON policy"),
                             ({"s": {"rows": [{"a": 1}]}}, "JSON policy"),
                             ({"s": {"q": "it's"}}, "quotes"),
                             ({"s": {"crlf": "a\rb"}}, "newlines"),
                             ({"a:b": "x"}, "key"), ({"-dash": "x"}, "key"), ({" lead": "x"}, "key"),
                             ({"with#hash": "x"}, "key"), ({'quo"te': "x"}, "key"), ({"": "x"}, "key")):
            with self.assertRaisesRegex(PolicyError, pattern, msg=repr(ext)):
                policy_mod.to_yaml(Policy(name="p", extensions=ext))
        # Booleans and null are not numbers and still round-trip.
        pol = Policy(name="p", extensions={"s": {"on": True, "off": False, "none": None, "empty_list": []}})
        self.assertEqual(policy_mod.loads(policy_mod.to_yaml(pol)).extensions, pol.extensions)

    def test_yaml_round_trip_is_exact_or_refused(self):
        """For every extensions value to_yaml accepts, loads(to_yaml(p)) is equal
        and the digest unchanged; everything else raises PolicyError."""
        rng = random.Random(20261003)
        strings = ["plain", "with space", "a: b", "a # b", "", "   ", "true", "False", "null", "~",
                   "None", "123", "1.10", "-7", "[a, b]", "- item", "{}", "tab\there", "ünïcödé",
                   "x/y/*.txt", " padded ", "trailing ", "colon:end", "hash#inside", "it's",
                   'has "quotes"', "new\nline", "a\rb"]
        keys = ["alpha", "beta_2", "with space", "CamelCase", "123", "a:b", "x#y", "-dash", " lead",
                "trail ", "", 'quo"te', "it's"]

        def scalar():
            roll = rng.random()
            if roll < 0.6:
                return rng.choice(strings)
            if roll < 0.8:
                return rng.choice([True, False, None])
            return rng.choice([rng.randint(-9, 9), rng.random() * 10, 0, 1.0])

        def value(depth):
            roll = rng.random()
            if depth > 2 or roll < 0.5:
                return scalar()
            if roll < 0.7:
                return [value(depth + 1) if rng.random() < 0.15 else scalar()
                        for _ in range(rng.randint(0, 3))]
            return {rng.choice(keys): value(depth + 1) for _ in range(rng.randint(0, 3))}

        def needs_json(node, top=False) -> bool:
            if isinstance(node, dict):
                if not node and not top:
                    return True
                return any(not isinstance(k, str) or k != k.strip() or not k.strip()
                           or any(ch in k for ch in ":#\"'\n\r") or k.startswith("-")
                           or needs_json(v) for k, v in node.items())
            if isinstance(node, list):
                return any(isinstance(item, (list, dict)) or needs_json(item) for item in node)
            if isinstance(node, bool) or node is None:
                return False
            if isinstance(node, (int, float)):
                return True
            return any(ch in node for ch in "\"'\n\r")

        accepted = refused = 0
        for _ in range(1500):
            ext = {rng.choice(keys): value(1) for _ in range(rng.randint(1, 3))}
            pol = Policy(name="p", extensions=ext)
            try:
                text = policy_mod.to_yaml(pol)
            except PolicyError:
                self.assertTrue(needs_json(ext, top=True), ext)
                refused += 1
                continue
            self.assertFalse(needs_json(ext, top=True), ext)
            back = policy_mod.loads(text)
            self.assertEqual(back.extensions, ext, text)
            self.assertEqual(runner._policy_digest(back), runner._policy_digest(pol))
            self.assertEqual(policy_mod.to_yaml(back), text)
            accepted += 1
        self.assertGreater(accepted, 80)
        self.assertGreater(refused, 80)

    def test_policy_without_extensions_digests_to_the_pre_0_3_value(self):
        # Pinned against driftward/policy.py as of 0.2.0-alpha.2 (before the
        # field existed): a policy nobody edited must keep its policy_sha256,
        # or every signed baseline reports an identity change on upgrade.
        self.assertEqual(runner._policy_digest(policy_mod.loads("name: t")),
                         "519875839f5a0a940150fa62e3e1e5ff268085b4a935e4677fd963f25f4a9a48")
        self.assertEqual(runner._policy_digest(policy_mod.default_policy("/work")),
                         "e5642b3d13249d1de141726e35bf95d50cead58169ee2627e3c3a81de78de51e")
        self.assertEqual(runner._policy_digest(Policy()),
                         "d1b373332d0da77cfd9d4408508c813671c861d2e1f099bec8245c86a25e519f")
        self.assertNotIn("extensions", Policy(name="t").to_dict())
        self.assertNotIn("extensions", policy_mod.loads('{"name": "t", "extensions": {}}').to_dict())
        self.assertEqual(Policy(name="t", extensions=self.EXT).to_dict()["extensions"], self.EXT)

    def test_non_mapping_extensions_are_rejected(self):
        for bad in ('{"name": "p", "extensions": "signetward"}',
                    '{"name": "p", "extensions": ["a"]}',
                    "name: p\nextensions: yes\n"):
            with self.assertRaisesRegex(PolicyError, "extensions must be a mapping"):
                policy_mod.loads(bad)

    def test_extensions_are_covered_by_policy_sha256(self):
        base = Policy(name="p")
        changed = Policy(name="p", extensions=self.EXT)
        self.assertNotEqual(runner._policy_digest(base), runner._policy_digest(changed))
        tweaked = json.loads(json.dumps(self.EXT))
        tweaked["signetward"]["servers"]["github"]["tools"].append("delete_repository")
        self.assertNotEqual(runner._policy_digest(changed),
                            runner._policy_digest(Policy(name="p", extensions=tweaked)))
        self.assertEqual(runner._policy_digest(changed),
                         runner._policy_digest(Policy(name="p", extensions=json.loads(json.dumps(self.EXT)))))

    def test_load_from_file(self):
        root = Path(tempfile.mkdtemp(prefix="driftward-ext-"))
        try:
            path = root / "policy.json"
            path.write_text(json.dumps({"name": "p", "extensions": self.EXT}), encoding="utf-8")
            self.assertEqual(policy_mod.load(path).extensions, self.EXT)
        finally:
            shutil.rmtree(root, ignore_errors=True)


class ProfileDigest(unittest.TestCase):
    def test_seatbelt_digest_is_over_the_profile_file_as_written(self):
        root = Path(tempfile.mkdtemp(prefix="driftward-profile-"))
        try:
            sb = root / "p.sb"
            sb.write_bytes(b"(version 1)\n(allow default)\n")
            digest = runner._profile_sha256("seatbelt", ["/usr/bin/sandbox-exec", "-f", str(sb), "/bin/ls"],
                                            ["/bin/ls"])
            self.assertEqual(digest, hashlib.sha256(b"(version 1)\n(allow default)\n").hexdigest())
            sb.write_bytes(b"(version 1)\n(deny default)\n")
            self.assertNotEqual(digest, runner._profile_sha256(
                "seatbelt", ["/usr/bin/sandbox-exec", "-f", str(sb), "/bin/ls"], ["/bin/ls"]))
            self.assertIsNone(runner._profile_sha256(
                "seatbelt", ["/usr/bin/sandbox-exec", "-f", str(root / "missing.sb"), "/bin/ls"], ["/bin/ls"]))
        finally:
            shutil.rmtree(root, ignore_errors=True)

    def test_bubblewrap_digest_covers_the_wrapper_not_the_command(self):
        wrapper = ["bwrap", "--ro-bind", "/", "/", "--unshare-pid", "--"]
        argv = ["/bin/ls", "-l"]
        digest = runner._profile_sha256("bubblewrap", wrapper + argv, argv)
        self.assertEqual(digest, hashlib.sha256(
            json.dumps(wrapper, separators=(",", ":")).encode()).hexdigest())
        self.assertEqual(digest, runner._profile_sha256("bubblewrap", wrapper + ["/bin/cat"], ["/bin/cat"]))
        self.assertNotEqual(digest, runner._profile_sha256(
            "bubblewrap", wrapper[:-1] + ["--unshare-net", "--"] + argv, argv))
        self.assertIsNone(runner._profile_sha256("bubblewrap", ["bwrap", "--", "x"], ["y"]))
        self.assertIsNone(runner._profile_sha256("none", ["/bin/ls"], ["/bin/ls"]))

    @unittest.skipIf(backends.selected() == "none", "no enforcement backend on this platform")
    @unittest.skipIf(os.environ.get("GITHUB_ACTIONS") or os.environ.get("DRIFTWARD_SKIP_SANDBOX_E2E"),
                     "sandboxed runs are unreliable on hosted CI runners")
    def test_policy_compiled_carries_profile_sha256(self):
        from driftward.recorder import read_log

        root = Path(tempfile.mkdtemp(prefix="driftward-profile-e2e-"))
        old_home = os.environ.get("DRIFTWARD_HOME")
        os.environ["DRIFTWARD_HOME"] = str(root / "home")
        try:
            code = runner.run(["/usr/bin/true"], Policy(name="t"), enforce=True, quiet=True,
                              session="profile-digest-1")
            self.assertEqual(code, 0)
            records = read_log(root / "home" / "sessions" / "profile-digest-1.log")
            compiled = next(r["event"]["data"] for r in records
                            if r["event"]["kind"] == "policy.compiled")
            self.assertEqual(compiled["backend"], backends.selected())
            self.assertRegex(compiled["profile_sha256"], r"^[0-9a-f]{64}$")
        finally:
            if old_home is None:
                os.environ.pop("DRIFTWARD_HOME", None)
            else:
                os.environ["DRIFTWARD_HOME"] = old_home
            shutil.rmtree(root, ignore_errors=True)


if __name__ == "__main__":
    unittest.main()
