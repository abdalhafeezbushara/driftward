"""`driftward.api` is the import surface for layers built on the hook surface.

The list is pinned here on purpose. A downstream package (Signetward) depends
on `driftward>=0.3.0a1,<0.4` and imports these names; adding one is a
deliberate widening of what Driftward promises to keep, and removing or
re-pointing one breaks that package at import time, on the user's machine. So
both must show up as an edit to this file.
"""

from __future__ import annotations

import ast
import subprocess
import sys
import unittest
from pathlib import Path

REPO = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(REPO))
sys.path.insert(0, str(Path(__file__).resolve().parent))
import _support  # noqa: E402,F401  (private suite home; shared liveness bound)

import driftward  # noqa: E402
from driftward import (agentdef, api, backends, crypto, mcp, mcp_broker, mcp_stdio,  # noqa: E402
                       policy, recorder, registry, runner)

SURFACE = [
    "__version__", "HOOK_VERSION",
    "run", "Policy", "PolicyError", "load_policy", "policy_digest", "driftward_home",
    "enforcement_backend",
    "RpcContext", "RpcVerdict", "RpcSession", "rpc_canonical_json",
    "McpBroker", "McpServer", "subject_for", "run_shim",
    "AgentDefinition", "DelegateRefused", "run_delegate",
    "BROKER_ENV", "TOKEN_ENV", "CHAIN_DIGEST_ENV",
    "Recorder", "read_log", "verify_log",
    "sign", "verify", "publickey", "is_small_order", "canonical_json",
    "ensure_key", "public_key_hex", "sign_hex", "verify_hex",
    "trusted_keys", "is_trusted", "trust_key", "untrust_key",
]


class ApiSurface(unittest.TestCase):
    def test_all_is_exactly_the_pinned_list_in_order(self):
        self.assertEqual(api.__all__, SURFACE)
        self.assertEqual(len(set(api.__all__)), len(api.__all__))

    def test_every_name_is_the_object_its_owner_defines(self):
        owners = {
            "__version__": driftward.__version__, "HOOK_VERSION": mcp_stdio.HOOK_VERSION,
            "run": runner.run, "Policy": policy.Policy, "PolicyError": policy.PolicyError,
            "load_policy": policy.load, "policy_digest": runner._policy_digest,
            "driftward_home": runner._driftward_home, "enforcement_backend": backends.selected,
            "RpcContext": mcp_stdio.RpcContext, "RpcVerdict": mcp_stdio.RpcVerdict,
            "RpcSession": mcp_stdio.RpcSession, "rpc_canonical_json": mcp_stdio.canonical_json,
            "McpBroker": mcp_broker.McpBroker, "McpServer": mcp.McpServer,
            "subject_for": mcp.subject_for, "run_shim": mcp_broker.run_shim,
            "AgentDefinition": agentdef.AgentDefinition,
            "DelegateRefused": mcp_broker.DelegateRefused, "run_delegate": mcp_broker.run_delegate,
            "BROKER_ENV": mcp_broker.BROKER_ENV, "TOKEN_ENV": mcp_broker.TOKEN_ENV,
            "CHAIN_DIGEST_ENV": mcp_broker.CHAIN_DIGEST_ENV,
            "Recorder": recorder.Recorder, "read_log": recorder.read_log,
            "verify_log": recorder.verify_log,
            "sign": crypto.sign, "verify": crypto.verify, "publickey": crypto.publickey,
            "is_small_order": crypto.is_small_order, "canonical_json": crypto.canonical_json,
            "ensure_key": crypto.ensure_key, "public_key_hex": crypto.public_key_hex,
            "sign_hex": crypto.sign_hex, "verify_hex": crypto.verify_hex,
            "trusted_keys": registry.trusted_keys, "is_trusted": registry.is_trusted,
            "trust_key": registry.trust_key, "untrust_key": registry.untrust_key,
        }
        self.assertEqual(sorted(owners), sorted(SURFACE))
        for name in SURFACE:
            self.assertIs(getattr(api, name), owners[name], name)

    def test_pinned_values(self):
        self.assertEqual(api.HOOK_VERSION, 2)
        self.assertEqual(api.__version__, "0.3.0a1")
        self.assertEqual((api.BROKER_ENV, api.TOKEN_ENV, api.CHAIN_DIGEST_ENV),
                         ("DRIFTWARD_MCP_BROKER", "DRIFTWARD_MCP_TOKEN", "SIGNETWARD_CHAIN_SHA256"))
        self.assertIn(api.enforcement_backend(), ("seatbelt", "bubblewrap", "none"))
        self.assertTrue(issubclass(api.DelegateRefused, RuntimeError))
        self.assertTrue(issubclass(api.PolicyError, ValueError))
        # The two canonical forms are different functions on purpose: the pump's
        # accepts floats in JSON-RPC params, the crypto one refuses them.
        self.assertIsNot(api.rpc_canonical_json, api.canonical_json)

    def test_the_module_is_re_exports_only(self):
        # No logic: imports, a docstring and __all__. A function or a class
        # defined here would be surface that no owner module tests.
        tree = ast.parse((REPO / "driftward" / "api.py").read_text(encoding="utf-8"))
        for node in tree.body:
            if isinstance(node, (ast.Import, ast.ImportFrom)):
                continue
            if isinstance(node, ast.Expr) and isinstance(node.value, ast.Constant):
                continue        # the docstring
            if (isinstance(node, ast.Assign) and len(node.targets) == 1
                    and isinstance(node.targets[0], ast.Name) and node.targets[0].id == "__all__"):
                continue
            self.fail(f"driftward/api.py line {node.lineno}: only imports and __all__ belong here")
        public = sorted(name for name in vars(api)
                        if not name.startswith("_") and name != "annotations")
        self.assertEqual(public, sorted(name for name in SURFACE if not name.startswith("_")))

    def test_star_import_and_standalone_import(self):
        namespace: dict = {}
        exec("from driftward.api import *", namespace)
        for name in SURFACE:
            self.assertIn(name, namespace)
        # Importable on its own in a fresh interpreter, with nothing but the
        # standard library and Driftward on the path (no downstream package).
        code = ("import sys, driftward.api as api; "
                "assert 'signetward' not in sys.modules; "
                "print(len(api.__all__))")
        result = subprocess.run([sys.executable, "-P", "-c", code], capture_output=True, text=True,
                                timeout=_support.LIVENESS_S, env={"PYTHONPATH": str(REPO), "PATH": "/usr/bin:/bin"})
        self.assertEqual(result.returncode, 0, result.stderr)
        self.assertEqual(result.stdout.strip(), str(len(SURFACE)))


if __name__ == "__main__":
    unittest.main()
