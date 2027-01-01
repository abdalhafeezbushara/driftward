"""The names a layer built on Driftward's hook surface may import.

Re-exports only, no logic. Everything here already exists in the module that
owns it; this file is the one place that says "these names are the surface",
so a downstream package (Signetward) imports from `driftward.api` and a
refactor inside Driftward that moves a function does not break it silently.
`tests/test_api_surface.py` pins the list: adding or removing a name is a
deliberate, reviewed change.

Aliases, so the surface carries no underscore-private names:

* `load_policy`         is `policy.load`
* `policy_digest`       is `runner._policy_digest` (what `policy_sha256` is)
* `driftward_home`      is `runner._driftward_home` ($DRIFTWARD_HOME, 0700)
* `rpc_canonical_json`  is `mcp_stdio.canonical_json` (the pump's digest form)
* `enforcement_backend` is `backends.selected` ("seatbelt", "bubblewrap" or
  "none"); a caller that must only ever run enforced checks it before it
  starts a session
"""

from __future__ import annotations

from . import __version__
from .agentdef import AgentDefinition
from .backends import selected as enforcement_backend
from .crypto import (canonical_json, ensure_key, is_small_order, public_key_hex, publickey,
                     sign, sign_hex, verify, verify_hex)
from .mcp import McpServer, subject_for
from .mcp_broker import (BROKER_ENV, CHAIN_DIGEST_ENV, TOKEN_ENV, DelegateRefused, McpBroker,
                         run_delegate, run_shim)
from .mcp_stdio import HOOK_VERSION, RpcContext, RpcSession, RpcVerdict
from .mcp_stdio import canonical_json as rpc_canonical_json
from .policy import Policy, PolicyError
from .policy import load as load_policy
from .recorder import Recorder, read_log, verify_log
from .registry import is_trusted, trust_key, trusted_keys, untrust_key
from .runner import _driftward_home as driftward_home
from .runner import _policy_digest as policy_digest
from .runner import run

__all__ = [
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
