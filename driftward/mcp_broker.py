"""Authenticated parent-side launcher for wrapped stdio MCP servers.

The untrusted agent receives a loopback endpoint and a random bearer token, but
the broker accepts only exact server definitions snapshotted before the agent
started. It cannot be used as a general process-launch escape hatch.

Handshake (one JSON object, one line, from the shim inside the sandbox):

    {"token": ..., "name": ..., "source": ..., "definition": ...,
     "op": "mcp" | "delegate",          # optional, default "mcp"
     "chain_sha256": "<hex>",           # optional, opaque to Driftward
     "chain": ["<compact token>", ...]} # optional, opaque to Driftward

Driftward never interprets a chain. It offers the launch to an optional
`launch_hook` running in this (trusted, unsandboxed) process and launches only
when the hook agrees; the hook's `binding` travels in the private grant so the
`_serve` child can hand it to the per-message rpc hook.

    LaunchContext = {"server": <McpServer.to_grant()>, "chain_sha256": str | None,
                     "chain": list[str] | None, "parent_session": str | None,
                     "token_ok": True}
    LaunchVerdict = {"ok": bool, "reason": str | None, "binding": dict | None}

The `delegate` op starts a *child agent session* instead of an MCP server:

    {"token": ..., "op": "delegate", "to": "<registered name>",
     "request": {...},                  # opaque to Driftward, passed to the hook
     "extra_args": ["..."],             # only for a definition that allows them
     "chain_sha256": "<hex>"}           # optional, opaque to Driftward

It is available only on a broker that was given agent definitions before the
agent started, and it keeps the same property as the `mcp` op: nothing in the
request chooses what runs. The argument vector comes from the registration,
the sandbox policy and the environment allow-list are the delegating
session's own, the MCP registrations travel to the child by value, and a
`delegate_hook` in this process decides (and may refuse) before anything is
written or spawned. Driftward still knows nothing about tokens: every
authority question is the hook's.

    DelegateContext = {"definition": <AgentDefinition.summary()>, "request": dict,
                       "extra_args": list[str], "chain_sha256": str | None,
                       "parent_session": str | None, "child_session": str,
                       "servers": {name: [definition_sha256, ...]}, "token_ok": True}
    DelegateVerdict = {"ok": bool, "reason": str | None, "code": str | None,
                       "hop": int | None, "condition": int | None,
                       "chain_digest": str | None, "binding": dict | None,
                       "cleanup": list[str] | None}
"""

from __future__ import annotations

import hmac
import json
import os
import re
import secrets
import signal
import socket
import stat
import subprocess
import sys
import tempfile
import threading
import time
from dataclasses import replace
from pathlib import Path
from typing import TYPE_CHECKING, Callable

# Nothing of Driftward is imported at module level on purpose. `run_shim` and
# `run_delegate` run inside the agent's sandbox, once per wrapped-server launch,
# and must start with as few files to open as possible; the broker side imports
# what it needs where it needs it.
if TYPE_CHECKING:
    from .agentdef import AgentDefinition
    from .mcp import McpServer


BROKER_ENV = "DRIFTWARD_MCP_BROKER"
TOKEN_ENV = "DRIFTWARD_MCP_TOKEN"
# The shim forwards this, when set, as the handshake's chain_sha256.
CHAIN_DIGEST_ENV = "SIGNETWARD_CHAIN_SHA256"
# The directory a `_serve` child must change to once it is running (the
# session's working directory). The child is STARTED somewhere else; see
# `_spawn_serve`.
SERVE_CWD_ENV = "DRIFTWARD_SERVE_CWD"
MAX_HANDSHAKE = 64 * 1024
# Bounds on what a handshake may put into the session log. A handshake is up
# to 64 KiB and comes from the sandboxed agent; every refusal is recorded. If
# the record repeated the caller's strings, an agent could grow the trusted
# parent's sealed log by 64 KiB per refused connection, for as long as it
# liked. So nothing a caller sent is recorded unless it fits these:
#   * a chain digest is a hex digest; longer is refused, and then recorded as
#     null like any other malformed value;
#   * an agent name can be registered with at most 64 characters, so a longer
#     `to` cannot name anything and is recorded as null;
#   * a refusal's reason is cut to MAX_REASON characters (an exception text
#     can quote a path the caller chose).
MAX_CHAIN_DIGEST = 128
MAX_AGENT_NAME = 64
MAX_REASON = 512
OPS = ("mcp", "delegate")
# Live children are registered as (kind, name). The kinds are separate
# namespaces so an MCP server that happens to be named like an agent
# definition can never be addressed (or killed) as that agent.
PROCESS_KINDS = ("mcp", "agent")
# One limit for both kinds: a sandboxed caller must not be able to fork-bomb
# the trusted parent by alternating ops.
MAX_PROCESSES = 16
# The delegate request is a closed set. An unknown member is refused instead of
# ignored: a caller that sends `policy`, `env` or `argv` believes it chose
# something, and silently dropping the member would hide that it did not.
DELEGATE_MEMBERS = ("token", "op", "to", "request", "extra_args", "chain_sha256")
MAX_CLEANUP = 8
# How long a client (the shim, the delegate client) waits for the broker's
# verdict after it sent its handshake. A hook behind the broker may verify a
# chain and sign with a pure-Python Ed25519 and read its state from disk, so
# this is a liveness bound for a busy machine, not a performance expectation:
# too short and a slow launch turns into a failed one. Connecting keeps its
# own short timeout; a broker that is not there should fail fast.
REPLY_TIMEOUT_S = 60
AGENT_GRANT_KEYS = (
    "kind", "name", "argv", "allow_extra_args", "definition_sha256", "extra_args",
    "agent", "policy", "policy_sha256", "session", "parent_session", "chain_sha256",
    "binding", "hooks", "agent_defs", "mcp_snapshot",
)
# Keys runner.run(broker_hooks=...) may carry. Anything else is refused: a
# misspelled "launch" would otherwise install no gate at all and every launch
# would pass, which is the one failure mode a hook map must not have.
HOOK_KEYS = ("launch", "delegate", "hook_spec")

_HOOK_REF = re.compile(r"^[A-Za-z_][A-Za-z0-9_]*(?:\.[A-Za-z_][A-Za-z0-9_]*)*"
                       r":[A-Za-z_][A-Za-z0-9_]*(?:\.[A-Za-z_][A-Za-z0-9_]*)*$")


class DelegateRefused(RuntimeError):
    """The broker refused a delegation; str(exc) is the broker's error text."""


def _source_key(value: str) -> str:
    return str(Path(value).expanduser().resolve())


def serve_command(grant: Path) -> list[str]:
    """The trusted `_serve` child for one grant, isolated from the working directory.

    `_serve` runs unsandboxed and imports the rpc hook named in the grant, so
    where Python looks for modules is a security boundary. With `-m`, CPython
    puts the process cwd first on sys.path, and that cwd is the project
    directory, which the wrapped server (mcp.policy_for grants it write to
    workdir/**) and the agent can both write to: a planted `./signetward/` or
    `./driftward/` package would then be imported by the next launch, in the
    trusted parent. `-P` (PYTHONSAFEPATH, Python >= 3.11) drops cwd from
    sys.path for both the `-m driftward` lookup and the hook import; the
    package root the parent itself runs from is supplied through PYTHONPATH by
    `serve_env` instead, so an uninstalled checkout still works.

    `-P` removes only the working directory. Every other place this child
    loads code from (the package root, PYTHONPATH, site-packages, the
    interpreter) is just as much a boundary, and is kept from the sandbox by
    the write protection a hooked session compiles into its profile
    (`driftward/codepath.py`); `serve_env` tells the child which trees those
    are, and the hook import refuses anything outside them.
    """
    return [sys.executable, "-P", "-m", "driftward", "mcp", "_serve", "--grant", str(grant)]


def agent_serve_command(grant: Path) -> list[str]:
    """The trusted `agent _serve` child for one agent grant.

    Same isolation as `serve_command`, for the same reason and with more at
    stake: this child imports the launch and delegate hooks named in the grant
    and becomes the trusted parent of a whole delegated session. `-P` keeps
    the project directory (writable by every sandbox of the session) off
    sys.path; `serve_env` supplies Driftward's own package root instead.
    """
    return [sys.executable, "-P", "-m", "driftward", "agent", "_serve", "--grant", str(grant)]


def serve_env(trusted_code: list[str] | None = None) -> dict[str, str]:
    """Environment for the `_serve` child: this process's, plus Driftward's own
    package root first on PYTHONPATH. The root is where the running parent
    imported `driftward` from (site-packages, a venv, or the checkout), never
    the working directory. PYTHONPATH is not in childenv's allow-list, so the
    wrapped server itself never sees it.

    The inherited PYTHONPATH is passed on without the entries that mean "the
    current directory": empty and relative entries (Python resolves them
    against the cwd, which is the project and is writable by the agent) and
    absolute entries that are the cwd. `-P` removes the implicit cwd entry
    only; a `PYTHONPATH=.` in the user's shell would otherwise put the project
    back on the trusted child's module path, where a planted `sitecustomize`
    runs before Driftward does.

    `trusted_code` is the list of trees the session write-protects from its
    sandboxes (`codepath.protection()["trees"]`). It is handed to the child as
    `codepath.TRUSTED_CODE_ENV`, and the child's hook import refuses a module
    from anywhere else. Without it the variable is REMOVED, so a value this
    process inherited from its own parent is never mistaken for this
    session's.
    """
    from .codepath import TRUSTED_CODE_ENV, encode_trees
    from .mcp import _driftward_package_root

    env = dict(os.environ)
    root = _driftward_package_root()
    try:
        cwd = os.path.realpath(os.getcwd())
    except OSError:
        cwd = None
    entries = [root]
    for entry in env.get("PYTHONPATH", "").split(os.pathsep):
        if not entry or not os.path.isabs(entry) or entry in entries:
            continue
        if cwd is not None and os.path.realpath(entry) == cwd:
            continue
        entries.append(entry)
    env["PYTHONPATH"] = os.pathsep.join(entries)
    if trusted_code is None:
        env.pop(TRUSTED_CODE_ENV, None)
    else:
        env[TRUSTED_CODE_ENV] = encode_trees(trusted_code)
    # Set by `_spawn_serve` for the child it starts, never inherited.
    env.pop(SERVE_CWD_ENV, None)
    return env


def _spawn_serve(command: list[str], conn: socket.socket,
                 trusted_code: list[str] | None) -> subprocess.Popen:
    """Start a trusted `_serve` child on an approved connection.

    The interpreter is started in `$DRIFTWARD_HOME`, not in the session's
    working directory, and told where to go afterwards (`SERVE_CWD_ENV`).
    Why: an interpreter resolves every RELATIVE module-path entry against its
    working directory, and it does so while it starts, before any Driftward
    code runs. `-P` and `serve_env` keep such entries out of what Driftward
    controls, but site initialisation adds its own: a setuptools editable
    install appends a relative marker entry, and `site` then looks for
    `sitecustomize` along the whole path. Started in the project, that lookup
    reaches `<project>/<marker>/sitecustomize.py`, a place the agent can
    create, and runs it unsandboxed. `$DRIFTWARD_HOME` is denied to every
    sandbox of every session, hooked or not, so nothing there can have been
    planted. Once running, `_serve` drops the relative entries and only then
    changes to the working directory (`cli._enter_serve_directory`).

    No shell, the given argument vector, the trusted parent's environment.
    """
    from .runner import _driftward_home

    env = serve_env(trusted_code)
    env[SERVE_CWD_ENV] = os.getcwd()
    return subprocess.Popen(command, stdin=conn, stdout=conn, start_new_session=True,
                            env=env, cwd=str(_driftward_home()))


def _bounded_reason(exc: BaseException) -> str:
    """The text of a refusal as it is replied and recorded: at most MAX_REASON
    characters (see the bounds beside MAX_HANDSHAKE)."""
    return str(exc)[:MAX_REASON]


def _recv_line(conn: socket.socket) -> bytes:
    data = bytearray()
    while len(data) <= MAX_HANDSHAKE:
        # Read the short handshake one byte at a time so a fast MCP server's
        # first stdout frame can never be consumed as line-buffer remainder.
        chunk = conn.recv(1)
        if not chunk:
            break
        if chunk == b"\n":
            return bytes(data)
        data.extend(chunk)
    raise ValueError("invalid or oversized MCP broker handshake")


def _send(conn: socket.socket, payload: dict) -> None:
    conn.sendall(json.dumps(payload, separators=(",", ":")).encode("utf-8") + b"\n")


def _reply(conn: socket.socket, *, ok: bool, error: str | None = None) -> None:
    payload = {"ok": ok}
    if error:
        payload["error"] = error
    _send(conn, payload)


def _presented_op(request: dict) -> str:
    value = request.get("op")
    if value is None:
        return "mcp"
    if not isinstance(value, str) or value not in OPS:
        raise PermissionError(f"unknown MCP broker op {str(value)[:64]!r}")
    return value


def _presented_chain_digest(request: dict) -> str | None:
    value = request.get("chain_sha256")
    if value is None or value == "":
        return None
    if not isinstance(value, str):
        raise ValueError("chain_sha256 must be a string")
    if len(value) > MAX_CHAIN_DIGEST:
        # Refused, not truncated: a cut digest would be recorded as if it
        # were the value the caller presented.
        raise ValueError(f"chain_sha256 must be at most {MAX_CHAIN_DIGEST} characters")
    return value


def _presented_chain(request: dict) -> list[str] | None:
    value = request.get("chain")
    if value is None:
        return None
    if not isinstance(value, list) or not all(isinstance(item, str) for item in value):
        raise ValueError("chain must be a list of strings")
    return list(value)


def _validated_hook_spec(spec):
    """The R3 grant block {"rpc": "module:attr", "config": {...}}.

    A spec without "rpc" is refused rather than passed through: `_serve` treats
    a missing rpc as "no hook" and would run every server without a pump.
    The block is also required to be JSON-serialisable now, so a bad config
    fails before the agent starts instead of inside every launch.
    """
    if spec is None:
        return None
    if not isinstance(spec, dict):
        raise ValueError("hook_spec must be a mapping")
    ref = spec.get("rpc")
    if not isinstance(ref, str) or not _HOOK_REF.fullmatch(ref):
        raise ValueError("hook_spec.rpc must name a hook as module:attr")
    config = spec.get("config")
    if config is not None and not isinstance(config, dict):
        raise ValueError("hook_spec.config must be a mapping or null")
    # `launch` and `delegate` are optional, but when present they are imported
    # by `agent _serve` in a trusted process and become the gates of a whole
    # delegated session. A value that is not a reference (null, a number, a
    # path) must fail here, before the agent starts, not inside a delegation.
    for member in ("launch", "delegate"):
        if member in spec:
            value = spec[member]
            if not isinstance(value, str) or not _HOOK_REF.fullmatch(value):
                raise ValueError(f"hook_spec.{member} must name a hook as module:attr")
    try:
        json.dumps(spec)
    except (TypeError, ValueError) as exc:
        raise ValueError(f"hook_spec is not JSON-serialisable: {exc}") from exc
    return dict(spec)


def _validated_hook(value, label: str):
    if value is not None and not callable(value):
        raise ValueError(f"{label} must be callable")
    return value


def split_hooks(hooks: dict | None) -> tuple:
    """(launch_hook, delegate_hook, hook_spec) from runner.run's broker_hooks map.

    Validates everything the broker would, so a caller can fail before any
    session is recorded.
    """
    if hooks is None:
        return None, None, None
    if not isinstance(hooks, dict):
        raise ValueError("broker_hooks must be a mapping")
    unknown = sorted(set(hooks) - set(HOOK_KEYS))
    if unknown:
        raise ValueError(f"unknown broker hook(s): {', '.join(unknown)}")
    return (_validated_hook(hooks.get("launch"), "launch hook"),
            _validated_hook(hooks.get("delegate"), "delegate hook"),
            _validated_hook_spec(hooks.get("hook_spec")))


def _checked_remotes(value) -> list[dict]:
    """Declared remote endpoints as [{"name", "host"}], by value, or ValueError.

    Names and hosts only. A URL is never accepted or kept here: URLs can carry
    credentials in the path or query, and this list is written into agent
    grants and handed to delegated sessions.
    """
    if value is None:
        return []
    if not isinstance(value, (list, tuple)):
        raise ValueError("remotes must be a list of {name, host} objects")
    out = []
    for item in value:
        if (not isinstance(item, dict) or set(item) != {"name", "host"}
                or not isinstance(item["name"], str) or not isinstance(item["host"], str)):
            raise ValueError("remotes must be a list of {name, host} objects")
        out.append({"name": item["name"], "host": item["host"]})
    return out


def checked_snapshot(value) -> tuple[list[McpServer], list[dict]]:
    """(servers, remotes) from an McpSnapshot, or ValueError.

    McpSnapshot = {"servers": [McpServer.to_grant(), ...],
                   "remotes": [{"name": str, "host": str}, ...]}

    This is how a delegated session learns its MCP registrations: by value,
    from the broker that delegated to it, never from a config file. Config
    files live in the project directory, which every sandbox of the session
    may write, so a child that re-read them would launch whatever its caller
    wrote there. Each server entry goes through `McpServer.from_grant`, which
    recomputes the definition digest, and comes back marked as a valid wrapped
    registration: it was one in the broker that produced the snapshot, and the
    marker is not carried in `to_grant()`.
    """
    from .mcp import McpServer

    if not isinstance(value, dict) or set(value) != {"servers", "remotes"}:
        raise ValueError("mcp_snapshot must be an object with exactly 'servers' and 'remotes'")
    entries = value["servers"]
    if not isinstance(entries, list):
        raise ValueError("mcp_snapshot.servers must be a list")
    servers = []
    for entry in entries:
        if not isinstance(entry, dict):
            raise ValueError("mcp_snapshot.servers entries must be objects")
        try:
            server = McpServer.from_grant(entry)
        except (KeyError, TypeError, AttributeError) as exc:
            raise ValueError(f"mcp_snapshot.servers has a malformed entry: {type(exc).__name__}") from exc
        servers.append(replace(server, wrapped=True, wrapped_definition=server.definition_sha256))
    if not isinstance(value["remotes"], list):
        raise ValueError("mcp_snapshot.remotes must be a list of {name, host} objects")
    try:
        remotes = _checked_remotes(value["remotes"])
    except ValueError:
        raise ValueError("mcp_snapshot.remotes must be a list of {name, host} objects") from None
    return servers, remotes


def _inside(path: str, directory: str) -> bool:
    """True when `path` is strictly below `directory` (both already real paths)."""
    return path != directory and os.path.commonpath([path, directory]) == directory


def _checked_cleanup(value) -> list[str]:
    """The `cleanup` list of a DelegateVerdict as validated paths, or ValueError.

    The hook asks the broker to remove files when the child session is over
    (its per-session state). The broker unlinks what is listed and nothing
    else, so the list is bounded and every entry must be:

    * an absolute path whose real path is inside the real path of
      $DRIFTWARD_HOME. That directory is denied to every sandbox, so nothing
      a sandboxed process controls can be named, and a symlinked component
      that leads outside it is refused;
    * a regular file that is not a symbolic link, or absent. Never a
      directory, never a link (unlinking through a link the hook did not
      create is how a cleanup becomes a deletion primitive);
    * not Driftward's own signing key or a session log. Those are the
      evidence this whole design protects; no hook has a reason to list them,
      and a bug in one must not be able to erase them through the broker.
      The names are compared case-folded and the key files also by file
      identity, because the default macOS file system folds case and a
      second name (another spelling, a hard link) must not get around the
      rule. (Stricter than the published contract, which only requires the
      first two rules.)
    """
    if value is None:
        return []
    if not isinstance(value, list) or len(value) > MAX_CLEANUP:
        raise ValueError("cleanup must be a list of at most 8 paths")
    from .runner import _driftward_home

    home = os.path.realpath(_driftward_home())
    protected = ValueError("cleanup entries must not name Driftward's key or session logs")
    keys = []
    for name in ("signing.key", "signing.pub"):
        try:
            keys.append(os.lstat(os.path.join(home, name)))
        except OSError:
            pass
    out = []
    for item in value:
        if not isinstance(item, str) or "\x00" in item or not os.path.isabs(item):
            raise ValueError("cleanup entries must be absolute paths")
        real = os.path.realpath(item)
        if not _inside(real, home):
            raise ValueError("cleanup entries must be inside DRIFTWARD_HOME")
        parts = [part.casefold() for part in os.path.relpath(real, home).split(os.sep)]
        if parts[0] == "sessions" or parts == ["signing.key"] or parts == ["signing.pub"]:
            raise protected
        try:
            info = os.lstat(item)
        except FileNotFoundError:
            pass
        else:
            if not stat.S_ISREG(info.st_mode):
                raise ValueError("cleanup entries must be regular files")
            if any(os.path.samestat(info, key) for key in keys):
                raise protected
        out.append(item)
    return out


def _remove_cleanup(paths: list[str]) -> None:
    """Unlink the validated cleanup paths; never raises.

    Each path is validated again at removal time: a child session can run for
    hours, and what was a regular file when the verdict arrived must still be
    one (and still inside the home) when it is removed.
    """
    for item in paths:
        try:
            if _checked_cleanup([item]) and stat.S_ISREG(os.lstat(item).st_mode):
                os.unlink(item)
        except (OSError, ValueError):
            pass


class McpBroker:
    """One-run broker with an immutable definition allow-list.

    Two allow-lists, both fixed at construction, before the agent exists:
    wrapped MCP server definitions (`servers`) and agent definitions
    (`agent_defs`). A request can only name an entry; it can never add one.
    """

    def __init__(self, servers: list[McpServer], *, recorder=None,
                 command_factory: Callable[[McpServer, Path], list[str]] | None = None,
                 launch_hook: Callable[[dict], dict] | None = None,
                 delegate_hook: Callable[[dict], dict] | None = None,
                 hook_spec: dict | None = None, session: str | None = None,
                 agent_defs: list[AgentDefinition] | None = None,
                 session_policy=None, agent: str | None = None,
                 remotes: list[dict] | None = None,
                 trusted_code: list[str] | None = None):
        self._registrations = {
            (_source_key(server.source), server.name, server.definition_sha256): server
            for server in servers if server.wrapped_valid
        }
        self.recorder = recorder
        self.token = secrets.token_urlsafe(32)
        # Called as factory(server, grant) for an MCP launch and as
        # factory(definition, grant) for a delegated agent; tests use it to
        # stand in for the `_serve` children.
        self._command_factory = command_factory
        self._launch_hook = _validated_hook(launch_hook, "launch_hook")
        self._delegate_hook = _validated_hook(delegate_hook, "delegate_hook")
        self._hook_spec = _validated_hook_spec(hook_spec)
        if session is not None and not isinstance(session, str):
            raise ValueError("session must be a string")
        self.session = session
        # None means "this broker was never given definitions": the handshake,
        # the started event and every grant are then exactly what they were
        # before the delegate op existed.
        self._agent_defs_given = agent_defs is not None
        self._agent_defs = {}
        if agent_defs:
            from .agentdef import checked_definitions

            self._agent_defs = {item.name: item for item in checked_definitions(agent_defs)}
        elif agent_defs is not None and not isinstance(agent_defs, (list, tuple)):
            raise ValueError("agent_defs must be a list of AgentDefinition")
        if agent is not None and not isinstance(agent, str):
            raise ValueError("agent must be a string")
        self._agent = agent
        self._remotes = _checked_remotes(remotes)
        # The trees this session's sandboxes cannot write, or None when the
        # session protects none (no hook). Each `_serve` child is told, and
        # refuses to import a hook from anywhere else.
        if trusted_code is not None and (
                not isinstance(trusted_code, (list, tuple))
                or not all(isinstance(item, str) and os.path.isabs(item) and "\x00" not in item
                           for item in trusted_code)):
            raise ValueError("trusted_code must be a list of absolute paths")
        self._trusted_code = None if trusted_code is None else list(trusted_code)
        self._policy_payload, self._policy_sha256, self._policy_problem = (
            self._carried_policy(session_policy) if self._agent_defs else (None, None, None))
        self._delegations = 0
        self._stamp_lock = threading.Lock()
        self._stop = threading.Event()
        self._processes: dict[subprocess.Popen, tuple[str, str]] = {}
        self._process_lock = threading.Lock()
        self._client_threads: set[threading.Thread] = set()
        self._client_lock = threading.Lock()
        self._listener = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
        self._listener.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
        self._listener.bind(("127.0.0.1", 0))
        self._listener.listen(16)
        self._listener.settimeout(0.25)
        self.port = int(self._listener.getsockname()[1])
        self.address = f"127.0.0.1:{self.port}"
        self._thread = threading.Thread(target=self._serve, name="driftward-mcp-broker", daemon=True)

    @staticmethod
    def _carried_policy(session_policy) -> tuple[dict | None, str | None, str | None]:
        """(policy as plain data, its digest, problem) for delegated sessions.

        A delegated session runs under the delegating session's configured
        policy, the one `runner.run` was given, so the delegation cannot widen
        the sandbox. It is captured here, by value, before the agent starts:
        a child must get the policy the session was started with, not whatever
        the object holds later. `agent _serve` rebuilds it with the JSON policy
        loader and requires the digest to match, so a policy that does not
        survive that round trip is found now and every delegation is refused
        with a clear reason, instead of after a hook already signed a token.
        """
        from .policy import Policy, loads
        from .runner import _policy_digest

        if not isinstance(session_policy, Policy):
            return None, None, "delegation requires the session policy"
        try:
            text = json.dumps(session_policy.to_dict())
            digest = _policy_digest(session_policy)
            if not hmac.compare_digest(_policy_digest(loads(text)), digest):
                raise ValueError("digest changed")
            return json.loads(text), digest, None
        except (TypeError, ValueError):
            return None, None, "the session policy cannot be carried to a delegated session"

    @property
    def registration_count(self) -> int:
        return len(self._registrations)

    def snapshot(self) -> dict:
        """This broker's MCP registrations and remote hosts, by value (McpSnapshot).

        Handed to a delegated session so it launches exactly the definitions
        that were registered before the top-level agent started. `servers` is
        sorted by the registration key so the same registrations always give
        the same document.
        """
        return {
            "servers": [self._registrations[key].to_grant() for key in sorted(self._registrations)],
            "remotes": [dict(item) for item in self._remotes],
        }

    def start(self) -> "McpBroker":
        self._thread.start()
        if self.recorder:
            started = {"port": self.port, "registrations": self.registration_count}
            if self._agent_defs_given:
                started["agents"] = len(self._agent_defs)
            self.recorder.emit("mcp.broker.started", started)
        return self

    def _serve(self) -> None:
        while not self._stop.is_set():
            try:
                conn, _address = self._listener.accept()
            except socket.timeout:
                continue
            except OSError:
                break
            thread = threading.Thread(target=self._handle, args=(conn,),
                                      name="driftward-mcp-client", daemon=True)
            with self._client_lock:
                self._client_threads.add(thread)
            thread.start()

    def _grant_payload(self, server: McpServer, binding: dict | None,
                       chain_digest: str | None) -> dict:
        """The private grant. Without any hook configured it is exactly the
        server's own payload, so a plain run writes the same grant as before."""
        payload = server.to_grant()
        if self._hook_spec is not None or self._launch_hook is not None:
            payload["hooks"] = self._hook_spec
            payload["binding"] = binding
            payload["chain_sha256"] = chain_digest
        return payload

    def _grant_file(self, payload: dict, directory_name: str = "mcp-grants") -> Path:
        """Write a grant under DRIFTWARD_HOME: directory 0700, file 0600,
        exclusive create (mkstemp), so no sandbox can read or pre-create it."""
        from .runner import _driftward_home

        directory = _driftward_home() / directory_name
        directory.mkdir(parents=True, exist_ok=True)
        directory.chmod(0o700)
        fd, name = tempfile.mkstemp(prefix="grant-", suffix=".json", dir=str(directory))
        try:
            os.fchmod(fd, 0o600)
            os.write(fd, json.dumps(payload, separators=(",", ":")).encode("utf-8"))
            os.fsync(fd)
        except BaseException:
            os.close(fd)
            try:
                os.unlink(name)
            except OSError:
                pass
            raise
        os.close(fd)
        return Path(name)

    def _inner_command(self, server: McpServer, grant: Path) -> list[str]:
        if self._command_factory:
            return self._command_factory(server, grant)
        return serve_command(grant)

    def _consult_launch_hook(self, context: dict) -> dict | None:
        """Ask the launch hook; return its binding or raise PermissionError.

        Fail closed on every path that is not an explicit {"ok": true}: a hook
        that raises, returns the wrong shape or returns a non-bool "ok" has not
        authorised anything. The verdict is checked before "ok" is read so a
        malformed binding on an allow is a denial too.
        """
        try:
            verdict = self._launch_hook(context)
        except Exception as exc:
            raise PermissionError(
                f"launch hook failed: {type(exc).__name__}: {str(exc)[:512]}") from exc
        if not isinstance(verdict, dict) or not isinstance(verdict.get("ok"), bool):
            raise PermissionError("launch hook returned a malformed verdict")
        binding = verdict.get("binding")
        if binding is not None and not isinstance(binding, dict):
            raise PermissionError("launch hook returned a malformed binding")
        if not verdict["ok"]:
            reason = verdict.get("reason")
            raise PermissionError(reason if isinstance(reason, str) and reason
                                  else "launch denied by hook")
        return binding

    def _active_processes(self) -> int:
        with self._process_lock:
            return sum(1 for item in self._processes if item.poll() is None)

    def _handle(self, conn: socket.socket) -> None:
        try:
            delegate_request = self._handle_launch(conn)
            if delegate_request is not None:
                self._handle_delegate(conn, delegate_request)
        finally:
            try:
                conn.close()
            except OSError:
                pass
            with self._client_lock:
                self._client_threads.discard(threading.current_thread())

    def _handle_launch(self, conn: socket.socket) -> dict | None:
        """Authenticate one handshake and serve the `mcp` op.

        Returns the request instead when it is an authenticated `delegate` op
        on a broker that has agent definitions; `_handle_delegate` serves that
        one, and from there on a refusal is an `agent.denied`, never an
        `mcp.broker.denied`. Without definitions the delegate op is refused
        here exactly as before the verb existed.
        """
        grant = None
        proc = None
        approved = False
        op = None            # recorded as null until the op was parsed and accepted
        chain_digest = None
        try:
            conn.settimeout(5)
            request = json.loads(_recv_line(conn).decode("utf-8"))
            if not isinstance(request, dict):
                raise ValueError("MCP broker handshake must be a JSON object")
            supplied = str(request.get("token") or "")
            if not hmac.compare_digest(supplied, self.token):
                raise PermissionError("MCP broker authentication failed")
            op = _presented_op(request)
            if op == "delegate" and self._agent_defs:
                return request
            chain_digest = _presented_chain_digest(request)
            chain = _presented_chain(request)
            if op == "delegate":
                raise PermissionError("delegation is not available in this Driftward version")
            key = (
                _source_key(str(request.get("source") or "")),
                str(request.get("name") or ""),
                str(request.get("definition") or ""),
            )
            server = self._registrations.get(key)
            if server is None:
                raise PermissionError("MCP definition was not registered before the agent started")
            if self._active_processes() >= MAX_PROCESSES:
                raise PermissionError("MCP broker process limit reached")

            binding = None
            if self._launch_hook is not None:
                binding = self._consult_launch_hook({
                    "server": server.to_grant(), "chain_sha256": chain_digest,
                    "chain": chain, "parent_session": self.session, "token_ok": True,
                })
            grant = self._grant_file(self._grant_payload(server, binding, chain_digest))
            command = self._inner_command(server, grant)
            # Approval precedes process startup so no server stdout can race the
            # line-oriented handshake. The shim sends no MCP bytes until this.
            _reply(conn, ok=True)
            approved = True
            conn.settimeout(None)
            proc = _spawn_serve(command, conn, self._trusted_code)
            with self._process_lock:
                self._processes[proc] = ("mcp", server.name)
            if self.recorder:
                self.recorder.emit("mcp.broker.launch", {
                    "name": server.name,
                    "definition_sha256": server.definition_sha256,
                    "chain_digest": chain_digest,
                    "binding": binding,
                })
            proc.wait()
        except (ValueError, KeyError, TypeError, json.JSONDecodeError,
                PermissionError, OSError) as exc:
            reason = _bounded_reason(exc)
            if not approved:
                try:
                    _reply(conn, ok=False, error=reason)
                except OSError:
                    pass
            if self.recorder:
                self.recorder.emit("mcp.broker.denied", {
                    "reason": reason, "op": op, "chain_digest": chain_digest,
                })
        finally:
            if proc is not None:
                with self._process_lock:
                    self._processes.pop(proc, None)
            if grant is not None:
                try:
                    grant.unlink()
                except OSError:
                    pass
        return None

    # ---- the delegate op ----------------------------------------------------

    def _server_digests(self) -> dict:
        """{server name: sorted, de-duplicated definition digests registered under it}.

        One name can be registered from two config files. A hook pins a child's
        audiences with this; Driftward does not interpret it.
        """
        digests: dict[str, set[str]] = {}
        for (_source, name, digest) in self._registrations:
            digests.setdefault(name, set()).add(digest)
        return {name: sorted(values) for name, values in sorted(digests.items())}

    def _child_hooks_declared(self) -> bool:
        """True when hook_spec names the launch and delegate hooks for a child.

        A child session must install the same gates as its parent; a child
        with fewer gates than its parent would be an escalation. `agent _serve`
        imports both references from the grant, so both must be there.
        """
        return (self._hook_spec is not None
                and "launch" in self._hook_spec and "delegate" in self._hook_spec)

    def _delegate_request(self, request: dict) -> tuple[AgentDefinition, list[str], dict]:
        """(definition, extra_args, request body) of a delegate handshake, or raise.

        Nothing here chooses what runs: `to` selects a registration made before
        the agent started, `request` is passed to the hook unread, and
        `extra_args` is refused unless that registration opted in.
        """
        from .agentdef import checked_args

        if set(request) - set(DELEGATE_MEMBERS):
            raise PermissionError("unknown delegate request member")
        to = request.get("to")
        if not isinstance(to, str):
            raise ValueError("delegate request member 'to' must be a string")
        if len(to) > MAX_AGENT_NAME:
            raise ValueError(
                f"delegate request member 'to' must be at most {MAX_AGENT_NAME} characters")
        # Absent means the default; an explicit null (or any other type) is a
        # malformed member, not a silent default.
        body = request["request"] if "request" in request else {}
        if not isinstance(body, dict):
            raise ValueError("delegate request member 'request' must be an object")
        raw_extra = request["extra_args"] if "extra_args" in request else []
        if not isinstance(raw_extra, list):
            raise ValueError("delegate request member 'extra_args' must be a list of strings")
        extra_args = list(checked_args(raw_extra, "delegate request member 'extra_args'",
                                       allow_empty=True, allow_empty_items=True))
        definition = self._agent_defs.get(to)
        if definition is None:
            raise PermissionError("agent definition was not registered before the agent started")
        if extra_args and not definition.allow_extra_args:
            raise PermissionError("agent definition does not accept extra arguments")
        return definition, extra_args, body

    def _child_stamp(self) -> str:
        """A fresh session stamp for a delegated session.

        Lower case and unique per broker (the counter is taken under a lock),
        in the same visual shape as runner.run's own stamps so sessions sort by
        time. Refused if a log with that name already exists: the child's
        recorder would truncate it, and a sealed log must never be overwritten.
        """
        from .runner import _driftward_home

        with self._stamp_lock:
            self._delegations += 1
            count = self._delegations
        now = time.time()
        stamp = (time.strftime("%Y%m%d-%H%M%S", time.localtime(now))
                 + f"-{int(now * 1000) % 1000:03d}-{os.getpid()}-d{count}")
        if os.path.lexists(_driftward_home() / "sessions" / f"{stamp}.log"):
            raise PermissionError("delegated session stamp is already in use")
        return stamp

    def _consult_delegate_hook(self, context: dict) -> dict:
        """Ask the delegate hook; return its well-typed verdict or raise PermissionError.

        Fails closed exactly like the launch hook. Anything that is not a
        well-typed DelegateVerdict has authorised nothing: an exception, a
        non-dict, a non-bool "ok", or a member of the wrong type. `hop` and
        `condition` must be real integers (a bool is not one), because they
        are copied into the log as facts about a chain. A malformed `cleanup`
        makes the whole verdict malformed and nothing in it is removed: a list
        that failed validation is not a list of files to delete.
        """
        try:
            verdict = self._delegate_hook(context)
        except Exception as exc:
            raise PermissionError(
                f"delegate hook failed: {type(exc).__name__}: {str(exc)[:512]}") from exc
        malformed = PermissionError("delegate hook returned a malformed verdict")
        if not isinstance(verdict, dict) or not isinstance(verdict.get("ok"), bool):
            raise malformed
        for member in ("reason", "code", "chain_digest"):
            if verdict.get(member) is not None and not isinstance(verdict[member], str):
                raise malformed
        for member in ("hop", "condition"):
            value = verdict.get(member)
            if value is not None and (isinstance(value, bool) or not isinstance(value, int)):
                raise malformed
        if verdict.get("binding") is not None and not isinstance(verdict["binding"], dict):
            raise malformed
        try:
            cleanup = _checked_cleanup(verdict.get("cleanup"))
        except (ValueError, OSError):
            raise malformed from None
        return {"ok": verdict["ok"], "reason": verdict.get("reason"), "code": verdict.get("code"),
                "hop": verdict.get("hop"), "condition": verdict.get("condition"),
                "chain_digest": verdict.get("chain_digest"), "binding": verdict.get("binding"),
                "cleanup": cleanup}

    def _agent_grant_payload(self, definition: AgentDefinition, extra_args: list[str],
                             child_session: str, verdict: dict) -> dict:
        """The agent grant read by `driftward agent _serve` (keys: AGENT_GRANT_KEYS).

        Everything the child session needs travels here by value and from this
        process: the registered argv, the delegating session's configured
        policy and agent key (so the sandbox and the environment allow-list
        are the caller's, never wider), the hook block (so the child installs
        the same gates), every agent definition (so the child can delegate
        further, to the same closed set) and the MCP snapshot (so the child
        reads no config file). There is deliberately no config path, no
        environment and no key material in it.
        """
        return {
            "kind": "agent", "name": definition.name, "argv": list(definition.argv),
            "allow_extra_args": definition.allow_extra_args,
            "definition_sha256": definition.definition_sha256,
            "extra_args": list(extra_args),
            "agent": self._agent,
            "policy": self._policy_payload, "policy_sha256": self._policy_sha256,
            "session": child_session, "parent_session": self.session,
            "chain_sha256": verdict["chain_digest"], "binding": verdict["binding"],
            "hooks": self._hook_spec,
            "agent_defs": [item.to_grant() for item in self._agent_defs.values()],
            "mcp_snapshot": self.snapshot(),
        }

    def _agent_command(self, definition: AgentDefinition, grant: Path) -> list[str]:
        if self._command_factory:
            return self._command_factory(definition, grant)
        return agent_serve_command(grant)

    def _handle_delegate(self, conn: socket.socket, request: dict) -> None:
        """Serve one authenticated `delegate` handshake on a broker with definitions.

        Order (each step refuses before the next runs):
        hooks declared -> policy carriable -> request shape and registration ->
        process limit -> child stamp -> delegate hook -> grant -> reply -> spawn.
        The hook is consulted before anything is written or spawned, and every
        refusal is recorded as `agent.denied`. From the moment the hook
        returned a well-typed verdict its `cleanup` files are removed in the
        `finally` block, whether the child ran, failed to start or was never
        spawned.
        """
        target = request.get("to")
        # Recorded only if it could be a registered name at all; anything
        # longer is the caller's bytes, not a name (see MAX_AGENT_NAME).
        name = target if isinstance(target, str) and len(target) <= MAX_AGENT_NAME else None
        presented = None
        verdict = None
        grant = None
        proc = None
        approved = False
        try:
            presented = _presented_chain_digest(request)
            if self._delegate_hook is None or not self._child_hooks_declared():
                raise PermissionError(
                    "delegation requires a delegate hook and hook_spec.launch/hook_spec.delegate")
            if self._policy_problem is not None:
                raise PermissionError(self._policy_problem)
            definition, extra_args, body = self._delegate_request(request)
            if self._active_processes() >= MAX_PROCESSES:
                raise PermissionError("MCP broker process limit reached")
            child_session = self._child_stamp()
            verdict = self._consult_delegate_hook({
                "definition": definition.summary(), "request": body,
                "extra_args": list(extra_args), "chain_sha256": presented,
                "parent_session": self.session, "child_session": child_session,
                "servers": self._server_digests(), "token_ok": True,
            })
            if not verdict["ok"]:
                raise PermissionError(verdict["reason"] or "delegation denied by hook")
            grant = self._grant_file(
                self._agent_grant_payload(definition, extra_args, child_session, verdict),
                "agent-grants")
            command = self._agent_command(definition, grant)
            # As for an MCP launch: the reply precedes process startup so the
            # child's first output can never race the line-oriented handshake.
            _send(conn, {"ok": True, "child_session": child_session,
                         "chain_digest": verdict["chain_digest"]})
            approved = True
            conn.settimeout(None)
            # No shell, the registered argv only (inside the grant), and the
            # trusted parent's environment: nothing from the request reaches
            # this exec. `agent _serve` builds the sandbox; no sandbox is ever
            # compiled inside another.
            proc = _spawn_serve(command, conn, self._trusted_code)
            with self._process_lock:
                self._processes[proc] = ("agent", definition.name)
            if self.recorder:
                self.recorder.emit("agent.launch", {
                    "name": definition.name,
                    "definition_sha256": definition.definition_sha256,
                    "parent_session": self.session, "child_session": child_session,
                    "chain_digest": verdict["chain_digest"], "hop": verdict["hop"],
                    "binding": verdict["binding"],
                })
            proc.wait()
        except (ValueError, KeyError, TypeError, PermissionError, OSError,
                RecursionError) as exc:
            reason = _bounded_reason(exc)
            if not approved:
                try:
                    _reply(conn, ok=False, error=reason)
                except OSError:
                    pass
            if self.recorder:
                self.recorder.emit("agent.denied", {
                    "reason": reason, "name": name, "parent_session": self.session,
                    "chain_digest": presented,
                    "code": verdict["code"] if verdict else None,
                    "hop": verdict["hop"] if verdict else None,
                    "condition": verdict["condition"] if verdict else None,
                })
        finally:
            if proc is not None:
                if proc.poll() is None:
                    # Reached only when something failed after the spawn (the
                    # launch could not be recorded). A child session nobody
                    # accounts for must not keep running with its grant and
                    # state already removed, so it is stopped here.
                    for signum in (signal.SIGTERM, signal.SIGKILL):
                        try:
                            os.killpg(proc.pid, signum)
                            proc.wait(timeout=3)
                            break
                        except (OSError, subprocess.TimeoutExpired):
                            continue
                with self._process_lock:
                    self._processes.pop(proc, None)
            if grant is not None:
                try:
                    grant.unlink()
                except OSError:
                    pass
            if verdict is not None:
                _remove_cleanup(verdict["cleanup"])

    def kill(self, name: str | None = None, *, kind: str = "mcp") -> int:
        """Terminate the process group of every live child, or only `(kind, name)`'s.

        `kill("x")` reaches only the MCP server registered as `x`;
        `kill("x", kind="agent")` reaches only the delegated agent `x`; an MCP
        server named like an agent definition is never confused with it.
        `kill()` terminates everything, of both kinds (`kind` is consulted only
        together with a name).

        SIGTERM first, SIGKILL for whatever is still running three seconds
        later. A hook that must cut one child off (a revoked chain) calls this
        without stopping the broker; close() uses it for everything. Returns
        the number of processes signalled.
        """
        if kind not in PROCESS_KINDS:
            raise ValueError(f"unknown process kind {str(kind)[:32]!r}")
        with self._process_lock:
            targets = [proc for proc, label in self._processes.items()
                       if (name is None or label == (kind, name)) and proc.poll() is None]
        for proc in targets:
            try:
                os.killpg(proc.pid, signal.SIGTERM)
            except OSError:
                pass
        for proc in targets:
            try:
                proc.wait(timeout=3)
            except (OSError, subprocess.TimeoutExpired):
                try:
                    os.killpg(proc.pid, signal.SIGKILL)
                except OSError:
                    pass
        return len(targets)

    def close(self) -> None:
        self._stop.set()
        try:
            self._listener.close()
        except OSError:
            pass
        self.kill()
        self._thread.join(timeout=1)
        # Recorder events must never arrive after the caller seals the parent
        # session. Handshakes have a five-second timeout, so this is bounded.
        with self._client_lock:
            clients = list(self._client_threads)
        for thread in clients:
            thread.join(timeout=6)
        if self.recorder:
            self.recorder.emit("mcp.broker.stopped", {})


def start_for_configs(configs: list[str] | None = None, *, recorder=None,
                      hooks: dict | None = None, launch_hook=None,
                      session: str | None = None,
                      agent_defs: list[AgentDefinition] | None = None,
                      session_policy=None, agent: str | None = None,
                      remotes: list[dict] | None = None,
                      snapshot: dict | None = None,
                      trusted_code: list[str] | None = None) -> McpBroker | None:
    """Snapshot wrapped definitions from standard and explicitly supplied configs.

    `hooks` is runner.run's broker_hooks map ({"launch", "delegate",
    "hook_spec"}); an explicit `launch_hook` takes precedence over its "launch".

    With `snapshot` (a delegated session) the registrations and the remote
    hosts come from that McpSnapshot by value, each under the same key as in
    the broker that produced it, and no discovery path or config file is read:
    those files are in the project directory, which every sandbox of the
    session may write. A broker is started when there is at least one eligible
    wrapped server or at least one agent definition.

    `trusted_code` (hooked sessions) is the list of trees the session
    write-protects; the broker hands it to every `_serve` it starts.
    """
    from . import mcp

    launch, delegate, hook_spec = split_hooks(hooks)
    if launch_hook is not None:
        launch = launch_hook
    if snapshot is not None:
        if configs is not None:
            raise ValueError("a registration snapshot cannot be combined with MCP config files")
        servers, snapshot_remotes = checked_snapshot(snapshot)
        if remotes is None:
            remotes = snapshot_remotes
    else:
        servers = mcp.configured(None, deduplicate=False)
        standard = {str(path.expanduser().resolve()) for path in mcp.discovery_paths()}
        for raw in configs or []:
            candidate = Path(raw).expanduser()
            if str(candidate.resolve()) not in standard:
                servers.extend(mcp.configured([candidate], deduplicate=False))
    eligible = [server for server in servers if server.wrapped_valid]
    if not eligible and not agent_defs:
        return None
    extra = {}
    if agent_defs is not None:
        extra = {"agent_defs": agent_defs, "session_policy": session_policy,
                 "agent": agent, "remotes": remotes}
    elif remotes is not None:
        extra = {"remotes": remotes}
    if trusted_code is not None:
        extra["trusted_code"] = trusted_code
    return McpBroker(eligible, recorder=recorder, launch_hook=launch, delegate_hook=delegate,
                     hook_spec=hook_spec, session=session, **extra).start()


def _broker_connection(missing: str) -> tuple[socket.socket, str]:
    """Connect to the parent broker named in the environment; (socket, token)."""
    address = os.environ.get(BROKER_ENV)
    token = os.environ.get(TOKEN_ENV)
    if not address or not token:
        raise RuntimeError(missing)
    host, separator, raw_port = address.rpartition(":")
    if not separator or host not in ("127.0.0.1", "localhost"):
        raise RuntimeError("invalid Driftward MCP broker address")
    return socket.create_connection(("127.0.0.1", int(raw_port)), timeout=5), token


def _relay_stdio(conn: socket.socket) -> None:
    """Bridge this process's stdio to an approved broker connection until it closes."""
    # The agent holds its end of the pipe open for the whole session and
    # speaks in short frames, so stdin must be relayed as soon as any bytes
    # arrive. BufferedReader.read(n) blocks until n bytes or EOF, which would
    # hold the agent's first request inside the shim forever.
    #
    # Stdin is read at descriptor level. The far side often closes first (a
    # delegated agent that finished, a server that exited or was terminated)
    # while the caller still holds our stdin open; the upload thread is then
    # blocked in a read when this function returns and the interpreter shuts
    # down. Blocked inside `sys.stdin.buffer` it would be holding that
    # buffer's lock, and CPython aborts ("could not acquire lock for
    # <_io.BufferedReader name='<stdin>'> at interpreter shutdown") instead of
    # exiting 0. A thread blocked in os.read holds no lock. `read1` remains
    # the fallback for a stdin that has no descriptor.
    try:
        descriptor = sys.stdin.fileno()
    except (AttributeError, OSError, ValueError):
        descriptor = None
    if descriptor is not None:
        def read_some(size: int) -> bytes:
            return os.read(descriptor, size)
    else:
        stdin = getattr(sys.stdin, "buffer", None)
        read_some = (getattr(stdin, "read1", None) or getattr(stdin, "read", None)
                     or (lambda size: b""))

    def upload() -> None:
        try:
            while True:
                chunk = read_some(64 * 1024)
                if not chunk:
                    break
                conn.sendall(chunk)
            conn.shutdown(socket.SHUT_WR)
        except (BrokenPipeError, OSError):
            pass

    thread = threading.Thread(target=upload, name="driftward-mcp-stdin", daemon=True)
    thread.start()
    try:
        while True:
            chunk = conn.recv(64 * 1024)
            if not chunk:
                break
            sys.stdout.buffer.write(chunk)
            sys.stdout.buffer.flush()
    finally:
        conn.close()


def run_shim(name: str, source: str, definition: str) -> int:
    """Bridge this process's stdio to the parent broker."""
    # Everything that touches the file system happens BEFORE the connection is
    # opened. The broker gives an accepted connection five seconds to deliver
    # its handshake (an unauthenticated peer must not hold a thread), and
    # resolving the config path can stall for seconds on a synced or scanned
    # volume; resolved after connecting, a slow disk turned into a refused
    # launch.
    source_key = _source_key(source)
    conn, token = _broker_connection(
        "no parent MCP broker is available; run the agent through `driftward run` "
        "or launch this server with `driftward mcp run`")
    request = {
        "token": token, "name": name, "source": source_key,
        "definition": definition,
    }
    # The shim is not an enforcement point: it only presents the digest of the
    # chain it was given, and the parent decides what that digest is worth.
    chain_digest = os.environ.get(CHAIN_DIGEST_ENV)
    if chain_digest:
        request["chain_sha256"] = chain_digest
    conn.sendall(json.dumps(request, separators=(",", ":")).encode("utf-8") + b"\n")
    conn.settimeout(REPLY_TIMEOUT_S)
    response = json.loads(_recv_line(conn).decode("utf-8"))
    if not response.get("ok"):
        conn.close()
        raise RuntimeError(str(response.get("error") or "MCP broker refused the launch"))
    conn.settimeout(None)
    _relay_stdio(conn)
    return 0


def run_delegate(to: str, request: dict | None = None,
                 extra_args: list[str] | None = None) -> int:
    """Ask the parent broker to start the registered agent `to`, then relay stdio.

    Runs inside the calling agent's sandbox, beside `run_shim` and with the
    same relay. It is not an enforcement point: it holds no key, signs nothing
    and decides nothing. It names a registration and passes `request` through;
    the trusted parent's delegate hook decides, and only that process spawns
    the child. Raises RuntimeError when no broker is in the environment and
    DelegateRefused (str(exc) is the broker's text) when the parent refuses;
    otherwise relays stdio until the child closes and returns 0.
    """
    conn, token = _broker_connection(
        "no parent broker is available; a delegation is requested from inside a "
        "session started through `driftward run`")
    payload = {"token": token, "op": "delegate", "to": to,
               "request": {} if request is None else request,
               "extra_args": [] if extra_args is None else list(extra_args)}
    chain_digest = os.environ.get(CHAIN_DIGEST_ENV)
    if chain_digest:
        payload["chain_sha256"] = chain_digest
    try:
        line = json.dumps(payload, separators=(",", ":")).encode("utf-8")
    except (TypeError, ValueError) as exc:
        conn.close()
        raise ValueError(f"delegate request is not JSON-serialisable: {exc}") from exc
    if len(line) > MAX_HANDSHAKE:
        conn.close()
        raise ValueError("delegate request is larger than the broker handshake limit")
    conn.sendall(line + b"\n")
    # The verdict comes after the hook verified a chain and signed a token.
    conn.settimeout(REPLY_TIMEOUT_S)
    response = json.loads(_recv_line(conn).decode("utf-8"))
    if not isinstance(response, dict) or response.get("ok") is not True:
        conn.close()
        error = response.get("error") if isinstance(response, dict) else None
        raise DelegateRefused(str(error or "the broker refused the delegation"))
    conn.settimeout(None)
    _relay_stdio(conn)
    return 0
