"""Orchestrate a monitored run: proxy up, policy enforced, child recorded."""

from __future__ import annotations

import hashlib
import json
import os
import platform
import subprocess
import sys
import threading
import time
from dataclasses import replace
from pathlib import Path

from . import backends, childenv
from .policy import Policy
from .proxy import start_proxy
from .recorder import Recorder


def _session_dir() -> Path:
    base = _driftward_home()
    sessions = base / "sessions"
    sessions.mkdir(parents=True, exist_ok=True)
    return sessions


def _driftward_home() -> Path:
    """Driftward's control-plane directory, locked to the owner (0700). Holds the
    signing key and session logs — the agent must never reach these."""
    home = Path(os.environ.get("DRIFTWARD_HOME", Path.home() / ".driftward"))
    home.mkdir(parents=True, exist_ok=True)
    try:
        home.chmod(0o700)
    except OSError:
        pass
    return home


# Grace period for eslogger's ES client to come up before we launch the child,
# so the child's earliest fork/exec are captured (they were missed when eslogger
# started after the child). Overridable for tests.
DEEP_READY_GRACE_S = 1.5


def _executable_identity(argv: list[str]) -> tuple[str | None, str | None]:
    """Resolve and hash the launched executable while it still represents the run.

    The digest is evidence of a runtime change, not a package provenance claim.
    Failures are deliberately non-fatal: recording must still work for virtual
    commands and unusual executable types.
    """
    import shutil

    resolved = shutil.which(argv[0]) or argv[0]
    try:
        real = os.path.realpath(resolved)
        digest = hashlib.sha256()
        with open(real, "rb") as handle:
            for chunk in iter(lambda: handle.read(1024 * 1024), b""):
                digest.update(chunk)
        return real, digest.hexdigest()
    except (OSError, TypeError, ValueError):
        return str(resolved) if resolved else None, None


def _policy_digest(policy: Policy) -> str:
    payload = json.dumps(policy.to_dict(), sort_keys=True, separators=(",", ":"))
    return hashlib.sha256(payload.encode("utf-8")).hexdigest()


def _profile_sha256(backend: str, cmd: list[str], argv: list[str]) -> str | None:
    """Digest of the compiled sandbox artifact exactly as the OS consumes it.

    Seatbelt enforces the SBPL text in the file handed to sandbox-exec, so the
    digest is of that file's bytes as written (not a recompilation, which could
    diverge from what is enforced). Bubblewrap has no profile file: its artifact
    is the bwrap argument vector ahead of the wrapped command, digested as a
    compact JSON array. A measured instance fact for layers that bind identity
    to the sandbox; None when it cannot be measured, never an exception.
    """
    try:
        if backend == "seatbelt" and cmd[:2] == ["/usr/bin/sandbox-exec", "-f"]:
            raw = Path(cmd[2]).read_bytes()
        elif backend == "bubblewrap" and argv and cmd[-len(argv):] == list(argv):
            raw = json.dumps(cmd[:-len(argv)], separators=(",", ":")).encode("utf-8")
        else:
            return None
    except (OSError, IndexError, TypeError, ValueError):
        return None
    return hashlib.sha256(raw).hexdigest()


def _start_deep_stream(rec, files: bool):
    """Start eslogger capture BEFORE the child. Returns a DeepStream (buffering
    until attach) or None. Best-effort; failure never breaks the run."""
    from . import deep

    if not deep.eslogger_available():
        rec.emit("deep.unavailable", {"reason": "eslogger not found"})
        return None
    events = deep.DEEP_FILE_EVENTS if files else deep.DEEP_EVENTS
    stream = deep.DeepStream(rec, events)
    if not stream.start():
        rec.emit("deep.unavailable", {"reason": "could not start eslogger"})
        return None
    rec.emit("deep.started", {"events": events})
    return stream


def _pump_mcp(proc, hook, rec, *, subject, binding, config, session, policy_sha256,
              timeout) -> int:
    """Run the JSON-RPC pump in place of proc.wait(), keeping the timeout semantics.

    The watchdog mirrors the plain path: `child.timeout` is recorded, then the
    server is terminated (killed after five more seconds). The record is written
    before the terminate so it can never land after the session is sealed.
    """
    from . import mcp_stdio

    rec.emit("mcp.pump.installed", {"hook": mcp_stdio.hook_label(hook),
                                    "hook_version": mcp_stdio.HOOK_VERSION})
    pump = mcp_stdio.McpStdioPump(proc, hook, subject=subject, binding=binding, config=config,
                                  session=session, policy_sha256=policy_sha256, emit=rec.emit)
    watchdog = None
    gate = threading.Lock()
    finished = False
    if timeout is not None:
        def expire():
            nonlocal finished
            with gate:
                if finished:
                    return
                rec.emit("child.timeout", {"timeout_s": timeout})
            proc.terminate()
            try:
                proc.wait(timeout=5)
            except subprocess.TimeoutExpired:
                proc.kill()
        watchdog = threading.Timer(timeout, expire)
        watchdog.daemon = True
        watchdog.start()
    try:
        return pump.run()
    finally:
        with gate:
            finished = True
        if watchdog is not None:
            watchdog.cancel()


def _isolation_kwargs(hooked: bool) -> dict:
    """Keyword arguments asking the backend for process isolation, for hooked sessions.

    With a hook installed the trusted parent holds the root of authority (a
    delegate hook reads the signing seed on every request), so the sandbox
    must also stop the agent from signalling, inspecting or attaching to
    processes outside it; the Seatbelt profile is allow-default and does not
    by itself. The keyword is passed exactly when a hook is installed, so an
    unhooked session compiles the same profile, byte for byte, as before.

    `backends.wrap(..., isolate_processes=)` is the backend half (the Seatbelt
    block is `seatbelt.PROCESS_ISOLATION_BLOCK`; bubblewrap already has its own
    process namespace). The keyword is passed only if `wrap` accepts it, so a
    replacement `wrap` with the older signature keeps working; a test pins
    that the real one does accept it, because otherwise hooked sessions would
    silently run without the isolation.
    """
    if not hooked:
        return {}
    import inspect

    try:
        parameters = inspect.signature(backends.wrap).parameters
    except (TypeError, ValueError):
        return {}
    accepts = "isolate_processes" in parameters or any(
        parameter.kind is parameter.VAR_KEYWORD for parameter in parameters.values())
    return {"isolate_processes": True} if accepts else {}


def _executable_reads(executable: str) -> list[str]:
    """The read rules `run` adds under strict-read for the executable it launches.

    The executable as found on PATH and as resolved, the directories holding
    both, and for a Node-installed tool its whole `node_modules` tree (the
    launcher is a link to a script that needs its package and dependencies).
    One function, so what a top-level session gets for its agent and what a
    delegated session gets for its delegate are the same rule by construction.
    """
    import shutil

    which = shutil.which(executable) or executable
    real = os.path.realpath(which)
    reads = [which, real, os.path.dirname(which) + "/**", os.path.dirname(real) + "/**"]
    if "/node_modules/" in real:
        reads.append(real.split("/node_modules/")[0] + "/node_modules/**")
    return reads


def _reads_beyond(policy: Policy, reads: list[str]) -> list[str]:
    """The directory trees in `reads` that `policy`'s read rules do not contain.

    Used only to warn (never to decide): under strict-read a delegated session
    is given read access to its own executable's directory, and that can be a
    place the delegating session cannot read. Only trees under the user's home
    matter, because strict-read confines nothing else. Containment is judged
    on canonical paths and only against the policy's own tree rules
    (`/dir/**`, `/dir/*`); a tree covered some other way is reported too,
    which errs toward saying more.
    """
    from .seatbelt import canonical

    home = os.path.realpath(os.path.expanduser("~"))

    def tree(rule: str) -> str | None:
        for suffix in ("/**", "/*"):
            if rule.endswith(suffix):
                return canonical(rule[: -len(suffix)] or "/")
        return None

    held = [base for base in (tree(rule) for rule in policy.filesystem.read) if base is not None]
    beyond: list[str] = []
    for rule in reads:
        base = tree(rule)
        if base is None or not (base == home or base.startswith(home + os.sep)):
            continue
        if not any(base == other or base.startswith(other.rstrip(os.sep) + os.sep)
                   for other in held) and base not in beyond:
            beyond.append(base)
    return beyond


def _protection_kwargs(protect: dict | None) -> dict:
    """Keyword arguments asking the backend to write-protect trusted code.

    `protect` is `codepath.protection()` for every enforced session that did
    not opt out (and for every hooked session), None for one that did, so the
    keyword is passed exactly when there is a mapping and an opted-out session
    makes the call earlier versions made. Why every session needs it: the
    unsandboxed parent is Python code on disk, and with a hook it also starts
    trusted `_serve` processes on the agent's request that import Driftward
    and the hooks. If the agent could write that code (a virtual environment
    inside the project, an editable checkout, a `__pycache__`) it would run
    outside the sandbox on the next launch and read the signing key; denying
    it read access to `$DRIFTWARD_HOME` would then protect nothing.

    The keyword is passed only if `backends.wrap` accepts it (same reason and
    same caveat as `_isolation_kwargs`; a test pins that the real one does).
    """
    if protect is None:
        return {}
    import inspect

    try:
        parameters = inspect.signature(backends.wrap).parameters
    except (TypeError, ValueError):
        return {}
    accepts = "protect" in parameters or any(
        parameter.kind is parameter.VAR_KEYWORD for parameter in parameters.values())
    return {"protect": protect} if accepts else {}


def _verify_isolation(backend: str, cmd: list[str], asked: dict) -> None:
    """Refuse a hooked Seatbelt session whose process isolation is not enforced.

    Raises `backends.IsolationUnverified` unless a sandboxed child is refused
    its unsandboxed parent's task ports on this system
    (`seatbelt.task_port_problem`). Only for a command that really is a
    `sandbox-exec` launch with the isolation block: bubblewrap has its own
    process namespace, and a replacement `wrap` that did not take the keyword
    compiled no block to verify.
    """
    if (backend != "seatbelt" or asked.get("isolate_processes") is not True
            or cmd[:2] != ["/usr/bin/sandbox-exec", "-f"]):
        return
    from . import seatbelt

    problem = seatbelt.task_port_problem()
    if problem is not None:
        raise backends.IsolationUnverified(problem)


def run(argv: list[str], policy: Policy, *, enforce: bool, session: str | None = None,
        agent: str | None = None, deep: bool = False, deep_files: bool = False,
        quiet: bool = False, timeout: float | None = None,
        allow_record_fallback: bool = False, subject: dict | None = None,
        env_overrides: dict[str, str] | None = None,
        mcp_configs: list[str] | None = None, enable_mcp_broker: bool = True,
        rpc_hook=None, rpc_binding: dict | None = None,
        rpc_config: dict | None = None, broker_hooks: dict | None = None,
        agent_defs: list | None = None, mcp_snapshot: dict | None = None) -> int:
    """Run `argv` under Driftward. If enforce is False, record-only (no sandbox).

    deep=True additionally streams macOS Endpoint Security events (via eslogger)
    for the child's process subtree — comprehensive file/process recording. It is
    best-effort and needs sudo + Full Disk Access; failure never breaks the run.
    timeout kills the child after N seconds (used for time-boxed detonation).
    rpc_hook installs the JSON-RPC decision pump from `mcp_stdio`: the server
    gets piped stdio and every message is recorded and offered to the hook
    before it crosses; rpc_binding and rpc_config are carried into every
    RpcContext. It is accepted only for MCP subjects (subject["kind"] ==
    "mcp"), whose stdio is a JSON-RPC stream; for any other subject it raises
    ValueError before a session exists, because a caller that supplied a
    decision hook and silently got no decision point would record a normal
    session while enforcing nothing. Without a hook the child inherits stdio
    exactly as before.
    broker_hooks ({"launch", "delegate", "hook_spec"}) is handed to the parent
    MCP broker: the launch hook gates every wrapped-server launch in this
    process, and hook_spec is written into each grant so the `_serve` child
    installs the same rpc hook. Without it the broker behaves as before.
    agent_defs (a list of AgentDefinition with unique names) registers the
    agents the broker's `delegate` op may start. They are snapshotted here,
    before the agent exists, together with this session's policy exactly as it
    was passed in, the agent key and the declared remote endpoints: a
    delegated session runs under that same configured policy and environment
    allow-list, never a wider one.
    mcp_snapshot (delegated sessions only) is the delegating broker's
    McpSnapshot: the MCP registrations and remote hosts are taken from it by
    value and no MCP config file is read, because those files live in the
    project directory, which every sandbox of the session may write. It
    cannot be combined with mcp_configs. Both are refused for MCP subjects and
    validated before any session exists.

    Every enforced session asks the sandbox for write protection of the code
    this process and its `_serve` children load, whatever the policy's write
    rules say, and for pinning of the names that lead to that code and to
    `$DRIFTWARD_HOME`, so neither can be moved out from under its path rule
    (`codepath.protection`, `_protection_kwargs`); the backend pins the names
    on the way to every denied path of the policy on its own. The policy's
    `protect_trusted_code: false` drops the trusted-code mapping (one line on
    stderr says so); the pinned names of the deny list have no opt-out.

    With a hook installed (broker_hooks or rpc_hook) the unsandboxed parent
    holds the root of authority and imports hooks in new trusted processes on
    the agent's request, so two more things happen: process isolation
    (`_isolation_kwargs`), measured on this system before the child starts
    (`_verify_isolation`; if it does not hold the session is refused like a
    missing sandbox), and the opt-out above is ignored (the layer that
    installed the hook relies on the protection; stderr says it was ignored).
    """
    if not argv:
        raise ValueError("nothing to run")
    if broker_hooks is not None:
        # A malformed hook map must fail here, before a session log exists,
        # not inside the broker after session.start was already written.
        from . import mcp_broker
        mcp_broker.split_hooks(broker_hooks)
    if rpc_hook is not None and (subject or {}).get("kind") != "mcp":
        raise ValueError("rpc_hook is only supported for subjects of kind 'mcp'")
    snapshot_remotes = None
    if agent_defs is not None:
        if (subject or {}).get("kind") == "mcp":
            raise ValueError("agent_defs is not supported for subjects of kind 'mcp'")
        from .agentdef import checked_definitions
        agent_defs = checked_definitions(agent_defs)
    if mcp_snapshot is not None:
        if (subject or {}).get("kind") == "mcp":
            raise ValueError("mcp_snapshot is not supported for subjects of kind 'mcp'")
        if mcp_configs is not None:
            # A delegated session that also read config files would launch
            # whatever its caller wrote into the project directory.
            raise ValueError("mcp_snapshot cannot be combined with mcp_configs")
        from . import mcp_broker
        _servers, snapshot_remotes = mcp_broker.checked_snapshot(mcp_snapshot)
    # The policy as configured, before the control-plane deny and the
    # executable's read rules are added below: this, and nothing derived from
    # it, is what a delegated session is given.
    session_policy = policy
    hooked = broker_hooks is not None or rpc_hook is not None

    # Protect Driftward's own control plane: the agent must never read the signing
    # key or session logs (that would let it forge/alter its own receipts), nor
    # write into Driftward's home. Injected into every policy regardless of the
    # user's rules.
    home = _driftward_home()
    # The code this process and its `_serve` children load is part of what the
    # sandbox must not touch (see `codepath`), in every enforced session.
    # Worked out here, in the trusted parent, before the broker or the agent
    # exist. Only the exact value False opts out, so a value of another type
    # protects (fail closed); and only an unhooked session may opt out: with a
    # hook installed the parent holds the root of authority and the layer that
    # installed the hook relies on the protection, so it is kept and the
    # override is said out loud. The names on the way to `$DRIFTWARD_HOME`
    # are pinned by the backend from the deny injected below whatever the
    # flag says; `pin=` here is the same names for a session that keeps the
    # mapping, so the home is covered by both blocks of the profile.
    protect = None
    opted_out = policy.protect_trusted_code is False
    if not opted_out or hooked:
        from . import codepath
        protect = codepath.protection(pin=[str(home)])
        if opted_out and enforce:
            print("driftward: protect_trusted_code: false is ignored in a session with a hook; "
                  "the trusted parent's code stays write-protected.", file=sys.stderr)
    elif enforce:
        print("driftward: trusted-code write protection is off for this session "
              "(protect_trusted_code: false): the sandbox may write the Python environment "
              "that runs Driftward, and code planted there runs unsandboxed on the next launch.",
              file=sys.stderr)
    extra_reads: list[str] = []
    # Under strict-read, reads under $HOME are denied except the allow-list — but
    # the agent's OWN binary is often installed under $HOME (npm global, ~/.local,
    # nvm). Always allow reading/exec of the executable being run, or the sandbox
    # can't even launch it ("execvp: No such file or directory").
    if policy.strict_read:
        import shutil as _shutil

        extra_reads = _executable_reads(argv[0])
        # Wrapped MCP configs execute the small public Driftward shim from inside
        # this sandbox. Its source is safe to expose; DRIFTWARD_HOME remains denied.
        driftward_bin = _shutil.which("driftward")
        if driftward_bin:
            driftward_real = os.path.realpath(driftward_bin)
            extra_reads.extend([driftward_bin, driftward_real,
                                os.path.dirname(driftward_bin) + "/**",
                                os.path.dirname(driftward_real) + "/**"])
        extra_reads.append(str(Path(__file__).resolve().parent) + "/**")
    policy = replace(
        policy,
        filesystem=replace(
            policy.filesystem,
            deny=list(policy.filesystem.deny) + [str(home) + "/**"],
            read=list(policy.filesystem.read) + extra_reads,
        ),
    )
    if agent_defs and policy.strict_read:
        # The one way a delegated session's sandbox differs from this one: it
        # gets the read rules above for ITS executable. Said out loud, before
        # the agent starts, for every delegate whose rules this session's
        # policy does not already contain.
        for definition in agent_defs:
            beyond = _reads_beyond(policy, _executable_reads(definition.argv[0]))
            if beyond:
                print(f"driftward: delegate '{definition.name}' will be able to read "
                      f"{', '.join(beyond)} (its own executable's location), which this "
                      "session cannot. See docs/LIMITATIONS.md item 13.", file=sys.stderr)

    # Millisecond suffix so two sessions started in the same second don't collide
    # (which would overwrite the earlier log).
    stamp = session or (time.strftime("%Y%m%d-%H%M%S")
                        + f"-{int(time.time() * 1000) % 1000:03d}-{os.getpid()}")
    log_path = _session_dir() / f"{stamp}.log"
    rec = Recorder(log_path)
    executable, executable_sha256 = _executable_identity(argv)
    rec.start(
        {
            "argv": argv,
            "policy": policy.name,
            "policy_sha256": _policy_digest(policy),
            "agent": agent,
            # An explicit behavioral principal (e.g. an MCP server run as its own
            # identity) so its capabilities baseline and drift are tracked apart
            # from the agent that launched it.
            "subject": subject,
            "enforce": enforce,
            "cwd": os.getcwd(),
            "platform": platform.system().lower(),
            "executable": executable,
            "executable_sha256": executable_sha256,
            "driftward_pid": os.getpid(),
        }
    )

    # Record whether the macOS Keychain was left readable, so the flight report
    # is explicit about it (an agent that logs in via the keychain needs this;
    # the report should never leave that access invisible).
    if sys.platform == "darwin":
        from .policy import keychain_allowed
        rec.emit("policy.keychain", {"readable": keychain_allowed(policy)})

    approval_cache = None
    if policy.on_violation == "ask":
        from . import approvals
        # Interactive TTY prompt when possible; otherwise fail safe (auto-deny).
        decider = approvals.tty_decider() if sys.stdin.isatty() else approvals.auto_decider(approvals.DENY)
        approval_cache = approvals.DecisionCache(decider)
        if not sys.stdin.isatty():
            print("driftward: on_violation=ask but no TTY — unlisted hosts will be denied.",
                  file=sys.stderr)

    broker = None
    if enable_mcp_broker and (subject or {}).get("kind") != "mcp":
        from . import mcp, mcp_broker
        # New keywords travel downstream only when they are set, so a plain run
        # makes exactly the call it always made.
        remotes = None
        extra = {}
        if snapshot_remotes is not None:
            # A delegated session: registrations and remote hosts by value,
            # no discovery path and no config file is read.
            remotes = snapshot_remotes
            extra["snapshot"] = mcp_snapshot
        elif agent_defs is not None:
            # The broker hands the declared endpoints to delegated sessions,
            # so they are worked out before it starts.
            remotes = mcp.remote_endpoints(mcp_configs)
        if agent_defs is not None:
            extra.update(agent_defs=agent_defs, session_policy=session_policy, agent=agent,
                         remotes=[{"name": r["name"], "host": r["host"]} for r in remotes])
        if protect is not None and hooked:
            # The broker tells each `_serve` it starts where hooks may be
            # imported from: the trees this session write-protects. Only a
            # hooked session imports hooks, so an unhooked one keeps making
            # the broker call it always made.
            extra["trusted_code"] = list(protect["trees"])
        broker = mcp_broker.start_for_configs(mcp_configs, recorder=rec, hooks=broker_hooks,
                                              session=stamp, **extra)
        # Remote (url/SSE) MCP servers can't be sandboxed — there's no local
        # process — but the agent still needs to reach the ones it's configured
        # for, and that traffic should be recorded, not silently blocked by
        # default-deny egress. Allow-list exactly the declared endpoints and log
        # them as declared, so a rug-pulled URL is visible in the flight report.
        if remotes is None:
            remotes = mcp.remote_endpoints(mcp_configs)
        new_hosts = sorted({r["host"] for r in remotes} - set(policy.network.allow))
        if new_hosts:
            policy = replace(policy, network=replace(
                policy.network, allow=sorted(set(policy.network.allow) | set(new_hosts))))
            for remote in remotes:
                rec.emit("mcp.remote.declared", {"name": remote["name"], "host": remote["host"]})
            print(f"driftward: {len(new_hosts)} declared remote MCP endpoint(s) allow-listed and "
                  f"recorded (not sandboxed): {', '.join(new_hosts)}", file=sys.stderr)

    proxy = start_proxy(rec, policy, cache=approval_cache)
    proxy_url = f"http://127.0.0.1:{proxy.port}"
    rec.emit("proxy.up", {"port": proxy.port})

    # Scrub the environment to a safe allow-list so shell secrets (AWS keys,
    # GitHub token, DB URLs) don't leak into the agent. Only safe base vars, the
    # agent's own provider keys, and policy-allow-listed names pass through.
    overrides = dict(env_overrides or {})
    overrides.update({
        "HTTP_PROXY": proxy_url, "HTTPS_PROXY": proxy_url,
        "http_proxy": proxy_url, "https_proxy": proxy_url, "ALL_PROXY": proxy_url,
        "DRIFTWARD_ACTIVE": "1", "DRIFTWARD_SESSION": stamp,
    })
    if broker:
        from .mcp_broker import BROKER_ENV, TOKEN_ENV
        overrides[BROKER_ENV] = broker.address
        overrides[TOKEN_ENV] = broker.token
    child_env = childenv.build_child_env(policy, overrides, agent=agent)
    # Record credential *names*, never values.  This makes a new environment
    # grant visible in behavior diffs even when the process never uses it.
    credential_names = sorted((childenv.provider_keys_for(agent) | set(policy.env_allow))
                              & set(child_env))
    rec.emit("env.allowed", {"names": credential_names})
    scrubbed = childenv.scrubbed_names(policy, agent=agent)
    if scrubbed:
        rec.emit("env.scrubbed", {"count": len(scrubbed), "names": scrubbed[:50]})

    cleanup = None
    if enforce:
        try:
            isolation = _isolation_kwargs(hooked)
            protection = _protection_kwargs(protect)
            cmd, cleanup, backend = backends.wrap(
                policy, argv, proxy.port, broker_port=broker.port if broker else None,
                **isolation, **protection)
            try:
                _verify_isolation(backend, cmd, isolation)
            except backends.IsolationUnverified:
                cleanup()
                cleanup = None
                raise
            rec.emit("policy.compiled", {"backend": backend,
                                         "profile_sha256": _profile_sha256(backend, cmd, argv)})
            if protection:
                # Fail closed, but say so: a session that cannot write its own
                # project (the parent was started with the project on its
                # module path) or its project's virtual environment is hard to
                # diagnose from an EPERM.
                from . import codepath
                for note in codepath.working_directory_notes(os.getcwd(), protect["trees"]):
                    print(f"driftward: {note}", file=sys.stderr)
            if backend == "bubblewrap":
                # The mount backend fails closed on a WHOLE writable tree when
                # a symbolic link lies on the way to trusted code or a denied
                # path inside it, or when a write-list tree is trusted code;
                # the real tree may lie outside the working directory, where
                # the note above does not look. With or without the mapping:
                # the deny-list pins alone can do it.
                from . import linux
                for note in linux.read_only_notes(policy, protect=protect):
                    print(f"driftward: {note}", file=sys.stderr)
        except backends.BackendUnavailable as exc:
            unavailable = (str(exc) if isinstance(exc, backends.IsolationUnverified)
                           else backends.unavailable_reason())
            print(f"driftward: enforcement unavailable — {unavailable}",
                  file=sys.stderr)
            rec.emit("enforce.unavailable", {"platform": sys.platform, "reason": unavailable})
            if not allow_record_fallback:
                print("driftward: refusing to run without enforcement. Use 'driftward record' "
                      "or --allow-record-fallback to opt in.", file=sys.stderr)
                code = 125
                rec.emit("child.exit", {"code": code, "duration_s": 0.0,
                                        "interrupted": False, "not_started": True})
                if broker:
                    broker.close()
                rec.seal({"exit_code": code, "enforcement_unavailable": True})
                proxy.shutdown()
                proxy.server_close()
                return code
            print("driftward: explicit fallback enabled — proxy-honoring egress is captured; "
                  "there is no OS sandbox.", file=sys.stderr)
            enforce = False
            cmd = list(argv)
    else:
        cmd = list(argv)

    # Start deep capture BEFORE the child and give eslogger a moment to be ready,
    # so the child's first fork/exec aren't lost to eslogger's startup latency.
    deep_stream = None
    if deep:
        deep_stream = _start_deep_stream(rec, deep_files)
        if deep_stream:
            time.sleep(DEEP_READY_GRACE_S)

    rec.emit("child.start", {"cmd": cmd})
    started = time.time()
    interrupted = False
    proc = None
    devnull = None
    pump_hook = rpc_hook   # validated above: present only for an MCP subject
    try:
        # Popen (not run) so we can seal cleanly on Ctrl-C while still letting the
        # signal reach the child, which shares our foreground process group.
        if pump_hook is not None:
            # An MCP subject with a decision hook: the server's stdio becomes
            # pipes and the pump sits between them and ours (the broker socket
            # in `mcp _serve`), so every JSON-RPC line is parsed, recorded and
            # decided before it crosses. stderr stays inherited unless quiet.
            if quiet:
                devnull = open(os.devnull, "wb")
            proc = subprocess.Popen(cmd, env=child_env, stdin=subprocess.PIPE,
                                    stdout=subprocess.PIPE, stderr=devnull)
        elif quiet:
            devnull = open(os.devnull, "wb")
            proc = subprocess.Popen(cmd, env=child_env, stdout=devnull, stderr=devnull)
        else:
            proc = subprocess.Popen(cmd, env=child_env)
        if deep_stream:
            deep_stream.attach(proc.pid)  # child pid known → replay buffer + go live
        if pump_hook is not None:
            # policy is not modified after session.start for MCP subjects (the
            # remote-endpoint rewrite above runs only with the broker), so this
            # digest equals session.start.policy_sha256.
            code = _pump_mcp(proc, pump_hook, rec, subject=subject, binding=rpc_binding,
                             config=rpc_config, session=stamp,
                             policy_sha256=_policy_digest(policy), timeout=timeout)
        else:
            try:
                code = proc.wait(timeout=timeout)
            except subprocess.TimeoutExpired:
                rec.emit("child.timeout", {"timeout_s": timeout})
                proc.terminate()
                try:
                    code = proc.wait(timeout=5)
                except subprocess.TimeoutExpired:
                    proc.kill()
                    code = proc.wait()
    except FileNotFoundError as exc:
        rec.emit("child.error", {"error": str(exc)})
        code = 127
    except KeyboardInterrupt:
        interrupted = True
        rec.emit("child.interrupt", {"signal": "SIGINT"})
        if proc and proc.poll() is None:
            proc.terminate()
            try:
                code = proc.wait(timeout=5)
            except subprocess.TimeoutExpired:
                proc.kill()
                code = proc.wait()
        else:
            code = 130
    finally:
        if deep_stream:
            summ = deep_stream.finish()
            total = sum(summ.get("events", {}).values())
            if total == 0 and deep_stream.reason:
                summ["note"] = deep_stream.reason
                print(f"driftward: deep recording captured nothing — {deep_stream.reason}",
                      file=sys.stderr)
            rec.emit("deep.summary", summ)
        if cleanup:
            cleanup()
        if devnull:
            devnull.close()

    if approval_cache and approval_cache.learned:
        learned = sorted(approval_cache.learned)
        rec.emit("approval.learned", {"hosts": learned})
        print(f"driftward: approved this session — add to your allow-list: {', '.join(learned)}",
              file=sys.stderr)

    rec.emit("child.exit", {"code": code, "duration_s": round(time.time() - started, 3),
                            "interrupted": interrupted})
    if broker:
        broker.close()
    rec.seal({"exit_code": code, "interrupted": interrupted})
    proxy.shutdown()
    proxy.server_close()

    if not quiet:
        print(f"\ndriftward: session recorded → {log_path}", file=sys.stderr)
        print(f"driftward: run 'driftward report {log_path.name}' to see what happened", file=sys.stderr)
    return code
