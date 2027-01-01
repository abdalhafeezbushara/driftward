"""Compile a Driftward Policy into a macOS Seatbelt (SBPL) profile.

Seatbelt is the sandbox enforced by `sandbox-exec`. It reads a profile written
in Sandbox Profile Language (SBPL), a TinyScheme dialect. We start from
`(allow default)` and carve out denials, because a coding agent legitimately
touches a huge and unpredictable set of system paths (interpreters, temp files,
caches); an allow-by-default-deny-the-dangerous model is what actually survives
real agent workloads without breaking them constantly.

Three hard-won details:
  * Later rules override earlier ones in SBPL, so all deny rules come after
    `(allow default)`.
  * Every filesystem path is canonicalized with realpath. macOS aliases
    /tmp -> /private/tmp, /etc -> /private/etc, /var -> /private/var, and a
    deny written against the alias silently matches nothing. This module
    expands ~ and $VARS, then resolves the longest existing real prefix so a
    glob under a not-yet-created dir still canonicalizes correctly.
  * A path rule is only as strong as the names on the way to it. Seatbelt
    matches the path as it is at the time of the access, so a deny on
    `/a/b/secret` says nothing about `mv /a/b /a/c`: afterwards the same
    files are `/a/c/secret/...` and no rule names them (measured on macOS 26
    and 27, in the default write posture and under `strict_fs` whenever the
    write list covers the parent; renaming `secret` itself, hard links and
    symbolic links into it were already denied). So every profile ends with
    `(deny file-write* (literal P))` for every ancestor directory and every
    symbolic link on the way to every denied path (`codepath.rule_pins`):
    the node itself cannot be renamed, removed, replaced or re-pointed, while
    creating, editing and removing entries inside it stays allowed. The same
    rule shape protects the trusted parent's code and `$DRIFTWARD_HOME`
    (`_protection_lines`). Neither is opt-out: a deny the user asked for that
    holds only until its parent is renamed is not a deny.

Network note: SBPL host-based filtering is unreliable across macOS versions, so
Driftward does NOT try to express per-host rules in Seatbelt. Instead the profile
permits localhost (so tools can reach the Driftward egress proxy) and the proxy
enforces the host allow/deny list. `deny_all_other` here tightens Seatbelt to
localhost-only egress, which forces even direct-socket malware through nothing —
it just fails — while well-behaved tools use the proxy.
"""

from __future__ import annotations

import os
from pathlib import Path

from .policy import Policy


def _expand(path: str) -> str:
    return os.path.expandvars(os.path.expanduser(path))


def _glob_root(path: str) -> str:
    """The literal prefix of a glob, up to the first wildcard."""
    for i, ch in enumerate(path):
        if ch in "*?[":
            return path[:i]
    return path


def canonical(path: str) -> str:
    """Expand and canonicalize a (possibly glob) path to its real location.

    We resolve the longest existing prefix so that a rule like ``~/proj/**``
    still lands on ``/Users/x/proj`` even though ``**`` is not a real dir.
    """
    expanded = _expand(path)
    root = _glob_root(expanded)
    if not root:
        return expanded
    # Walk up to the longest existing ancestor, resolve it, re-attach the tail.
    p = Path(root)
    existing = p
    while not existing.exists() and existing != existing.parent:
        existing = existing.parent
    try:
        real = os.path.realpath(existing)
    except OSError:
        real = str(existing)
    tail = os.path.relpath(root, str(existing)) if str(existing) != root else ""
    resolved_root = real if not tail or tail == "." else os.path.join(real, tail)
    remainder = expanded[len(root):]
    return resolved_root + remainder


def _sbpl_subpath(path: str) -> str:
    r"""Render a canonical glob path as an SBPL filter.

    SBPL has (subpath "...") for a directory tree and (literal "...") for one
    file. We translate:
      /dir/**  -> (subpath "/dir")           whole tree
      /dir/*   -> (subpath "/dir")           one level, approximated as subtree
      **/.env  -> (regex #"/\.env$")         suffix match anywhere
      /a/b.txt -> (literal "/a/b.txt")       exact file
    """
    if path.endswith("/**") or path.endswith("/*"):
        base = path[:-3] if path.endswith("/**") else path[:-2]
        return f'(subpath {_quote(base)})'
    if "*" not in path and "?" not in path and "[" not in path:
        return f'(literal {_quote(path)})'
    if path.startswith("**/"):
        # A suffix match anywhere. Convert the glob suffix to an SBPL regex:
        # literal chars are escaped, '*' → [^/]* (so **/.env.* matches
        # .env.local), '?' → [^/]. A naive replace of '.' alone leaves '*' as a
        # regex quantifier and silently fails to match .env.local.
        return f'(regex #"/{_glob_suffix_to_regex(path[3:])}$")'
    # Fallback: match the literal prefix as a subpath.
    root = _glob_root(path).rstrip("/")
    if root:
        return f'(subpath {_quote(root)})'
    return f'(literal {_quote(path)})'


def _glob_suffix_to_regex(suffix: str) -> str:
    """Translate a filename glob suffix to an SBPL regex body.

    '*' matches within a path segment ([^/]*), '?' matches one non-slash char,
    everything else is escaped literally. So '.env.*' → '\\.env\\.[^/]*', which
    matches '.env.local' and '.env.production' (the naive '\\.env\\.*' does not).
    """
    out = []
    for ch in suffix:
        if ch == "*":
            out.append("[^/]*")
        elif ch == "?":
            out.append("[^/]")
        elif ch in ".^$+{}()[]|\\":
            out.append("\\" + ch)
        else:
            out.append(ch)
    return "".join(out)


def _quote(s: str) -> str:
    return '"' + s.replace("\\", "\\\\").replace('"', '\\"') + '"'


# Appended, verbatim and last, when a session asks for process isolation.
#
# Why it exists: the profile is allow-default with file, exec and network
# rules. Nothing in it stops a sandboxed process from signalling or inspecting
# a process OUTSIDE the sandbox, or from asking for another process's task
# port. With a hook installed the unsandboxed parent holds the root of
# authority (a delegate hook reads the signing seed on every request), so the
# agent must not be able to stop, stall, inspect or attach to that parent.
#
# Why "deny, then allow self and same-sandbox" and not `(target others)`: the
# form `(deny signal (target others))` was measured and does NOT deny a signal
# to the parent. Later rules win in SBPL, so each operation is denied outright
# and then re-allowed for the process itself and for processes in the same
# sandbox (the agent's own children), which real agent workloads need.
#
# What was measured (macOS 26, sandbox-exec, harmless probes only): a sandboxed
# child cannot send a signal to its unsandboxed parent and cannot query it with
# proc_pidpath; it can still do both to itself and to its own children.
#
# The task-port rule is measured too, by `task_port_problem()` below, on every
# hooked session: under this block a sandboxed child is refused every flavour
# of its unsandboxed parent's task port, including the name port, which the
# same child obtains when the block is absent. That difference is what shows
# the rule is enforced; the control and read ports are refused by the system
# for an unentitled caller with or without a sandbox, so their refusal alone
# would prove nothing about the profile.
PROCESS_ISOLATION_BLOCK: tuple[str, ...] = (
    ";; --- process isolation (hooked sessions) ---",
    "(deny mach-priv-task-port)",
    "(allow mach-priv-task-port (target same-sandbox))",
    "(deny process-info*)",
    "(allow process-info* (target self))",
    "(allow process-info* (target same-sandbox))",
    "(deny signal)",
    "(allow signal (target self))",
    "(allow signal (target same-sandbox))",
)


PINNED_HEADER = ";; --- pinned names: every directory and link on the way to a denied path ---"
TRUSTED_CODE_HEADER = ";; --- trusted code and pinned names ---"

# What strict_fs re-allows on top of the policy's write list, so real agent
# workloads keep working: the two temp trees as SUBTREES (`/**`: creating a
# file inside them is a write to a path below the node; a rule on the node
# alone, as earlier versions compiled, let `touch /private/tmp/x` and `mktemp`
# fail with EPERM) and three device nodes as the single files they are. /tmp
# is not listed: canonical() maps it to /private/tmp, and it would only be
# the same rule twice. Everything the policy denies, every pinned name and
# the trusted code are re-asserted AFTER these, because later rules win: a
# `$DRIFTWARD_HOME` or a trusted tree placed under temp stays protected.
STRICT_FS_REALLOW: tuple[str, ...] = (
    "/dev/null", "/dev/dtracehelper", "/dev/tty",
    "/private/var/folders/**", "/private/tmp/**",
)


def _pinned_lines(policy: Policy) -> list[str]:
    """The pinned-names block for the policy's own deny list, or [] when it
    has no rooted deny.

    One `(deny file-write* (literal P))` per name in
    `codepath.rule_pins(policy.filesystem.deny)`: every ancestor directory and
    every symbolic link on the way to every denied path, as written and as
    resolved, sorted. `file-write*` on the node itself denies renaming it,
    removing it, replacing it (`renamex_np`, an exchange) and re-pointing a
    link, and nothing else: entries inside the directory are other paths, so
    `~/.config/newtool/x` can still be created while `~/.config` cannot be
    moved. Names that do not exist are pinned too (`codepath`).

    Emitted after every file rule of the policy, so no write allow-list and no
    `strict_fs` re-allow of a temp tree can reopen a name (later rules win).
    A policy whose denies are all `**/name` suffix rules has nothing to pin
    and gets no block, so its profile is byte-identical to earlier versions.
    """
    from . import codepath

    pins = codepath.rule_pins(policy.filesystem.deny)
    if not pins:
        return []
    lines = [PINNED_HEADER]
    lines.extend(f"(deny file-write* (literal {_quote(path)}))" for path in pins)
    return lines


def _protection_lines(protect) -> list[str]:
    """SBPL write denials for a `codepath.protection()` mapping.

    Why it exists: the unsandboxed parent is Python code on disk, and in a
    hooked session it starts further trusted processes on the agent's request
    that import that code and the hooks. An agent that can write one of the
    directories that code is loaded from (or a `__pycache__` in it) runs
    outside the sandbox on the next launch and reads the signing key. The
    session's write allow-list cannot be trusted to exclude them: a virtual
    environment inside the project, or a checkout that is the project, is
    inside it. `runner.run` asks for this in every enforced session (opt-out:
    `protect_trusted_code: false`; a hooked session ignores the opt-out).

    Two kinds of rule, both `file-write*` only (reading the code stays
    allowed; the in-sandbox shim imports it):

    * `(subpath T)` for every tree: nothing in or below it can be created,
      changed, renamed or removed;
    * `(literal P)` for every pinned name: the directory or link itself cannot
      be renamed, removed or replaced, while creating entries inside it stays
      allowed. Without these a path rule is only as strong as the weakest
      ancestor: Seatbelt matches the path at the time of the access, so
      renaming an ancestor takes the tree out from under its rule (measured;
      see `driftward/codepath.py`). The names leading to `$DRIFTWARD_HOME` are
      pinned for the same reason: after an ancestor rename the key would be
      readable under its new name.

    A pure function of the mapping: the block is the same text under every
    policy, so a name that the policy's own pinned block already carries
    appears twice. Two identical deny rules are one rule to Seatbelt; the
    invariant that the block depends on nothing but the mapping is worth
    more than the line.
    """
    from . import codepath

    trees, pinned = codepath.checked_protection(protect)
    lines = [TRUSTED_CODE_HEADER]
    lines.extend(f"(deny file-write* (subpath {_quote(path)}))" for path in trees)
    lines.extend(f"(deny file-write* (literal {_quote(path)}))" for path in pinned)
    return lines


def compile_profile(policy: Policy, proxy_port: int | None = None,
                    broker_port: int | None = None,
                    isolate_processes: bool = False, protect: dict | None = None) -> str:
    """Return an SBPL profile string enforcing `policy`.

    `isolate_processes` appends `PROCESS_ISOLATION_BLOCK` after the network
    rules. It is opt-in (the runner asks for it exactly when a hook is
    installed): with the default the profile, and therefore the recorded
    `profile_sha256`, is byte-identical to what earlier versions compiled.
    Only the exact value True switches it on, and only False (or the default)
    switches it off; anything else is refused, so a caller's typo can neither
    silently drop the isolation it asked for nor change an unhooked profile.

    `protect` (a `codepath.protection()` mapping, or None) appends the write
    denials of `_protection_lines` after the network rules and before the
    isolation block. Later rules win in SBPL, so no write rule of the policy,
    not even a `strict_fs` allow-list that names the same directory, reopens
    them. With None (a session that opted out with `protect_trusted_code:
    false`) nothing is added. A malformed mapping is a ValueError.

    Independently of both flags, every profile pins the names on the way to
    every denied path (`_pinned_lines`), in the same position: after every
    file rule of the policy, before the trusted-code and isolation blocks.
    Profile layout, in order: filesystem denials; the strict_fs block (deny
    all writes, re-allow the write list and `STRICT_FS_REALLOW`, re-deny the
    deny list); the strict_read block; process denials; network; pinned
    names; trusted code; process isolation.
    """
    if not isinstance(isolate_processes, bool):
        raise ValueError("isolate_processes must be a bool")
    protection_lines = _protection_lines(protect) if protect is not None else []
    lines: list[str] = [
        "(version 1)",
        ";; Generated by Driftward. Do not edit by hand.",
        f";; policy: {policy.name}",
        "(allow default)",
        "",
        ";; --- filesystem denials (deny wins) ---",
    ]

    for raw in policy.filesystem.deny:
        real = canonical(raw)
        lines.append(f"(deny file-read* file-write* {_sbpl_subpath(real)}) ;; {raw}")

    # Strict filesystem mode: deny ALL writes, then re-allow only the write
    # allow-list. Later SBPL rules win, so the re-allows override the blanket
    # deny; the secret denials above still stand because they also deny reads and
    # are not re-allowed here. The temp trees and a few device nodes
    # (STRICT_FS_REALLOW) are re-allowed so real agent workloads keep working;
    # the deny list is re-asserted right after, and the pinned names and the
    # trusted code follow later still, so nothing under temp that a policy
    # denies or protects is reopened by the re-allow.
    if policy.strict_fs:
        lines.append("")
        lines.append(";; --- strict filesystem: deny all writes, re-allow the allow-list ---")
        lines.append("(deny file-write*)")
        for raw in [*policy.filesystem.write, *STRICT_FS_REALLOW]:
            real = canonical(raw)
            lines.append(f"(allow file-write* {_sbpl_subpath(real)}) ;; {raw}")
        # Re-assert secret write denials so nothing in the allow-list re-opens them.
        for raw in policy.filesystem.deny:
            real = canonical(raw)
            lines.append(f"(deny file-write* {_sbpl_subpath(real)}) ;; strict re-deny {raw}")

    # Strict reads: confine reads under the user's home to the read allow-list.
    # System paths (/usr, /System, /Library, …) stay readable so the agent runs;
    # the user's other data (~/Documents, other repos, browser profiles) does not.
    if policy.strict_read:
        home = os.path.expanduser("~")
        lines.append("")
        lines.append(";; --- strict reads: deny home reads, re-allow the read allow-list ---")
        lines.append(f'(deny file-read* (subpath {_quote(home)}))')
        for raw in policy.filesystem.read:
            real = canonical(raw)
            # Only re-allow paths under home; system paths are already allowed.
            if real.startswith(home):
                lines.append(f"(allow file-read* {_sbpl_subpath(real)}) ;; {raw}")
        # Re-assert secret read denials last so a broad re-allow can't reopen them.
        for raw in policy.filesystem.deny:
            real = canonical(raw)
            if real.startswith(home):
                lines.append(f"(deny file-read* {_sbpl_subpath(real)}) ;; strict re-deny {raw}")

    lines.append("")
    lines.append(";; --- process denials ---")
    for name in policy.process.deny:
        # Deny exec of the named binary anywhere on PATH by basename via regex.
        esc = name.replace("\\", "\\\\").replace(".", r"\.")
        lines.append(f'(deny process-exec* (regex #"/{esc}$")) ;; {name}')

    lines.append("")
    lines.append(";; --- network ---")
    if policy.network.deny_all_other:
        # Pin egress to the Driftward proxy ONLY — a single loopback port. This
        # forces all real traffic through the recording proxy and, unlike a
        # blanket localhost allow, does NOT expose other local services (a
        # Postgres on 5432, a Docker/SSH-agent unix socket, etc.). Unix-domain
        # sockets are denied outright for the same reason.
        lines.append("(deny network-outbound)")
        if proxy_port:
            lines.append(f'(allow network-outbound (remote ip "localhost:{int(proxy_port)}"))')
        else:
            lines.append('(allow network-outbound (remote ip "localhost:*"))')
        if broker_port:
            # A wrapped MCP shim reaches only this parent-owned authenticated
            # endpoint; other loopback services stay inaccessible.
            lines.append(f'(allow network-outbound (remote ip "localhost:{int(broker_port)}"))')
    else:
        lines.append("(allow network*)")

    pinned_lines = _pinned_lines(policy)
    if pinned_lines:
        # After every file rule of the policy: later rules win, so nothing
        # above (a write allow-list, a strict-fs re-allow of temp) can reopen
        # a name on the way to a denied path.
        lines.append("")
        lines.extend(pinned_lines)

    if protection_lines:
        # Same position, same reason.
        lines.append("")
        lines.extend(protection_lines)

    if isolate_processes:
        # Last on purpose: later rules win, so no earlier allow can reopen
        # signalling or inspection of processes outside the sandbox.
        lines.append("")
        lines.extend(PROCESS_ISOLATION_BLOCK)

    return "\n".join(lines) + "\n"


# ---- the task-port self-test ---------------------------------------------------

# Runs inside the sandbox, as a child of the process that asks. It requests
# each flavour of ITS PARENT'S task port and prints what it was given. A port
# that is granted is released at once and never used: nothing is suspended,
# read or written. `-I -S` keeps the interpreter from importing anything but
# what the probe names.
_TASK_PORT_PROBE = r'''
import ctypes, json, os
lib = ctypes.CDLL(None)
me = ctypes.c_uint.in_dll(lib, "mach_task_self_").value
lib.mach_port_deallocate.argtypes = [ctypes.c_uint, ctypes.c_uint]
out = {}
for name in ("task_for_pid", "task_read_for_pid", "task_inspect_for_pid", "task_name_for_pid"):
    try:
        call = getattr(lib, name)
    except AttributeError:
        out[name] = "absent"
        continue
    call.argtypes = [ctypes.c_uint, ctypes.c_int, ctypes.POINTER(ctypes.c_uint)]
    call.restype = ctypes.c_int
    port = ctypes.c_uint(0)
    status = call(me, os.getppid(), ctypes.byref(port))
    if status == 0 and port.value:
        lib.mach_port_deallocate(me, port.value)
        out[name] = "granted"
    else:
        out[name] = "refused"
print(json.dumps(out))
'''
TASK_PORT_FLAVOURS = ("task_for_pid", "task_read_for_pid", "task_inspect_for_pid",
                      "task_name_for_pid")
PROBE_TIMEOUT_S = 60
_task_port_verdict: list = []       # [problem or None] once measured in this process


def probe_task_ports(*, isolated: bool = True) -> dict:
    """What a sandboxed child is given when it asks for THIS process's task ports.

    Runs `_TASK_PORT_PROBE` under `(allow default)` plus, when `isolated`,
    `PROCESS_ISOLATION_BLOCK`; the block is the last thing in a session
    profile and later rules win, so no file or network rule of a policy
    changes the answer. Returns {flavour: "granted" | "refused" | "absent"};
    raises RuntimeError when the probe could not run or did not answer.

    Harmless by construction: the target is the calling process itself, a
    granted port is released immediately and nothing is done with it.
    """
    import json
    import subprocess
    import sys
    import tempfile

    text = "(version 1)\n(allow default)\n"
    if isolated:
        text += "\n".join(PROCESS_ISOLATION_BLOCK) + "\n"
    interpreter = sys.executable or getattr(sys, "_base_executable", None)
    if not interpreter:
        raise RuntimeError("no interpreter to run the probe with")
    fd, path = tempfile.mkstemp(prefix="driftward-probe-", suffix=".sb")
    try:
        os.write(fd, text.encode("utf-8"))
        os.close(fd)
        try:
            done = subprocess.run(
                ["/usr/bin/sandbox-exec", "-f", path, interpreter, "-I", "-S", "-c",
                 _TASK_PORT_PROBE],
                stdin=subprocess.DEVNULL, capture_output=True, timeout=PROBE_TIMEOUT_S)
        except (OSError, subprocess.SubprocessError) as exc:
            raise RuntimeError(f"the probe could not run: {type(exc).__name__}") from exc
    finally:
        try:
            os.unlink(path)
        except OSError:
            pass
    if done.returncode != 0:
        raise RuntimeError(f"the probe exited {done.returncode}")
    try:
        seen = json.loads(done.stdout.decode("utf-8"))
    except (ValueError, UnicodeDecodeError) as exc:
        raise RuntimeError("the probe did not answer") from exc
    if (not isinstance(seen, dict) or set(seen) != set(TASK_PORT_FLAVOURS)
            or any(value not in ("granted", "refused", "absent") for value in seen.values())):
        raise RuntimeError("the probe did not answer")
    return seen


def task_port_problem() -> str | None:
    """None when the isolation block keeps this process's task ports from a
    sandboxed child on this machine; otherwise why a hooked session must not start.

    The task-port rule guards the memory of the unsandboxed parent, which in a
    hooked session holds the signing seed while it signs. A rule that only
    compiles proves nothing: an operating-system version that accepted the
    text and did not enforce it would leave the parent readable. So it is
    measured before a hooked session starts its child (the measurement is
    remembered for the life of the process: it depends on the system and on
    the block, not on a policy): the probe must be refused EVERY flavour of
    the parent's task port. Anything else fails closed, including a probe
    that could not run: a session whose isolation cannot be shown is not
    started.
    """
    if _task_port_verdict:
        return _task_port_verdict[0]
    try:
        seen = probe_task_ports(isolated=True)
    except RuntimeError as exc:
        # Not remembered: a probe that could not run says nothing about the
        # system, and the next session asks again.
        return f"process isolation could not be verified ({exc})"
    granted = sorted(name for name, value in seen.items() if value == "granted")
    problem = (f"process isolation is not enforced on this system: a sandboxed process "
               f"obtained {', '.join(granted)} for its parent") if granted else None
    _task_port_verdict.append(problem)
    return problem
