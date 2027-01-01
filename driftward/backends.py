"""Enforcement backend selection: the right sandbox for the current OS.

Keeps the runner platform-agnostic. Each backend turns (policy, argv) into a
wrapped command that enforces the policy, or reports that enforcement is
unavailable. Enforced runs fail closed unless the caller explicitly opts into a
record-only fallback.
"""

from __future__ import annotations

import os
import sys
import tempfile
from pathlib import Path

from .policy import Policy


class BackendUnavailable(Exception):
    pass


class IsolationUnverified(BackendUnavailable):
    """The backend exists, but the process isolation a hooked session needs
    could not be shown to hold on this system; str(exc) says why. A subclass
    of BackendUnavailable on purpose: the runner treats it exactly like a
    missing sandbox and refuses to start the child."""


def selected() -> str:
    """Name of the backend for this platform, or 'none'."""
    if sys.platform == "darwin" and Path("/usr/bin/sandbox-exec").exists():
        return "seatbelt"
    if sys.platform.startswith("linux"):
        from . import linux
        # Require bwrap to actually work — present-but-can't-create-namespaces
        # (default Docker, hardened distros) must not be reported as enforcing.
        if linux.bubblewrap_works():
            return "bubblewrap"
    return "none"


def unavailable_reason() -> str:
    """Human explanation for why no backend is active, for a clear message."""
    if sys.platform.startswith("linux"):
        from . import linux
        if linux.bubblewrap_available() and not linux.bubblewrap_works():
            return ("bubblewrap is installed but cannot create user namespaces "
                    "(disabled on this host). Enforcement is OFF. Fixes: install the "
                    "bwrap AppArmor profile, use a setuid bwrap, or enable "
                    "kernel.unprivileged_userns_clone. See docs/LIMITATIONS.md.")
        if not linux.bubblewrap_available():
            return "bubblewrap not installed (apt/dnf/pacman install bubblewrap)."
    return f"no enforcement backend on {sys.platform}."


def wrap(policy: Policy, argv: list[str], proxy_port: int | None,
         broker_port: int | None = None, isolate_processes: bool = False,
         protect: dict | None = None):
    """Return (wrapped_argv, cleanup, backend_name).

    Raises BackendUnavailable when no enforcement backend exists here.

    `isolate_processes` asks the backend to stop the sandboxed process from
    signalling, inspecting or attaching to processes outside its sandbox. The
    runner passes it exactly when a hook is installed, because the unsandboxed
    parent then holds the root of authority. It must be a bool: a value of
    another type is refused rather than guessed at, so a hooked session never
    starts without the isolation it asked for.

    - Seatbelt: appends `seatbelt.PROCESS_ISOLATION_BLOCK` to the profile. With
      the default (False) the keyword is not forwarded at all, so the compiled
      profile and its recorded digest are byte-identical to earlier versions.
    - bubblewrap: nothing changes. The sandbox already has its own process
      namespace (`--unshare-pid`), so processes outside it are not visible or
      signalable from inside.

    `protect` (a `codepath.protection()` mapping, or None) asks the backend to
    keep the sandbox from writing the trusted parent's own code, whatever the
    policy's write rules say. The runner passes it for every enforced session
    unless the policy opts out with `protect_trusted_code: false` (never for
    a hooked session, whose unsandboxed parent imports hooks in freshly
    started processes on the agent's request): code the agent could write
    would run outside the sandbox on the next launch. It is validated here,
    so a malformed mapping is a ValueError on every backend, and it is
    forwarded only when given, so an opted-out session makes the call earlier
    versions made.

    Whatever the keywords say, both backends pin the names on the way to
    every denied path of the policy (`codepath.rule_pins`): a deny whose
    parent could be renamed away would not be a deny.

    - Seatbelt: write denials appended to the profile
      (`seatbelt._pinned_lines`, `seatbelt._protection_lines`).
    - bubblewrap: mount points over every name on the way to a denied path
      or a trusted tree inside a writable tree, and read-only binds over the
      trusted trees (`linux.bwrap_command(..., protect=)`).
    """
    if not isinstance(isolate_processes, bool):
        raise ValueError("isolate_processes must be a bool")
    if protect is not None:
        from . import codepath
        codepath.checked_protection(protect)
    backend = selected()
    if backend == "seatbelt":
        from . import seatbelt
        extra = {}
        if isolate_processes:
            extra["isolate_processes"] = True
        if protect is not None:
            extra["protect"] = protect
        profile = seatbelt.compile_profile(policy, proxy_port, broker_port=broker_port, **extra)
        fd, path = tempfile.mkstemp(prefix="driftward-", suffix=".sb")
        os.close(fd)  # mkstemp returns an open fd; close it to avoid a leak
        pf = Path(path)
        pf.write_text(profile, encoding="utf-8")

        def cleanup():
            try:
                pf.unlink()
            except OSError:
                pass

        return ["/usr/bin/sandbox-exec", "-f", str(pf), *argv], cleanup, "seatbelt"

    if backend == "bubblewrap":
        from . import linux
        if protect is not None:
            cmd = linux.bwrap_command(policy, argv, proxy_port, protect=protect)
        else:
            cmd = linux.bwrap_command(policy, argv, proxy_port)
        return cmd, (lambda: None), "bubblewrap"

    raise BackendUnavailable(f"no enforcement backend on {sys.platform}")
