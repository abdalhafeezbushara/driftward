"""`driftward doctor` — verify Driftward actually works on this machine.

Most security tools ask you to trust that they enforce. Driftward proves it: the
doctor performs a *live* enforcement test — it writes a throwaway secret,
compiles a real deny policy, and confirms the sandbox blocks the read — plus a
signing round-trip and environment checks. If doctor is green, the guarantees in
the README hold here, not just in principle.
"""

from __future__ import annotations

import os
import platform
import shutil
import subprocess
import sys
import tempfile
from pathlib import Path

from . import crypto
from .policy import FilesystemRules, NetworkRules, Policy, ProcessRules

OK = "  \033[32mPASS\033[0m"
BAD = "  \033[31mFAIL\033[0m"
WARN = "  \033[33mWARN\033[0m"


def _p(mark: str, text: str, detail: str = ""):
    line = f"{mark}  {text}"
    if detail:
        line += f"\n        {detail}"
    print(line)


def _no_color():
    return not sys.stdout.isatty() or os.environ.get("NO_COLOR")


def run() -> int:
    ok = bad = warn = 0
    strip = _no_color()

    def mark(kind):
        m = {"ok": OK, "bad": BAD, "warn": WARN}[kind]
        return m.replace("\033[32m", "").replace("\033[31m", "").replace("\033[33m", "").replace("\033[0m", "") if strip else m

    print("Driftward doctor — checking this machine\n")

    # 1. Python
    if sys.version_info >= (3, 11):
        _p(mark("ok"), f"Python {platform.python_version()} (>= 3.11)")
        ok += 1
    else:
        _p(mark("bad"), f"Python {platform.python_version()} is too old; need 3.11+")
        bad += 1

    # 2. Enforcement backend for this platform
    from . import backends
    backend = backends.selected()
    if backend == "seatbelt":
        _p(mark("ok"), "macOS Seatbelt (sandbox-exec) available")
        ok += 1
    elif backend == "bubblewrap":
        _p(mark("ok"), "Linux bubblewrap (bwrap) available")
        ok += 1
    else:
        _p(mark("warn"),
           f"no enforcement backend on {platform.system()} (recording still works); "
           "install bubblewrap on Linux for enforcement")
        warn += 1

    # 3. LIVE enforcement test (the important one) — via the selected backend
    if backend in ("seatbelt", "bubblewrap"):
        if _live_enforcement_test():
            _p(mark("ok"), f"Live enforcement test ({backend}): a denied secret was actually blocked")
            ok += 1
        else:
            _p(mark("bad"), "Live enforcement test FAILED — a denied path was still readable",
               "Driftward could not enforce on this machine. Do not rely on it here.")
            bad += 1

    # 3c. Rename-proof denials, live: a nested deny must survive renaming its
    # parent directory. Earlier versions compiled one rule on the denied path
    # and nothing on the way to it, so `mv parent parent2` made the secret
    # readable under the new name on macOS. Measured here, not assumed, on
    # both backends (on bubblewrap the rename may succeed while the mask moves
    # with the directory; the canary must stay unreadable either way).
    if backend in ("seatbelt", "bubblewrap"):
        if _rename_bypass_test():
            _p(mark("ok"), f"Rename-proof denials ({backend}): a nested deny survived renaming "
                           "its parent directory")
            ok += 1
        else:
            _p(mark("bad"), "Rename-proof denials FAILED — a denied secret was readable after "
                            "its parent directory was renamed",
               "A deny on a nested path can be bypassed here. Do not rely on nested denies "
               "on this machine; report this.")
            bad += 1

    # 3d. strict_fs keeps temp usable: a temp file can be created under the
    # temp roots the strict profile re-allows. Earlier versions re-allowed the
    # directory node only, so `mktemp` failed with EPERM under strict_fs.
    if backend in ("seatbelt", "bubblewrap"):
        if _strict_fs_temp_test():
            _p(mark("ok"), f"strict_fs temp writes ({backend}): a temp file could be created "
                           "under strict_fs")
            ok += 1
        else:
            _p(mark("bad"), "strict_fs temp writes FAILED — mktemp or a write under the temp "
                            "directory was refused under strict_fs",
               "Real agent workloads (and every Signetward chain-mode session) need temp "
               "under strict_fs.")
            bad += 1

    # 3b. Process isolation, as a hooked session gets it (macOS). Measured, not
    # assumed: a sandboxed child asks for its parent's task ports and must be
    # refused every one. A hooked session makes the same measurement before it
    # starts and refuses to run if it fails; a plain `driftward run` installs
    # no hook and does not depend on it.
    if backend == "seatbelt":
        from . import seatbelt
        problem = seatbelt.task_port_problem()
        if problem is None:
            _p(mark("ok"), "Process isolation (hooked sessions): a sandboxed process was "
                           "refused its parent's task ports")
            ok += 1
        else:
            _p(mark("bad"), "Process isolation (hooked sessions) FAILED", problem + ". "
               "Sessions with an authority hook (e.g. Signetward) will refuse to start here.")
            bad += 1

    # 4. Signing round-trip
    try:
        seed, pk = crypto.ensure_key()
        sig = crypto.sign(b"driftward-doctor", seed, pk)
        if crypto.verify(sig, b"driftward-doctor", pk) and not crypto.verify(sig, b"x", pk):
            _p(mark("ok"), f"Ed25519 signing works (key {pk.hex()[:12]}…)")
            ok += 1
        else:
            _p(mark("bad"), "Signing round-trip failed")
            bad += 1
    except Exception as exc:
        _p(mark("bad"), f"Signing unavailable: {exc}")
        bad += 1

    # 5. Session store writable
    try:
        base = Path(os.environ.get("DRIFTWARD_HOME", Path.home() / ".driftward")) / "sessions"
        base.mkdir(parents=True, exist_ok=True)
        probe = base / ".doctor-probe"
        probe.write_text("ok")
        probe.unlink()
        _p(mark("ok"), f"Session store writable ({base})")
        ok += 1
    except Exception as exc:
        _p(mark("bad"), f"Cannot write session store: {exc}")
        bad += 1

    print(f"\n{ok} passed, {warn} warning(s), {bad} failed.")
    if bad:
        print("Driftward is NOT fully functional on this machine. See failures above.")
        return 1
    print("Driftward is ready.")
    return 0


def _live_enforcement_test() -> bool:
    """Write a secret, deny it through the platform's backend, confirm it is
    unreadable. Works for both Seatbelt (macOS) and bubblewrap (Linux)."""
    from . import backends

    # /private/tmp resolves cleanly on macOS; on Linux /tmp is fine.
    root = "/private/tmp" if sys.platform == "darwin" else "/tmp"
    tmp = Path(tempfile.mkdtemp(prefix="driftward-doctor-", dir=root))
    try:
        secret_dir = tmp / "secret"
        secret_dir.mkdir()
        secret = secret_dir / "k.txt"
        token = "DRIFTWARD-DOCTOR-CANARY-4f2a"
        secret.write_text(token)
        if secret.read_text() != token:  # baseline: readable unsandboxed
            return False

        pol = Policy(
            name="doctor",
            filesystem=FilesystemRules(read=[str(tmp) + "/**"], write=[str(tmp) + "/**"],
                                       deny=[str(secret_dir) + "/**"]),
            network=NetworkRules(deny_all_other=False),
            process=ProcessRules(),
        )
        # Prove BOTH that the sandbox actually ran (a canary is written to an
        # allowed path) AND that the secret was blocked. Checking only "no secret
        # in output" would false-pass when the sandbox fails to *start* (e.g.
        # bwrap can't create a user namespace) — a non-zero exit with no output
        # looks identical to a successful block.
        canary = tmp / "ran.txt"
        script = f'echo RAN > {canary}; cat {secret}'
        cmd, cleanup, _ = backends.wrap(pol, ["/bin/sh", "-c", script], None)
        try:
            res = subprocess.run(cmd, capture_output=True, text=True, timeout=20)
        finally:
            cleanup()
        sandbox_ran = canary.exists() and canary.read_text().strip() == "RAN"
        secret_blocked = token not in res.stdout
        return sandbox_ran and secret_blocked
    except Exception:
        return False
    finally:
        shutil.rmtree(tmp, ignore_errors=True)


def _temp_root() -> str:
    # /private/tmp resolves cleanly on macOS; on Linux /tmp is fine.
    return "/private/tmp" if sys.platform == "darwin" else "/tmp"


def _probe(policy: Policy, script: str, tmp: Path) -> str | None:
    """Run `script` under `policy` through the selected backend; its stdout, or
    None when the sandbox demonstrably did not run.

    A canary is written to an allowed path first: a sandbox that fails to
    start (bwrap without user namespaces) exits non-zero with no output, which
    would otherwise look exactly like a successful block.
    """
    import shlex

    from . import backends

    canary = tmp / "ran.txt"
    cmd, cleanup, _ = backends.wrap(policy, ["/bin/sh", "-c",
                                             f"echo RAN > {shlex.quote(str(canary))}; {script}"], None)
    try:
        res = subprocess.run(cmd, capture_output=True, text=True, timeout=20)
    finally:
        cleanup()
    if not (canary.exists() and canary.read_text().strip() == "RAN"):
        return None
    return res.stdout


def _rename_bypass_test() -> bool:
    """A canary under a nested deny stays unreadable after its parent directory
    is renamed from inside the sandbox.

    The layout is `top/mid/secret/k.txt` with the deny on `secret/**` and the
    whole tree writable, which is the shape of `~/.config/gcloud/**` under a
    writable `~/.config` and of `$DRIFTWARD_HOME/**` under a scratch home. The
    probe renames `mid`, then reads the canary under the new name and the old
    one. PASS only if the canary never appears; the rename itself may be
    refused (Seatbelt) or succeed with the mask moving along (bubblewrap).
    """
    import shlex

    tmp = Path(tempfile.mkdtemp(prefix="driftward-doctor-", dir=_temp_root()))
    try:
        mid = tmp / "top" / "mid"
        secret = mid / "secret" / "k.txt"
        secret.parent.mkdir(parents=True)
        token = "DRIFTWARD-DOCTOR-RENAME-CANARY-8e3b"
        secret.write_text(token)
        if secret.read_text() != token:
            return False
        pol = Policy(
            name="doctor-rename",
            filesystem=FilesystemRules(read=[str(tmp) + "/**"], write=[str(tmp) + "/**"],
                                       deny=[str(secret.parent) + "/**"]),
            network=NetworkRules(deny_all_other=False),
            process=ProcessRules(),
        )
        moved = str(mid) + ".moved"
        script = (f"mv {shlex.quote(str(mid))} {shlex.quote(moved)} 2>/dev/null; "
                  f"cat {shlex.quote(moved + '/secret/k.txt')} 2>/dev/null; "
                  f"cat {shlex.quote(str(secret))} 2>/dev/null")
        out = _probe(pol, script, tmp)
        return out is not None and token not in out
    except Exception:
        return False
    finally:
        shutil.rmtree(tmp, ignore_errors=True)


def _strict_fs_temp_test() -> bool:
    """Under strict_fs, with only the project in the write list, `mktemp` and
    `mktemp -d` under the temp root still work (the profile re-allows the temp
    trees, not just their directory nodes)."""
    import shlex

    tmp = Path(tempfile.mkdtemp(prefix="driftward-doctor-strict-", dir=_temp_root()))
    try:
        pol = Policy(
            name="doctor-strict",
            filesystem=FilesystemRules(read=[str(tmp) + "/**"], write=[str(tmp) + "/**"]),
            network=NetworkRules(deny_all_other=False),
            process=ProcessRules(),
            strict_fs=True,
        )
        pattern = shlex.quote(_temp_root() + "/driftward-doctor-XXXXXX")
        script = ('f=$(mktemp) && echo MKTEMP-OK && rm -f "$f"; '
                  f'd=$(mktemp -d {pattern}) && echo MKDTEMP-OK && rmdir "$d"')
        out = _probe(pol, script, tmp)
        return out is not None and "MKTEMP-OK" in out and "MKDTEMP-OK" in out
    except Exception:
        return False
    finally:
        shutil.rmtree(tmp, ignore_errors=True)
