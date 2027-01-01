#!/usr/bin/env python3
"""Build Driftward's sdist + wheel into a scratch directory and prove the wheel is whole.

Why this exists: Driftward is published as a wheel, and the wheel is the only
thing a `pip install driftward` user ever receives. A module that exists in the
checkout but not in the wheel (a new file such as `mcp_stdio.py`, or the
non-Python dashboard assets) fails at import time on the user's machine and
nowhere else, after the tag is already cut. Conversely, packaging `tests/` or
`research/` ships fixture servers and audit data into every install. This
script is run locally before tagging and by `.github/workflows/publish.yml`
before anything is uploaded, so a packaging gap fails the release instead of
the user.

Stdlib only. Exit status 0 means every check passed; anything else means the
release must not proceed. Usage:

    python3 scripts/check_wheel.py            # build + check, scratch dir removed
    python3 scripts/check_wheel.py --keep     # leave the built artifacts in place
"""

from __future__ import annotations

import importlib.util
import re
import shutil
import subprocess
import sys
import tarfile
import tempfile
import tomllib
import zipfile
from pathlib import Path

REPO = Path(__file__).resolve().parent.parent
PACKAGE = "driftward"
# Directories that must never appear inside the installed wheel. `tests/`
# carries a scriptable fake MCP server and `research/` an npm audit corpus;
# neither belongs on a user's machine.
FORBIDDEN_TOP_LEVEL = ("tests", "research", "detonate", "examples", "registry",
                       "policies", "docs", "scripts", "build", "dist")
# Modules the hook surface depends on; listed explicitly so a reviewer sees the
# files whose absence would break Signetward even if the glob below changes.
REQUIRED_MODULES = ("mcp_stdio.py", "mcp_broker.py", "runner.py", "cli.py",
                    "crypto.py", "policy.py", "recorder.py",
                    # The delegate op's registrations and the pinned import
                    # surface downstream packages use (`driftward.api`).
                    "agentdef.py", "api.py",
                    # What a hooked session write-protects and what `_serve`
                    # checks a hook's location against; without it a hooked
                    # session cannot start.
                    "codepath.py",
                    # The shared fake MCP server downstream suites and demos run.
                    "testing/__init__.py", "testing/fake_mcp_server.py")


def _say(ok: bool, text: str) -> bool:
    print(("PASS  " if ok else "FAIL  ") + text)
    return ok


def _build(outdir: Path) -> tuple[Path, Path | None]:
    """Build into `outdir`; return (wheel, sdist-or-None).

    Prefers `python -m build` (isolated, produces both artifacts, same tool the
    publish workflow uses). Falls back to `pip wheel` so the check still runs on
    a machine without `build`; that path cannot produce an sdist, so the sdist
    checks are reported as skipped rather than passed.
    """
    # Probe `build.__main__`, not `build`: a stale `build/` output directory in
    # the checkout is importable as a namespace package and would otherwise
    # pass the probe while `python -m build` then fails. For the same reason the
    # subprocess runs from the scratch directory, never from the repo root,
    # since `-m` puts the cwd first on sys.path.
    try:
        have_build = importlib.util.find_spec("build.__main__") is not None
    except ModuleNotFoundError:
        # find_spec on a dotted name raises when the parent package itself is
        # missing; that is the "not installed" answer, not an error.
        have_build = False
    if have_build:
        cmd = [sys.executable, "-m", "build", "--outdir", str(outdir), str(REPO)]
    else:
        print("note  'build' is not installed in this interpreter; falling back to "
              "'pip wheel' (no sdist). Install it with: python -m pip install build")
        cmd = [sys.executable, "-m", "pip", "wheel", "--no-deps", "--wheel-dir",
               str(outdir), str(REPO)]
    print("build " + " ".join(cmd))
    # setuptools stages the sdist tree as `<name>-<version>/` inside the
    # project root and deletes it afterwards. On a synced filesystem (iCloud
    # Desktop) that deletion has been observed to leave a partial copy behind;
    # it is build output, so remove it if, and only if, this build created it.
    declared, _ = _expected_version()
    staging = REPO / f"{PACKAGE}-{declared}"
    staging_preexisted = staging.exists()
    proc = subprocess.run(cmd, cwd=str(outdir), capture_output=True, text=True)
    if staging.exists() and not staging_preexisted:
        shutil.rmtree(staging, ignore_errors=True)
        print(f"note  removed sdist staging directory the build left behind: {staging}")
    if proc.returncode != 0:
        sys.stdout.write(proc.stdout)
        sys.stderr.write(proc.stderr)
        raise SystemExit(f"build failed with exit code {proc.returncode}")
    wheels = sorted(outdir.glob("*.whl"))
    sdists = sorted(outdir.glob("*.tar.gz"))
    if len(wheels) != 1:
        raise SystemExit(f"expected exactly one wheel in {outdir}, found {[w.name for w in wheels]}")
    return wheels[0], (sdists[0] if len(sdists) == 1 else None)


def _expected_version() -> tuple[str, str]:
    pyproject = tomllib.loads((REPO / "pyproject.toml").read_text(encoding="utf-8"))
    declared = pyproject["project"]["version"]
    init = (REPO / PACKAGE / "__init__.py").read_text(encoding="utf-8")
    m = re.search(r'^__version__\s*=\s*"([^"]+)"', init, re.M)
    return declared, (m.group(1) if m else "<missing>")


def _wheel_metadata(zf: zipfile.ZipFile, suffix: str) -> str:
    for name in zf.namelist():
        if name.endswith(".dist-info/" + suffix):
            return zf.read(name).decode("utf-8")
    return ""


def check_wheel(wheel: Path) -> bool:
    ok = True
    with zipfile.ZipFile(wheel) as zf:
        names = sorted(zf.namelist())
        print(f"wheel {wheel.name} ({wheel.stat().st_size} bytes, {len(names)} entries)")
        for name in names:
            print("      " + name)
        inside = set(names)

        # Every Python module in the checkout must be in the wheel.
        for src in sorted((REPO / PACKAGE).glob("*.py")):
            ok &= _say(f"{PACKAGE}/{src.name}" in inside, f"module packaged: {PACKAGE}/{src.name}")
        for mod in REQUIRED_MODULES:
            ok &= _say(f"{PACKAGE}/{mod}" in inside, f"hook-surface module present: {PACKAGE}/{mod}")

        # The dashboard is served from package data; a missing asset is a 404
        # in `driftward dashboard` on an installed copy only.
        dash_src = sorted(p for p in (REPO / PACKAGE / "dashboard").iterdir() if p.is_file())
        ok &= _say(bool(dash_src), "dashboard sources found in checkout")
        for src in dash_src:
            ok &= _say(f"{PACKAGE}/dashboard/{src.name}" in inside,
                       f"dashboard asset packaged: {PACKAGE}/dashboard/{src.name}")

        # Nothing outside the package may ride along.
        for top in FORBIDDEN_TOP_LEVEL:
            stray = [n for n in names if n == top or n.startswith(top + "/")]
            ok &= _say(not stray, f"no '{top}/' in wheel" + (f" (found {stray[:3]})" if stray else ""))
        non_pkg = [n for n in names if not (n.startswith(PACKAGE + "/") or ".dist-info/" in n)]
        ok &= _say(not non_pkg, "every wheel entry is under driftward/ or *.dist-info/"
                   + (f" (stray: {non_pkg[:5]})" if non_pkg else ""))
        pyc = [n for n in names if n.endswith(".pyc") or "__pycache__" in n]
        ok &= _say(not pyc, "no bytecode or __pycache__ in wheel")

        # Metadata: stdlib-only promise, interpreter floor, console script, version.
        meta = _wheel_metadata(zf, "METADATA")
        declared, init_version = _expected_version()
        wheel_version = wheel.name.split("-")[1]
        ok &= _say(declared == init_version == wheel_version,
                   f"version agrees: pyproject={declared} __init__={init_version} wheel={wheel_version}")
        requires_dist = [l for l in meta.splitlines() if l.startswith("Requires-Dist:")]
        ok &= _say(not requires_dist, "no Requires-Dist (runtime stays stdlib-only)"
                   + (f" (found {requires_dist})" if requires_dist else ""))
        ok &= _say("Requires-Python: >=3.11" in meta, "Requires-Python: >=3.11")
        ok &= _say(re.search(r"^License-Expression: MIT$", meta, re.M) is not None,
                   "License-Expression: MIT")
        ok &= _say(any(n.endswith(".dist-info/licenses/LICENSE") for n in names),
                   "LICENSE file included in dist-info")
        ok &= _say("Description-Content-Type: text/markdown" in meta and "# Driftward" in meta,
                   "README embedded as long description")
        entry = _wheel_metadata(zf, "entry_points.txt")
        ok &= _say("driftward = driftward.cli:main" in entry, "console script driftward -> driftward.cli:main")
        wheel_tag = _wheel_metadata(zf, "WHEEL")
        ok &= _say("Tag: py3-none-any" in wheel_tag, "pure-Python wheel tag py3-none-any")
    return ok


def check_sdist(sdist: Path | None) -> bool:
    if sdist is None:
        print("skip  sdist checks (no sdist was produced)")
        return True
    ok = True
    with tarfile.open(sdist) as tf:
        names = sorted(m.name for m in tf.getmembers() if m.isfile())
    print(f"sdist {sdist.name} ({sdist.stat().st_size} bytes, {len(names)} files)")
    # Strip the leading "driftward-<version>/" directory.
    rel = sorted(n.split("/", 1)[1] for n in names if "/" in n)
    for needed in ("pyproject.toml", "LICENSE", "README.md", f"{PACKAGE}/mcp_stdio.py",
                   f"{PACKAGE}/dashboard/index.html"):
        ok &= _say(needed in rel, f"sdist contains {needed}")
    for top in ("research", "detonate", "build", "dist"):
        stray = [n for n in rel if n.startswith(top + "/")]
        ok &= _say(not stray, f"no '{top}/' in sdist" + (f" (found {stray[:3]})" if stray else ""))
    pyc = [n for n in rel if n.endswith(".pyc") or "__pycache__" in n]
    ok &= _say(not pyc, "no bytecode or __pycache__ in sdist")
    # setuptools ships tests/test_*.py in the sdist by default; that is the
    # usual convention and harmless (an sdist is a source archive, not an
    # install), so it is reported, not enforced. Listing it keeps the choice
    # visible to whoever reads the release log.
    tests = [n for n in rel if n.startswith("tests/")]
    print(f"note  sdist carries {len(tests)} file(s) under tests/ (conventional; the wheel carries none)")
    return ok


def main(argv: list[str]) -> int:
    keep = "--keep" in argv
    outdir = Path(tempfile.mkdtemp(prefix="driftward-wheel-check-"))
    try:
        wheel, sdist = _build(outdir)
        ok = check_wheel(wheel)
        ok &= check_sdist(sdist)
        verdict = "OK    " if ok else "FAILED"
        print(verdict + (f"  wheel check; artifacts kept in {outdir}" if keep else "  wheel check"))
        return 0 if ok else 1
    finally:
        if not keep:
            shutil.rmtree(outdir, ignore_errors=True)


if __name__ == "__main__":
    raise SystemExit(main(sys.argv[1:]))
