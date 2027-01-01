"""Shared by every test module: one liveness bound and a private Driftward home.

Imported for its side effect as well as its names, so it must stay free of
Driftward imports (it runs before the test modules put the checkout on
`sys.path`).

LIVENESS_S
    The one bound for "this subprocess, thread or socket will answer". It is
    a liveness bound, not a performance expectation: several tests cold-start
    an interpreter that imports Driftward from the checkout, and on a
    cloud-synced or scanned volume a single file open has been measured to
    stall for seconds. A short budget there turns a slow disk into a failed
    test (the `McpParentRunIntegration` flake); a generous one only matters
    when something really hangs, and then it still ends the test. Tests assert
    on results, never on how fast they arrived.

The private home
    Driftward keeps its signing key, session logs, grants, baselines and
    trust store under `$DRIFTWARD_HOME` (default `~/.driftward`). A test that
    forgets to point that somewhere else would write session logs into, and
    sign with, the developer's real key. So when the variable is not set, this
    module sets it to a fresh scratch directory for the life of the process
    and removes the directory at exit. An exported value is respected: the
    invoker chose where the suite may write. Test cases that need their own
    home set the variable in `setUp` and put the previous value back in
    `tearDown` (`restore_home`); they must never just delete it, because that
    silently sends every later test back to the default.
"""

from __future__ import annotations

import atexit
import os
import shutil
import tempfile

LIVENESS_S = 180

_HOME = "DRIFTWARD_HOME"


def _private_home() -> None:
    if os.environ.get(_HOME):
        return
    scratch = tempfile.mkdtemp(prefix="driftward-suite-home-")
    os.environ[_HOME] = scratch
    atexit.register(shutil.rmtree, scratch, ignore_errors=True)


_private_home()
SUITE_HOME = os.environ[_HOME]


def use_home(path) -> str | None:
    """Point `$DRIFTWARD_HOME` at `path`; returns the previous value for `restore_home`."""
    previous = os.environ.get(_HOME)
    os.environ[_HOME] = str(path)
    return previous


def restore_home(previous: str | None) -> None:
    """Put back what `use_home` returned (the suite home, or the invoker's own)."""
    if previous is None:
        os.environ.pop(_HOME, None)
    else:
        os.environ[_HOME] = previous
