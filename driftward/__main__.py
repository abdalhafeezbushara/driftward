"""`python -m driftward`: the installed `driftward` command, without the project on the module path.

CPython puts the working directory first on `sys.path` for `-m` (and `''`,
meaning the same, for `-c` and the prompt). Started from a project, the
trusted parent would then load code from the one directory the agent is
allowed to write: a lazily imported standard-library module (`json`,
`socket`, `ssl`, ...) planted in the project would shadow the real one in the
unsandboxed parent, and `codepath.protection()`, which protects every place
the parent loads code from, would list the project as trusted code and make
it READ-ONLY for the agent (the usability trap the hardening gate recorded).

So, before anything else is imported, every spelling of the working directory
is removed from the module path: `''`, `'.'`, every relative entry (a
setuptools editable install appends one; from the project it would mean a
directory inside the project) and every absolute entry whose real path is the
working directory, as `-P` would have left it and as `cli._enter_serve_directory`
does for a `_serve` child. The console script (`driftward = driftward.cli:main`)
never has the working directory on its path and is unchanged.

What this cannot undo: imports that happened before this module ran. `-m`
itself imports `runpy`, `importlib` and the `driftward` package through the
unstripped path, so a complete `driftward/` package planted in the project IS
the package that runs, and this file never gets control. `python -P -m
driftward` or the installed command remains the way to start the parent from
a project an agent has been able to write; see docs/LIMITATIONS.md.

Only `sys` (built in) and `os` (frozen into the interpreter since 3.11, and
loaded before the module path is extended) are used before the strip, so the
strip itself cannot be redirected by a planted module.
"""

import os
import sys


def _drop_working_directory() -> None:
    """Remove every spelling of the working directory from `sys.path`, in place.

    An entry that cannot be resolved is dropped too: an entry this code cannot
    tell apart from the project is not one the trusted parent should load
    from. Non-string entries are left alone; the import system ignores them.
    """
    try:
        cwd = os.path.realpath(os.getcwd())
    except OSError:
        cwd = None
    kept = []
    for entry in sys.path:
        if not isinstance(entry, str):
            kept.append(entry)
            continue
        if not entry or not os.path.isabs(entry):
            continue
        try:
            real = os.path.realpath(entry)
        except (OSError, ValueError):
            continue
        if cwd is not None and real == cwd:
            continue
        kept.append(entry)
    sys.path[:] = kept


_drop_working_directory()

from .cli import main  # noqa: E402  (deliberately after the strip)

if __name__ == "__main__":
    raise SystemExit(main())
