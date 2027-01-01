"""Where the trusted parent's code lives, and what a sandbox must not write.

Driftward's trusted parent runs outside every sandbox. In a hooked session it
also starts further trusted processes on an agent's request (`mcp _serve`,
`agent _serve`), and each of those imports Driftward and the hooks named in its
grant. Every directory that Python may load code from in those processes is
therefore part of the trusted computing base: an agent that can WRITE one of
them runs its own code outside the sandbox on the next launch, reads the
signing key and can forge anything. Denying the agent read access to
`$DRIFTWARD_HOME` protects the key only while the code that reads the key
cannot be replaced.

The write surface is larger than the package directories:

* every `sys.path` entry, `PYTHONPATH` entry and the user site directory. A
  module planted in an earlier entry shadows the real one in a later entry,
  and `sitecustomize`, `usercustomize` and `*.pth` files run at interpreter
  start from any of them;
* `__pycache__`. A `.pyc` whose header matches the source's size and mtime is
  executed without looking at the source, so a writable cache directory is a
  writable module;
* the interpreter itself (`sys.executable`, the prefixes), because `_serve`
  is started with it;
* every name the kernel walks to reach one of those. Sandbox path rules match
  the path as it is at the time of the access: a rule on `/a/b` says nothing
  about `/a`, so a process that may rename `/a` can move the protected tree
  away and put its own at the old name (measured on macOS 26 with
  `sandbox-exec`: after `mv /a /a2; mv /evil /a` a write-denied `/a/b` holds
  the attacker's files, and a read-denied `/a/b` is readable as `/a2/b`). A
  symbolic link on the way can be re-pointed for the same effect.

`protection()` returns both sets for the enforcement backend: `trees` (real
paths that are write-denied with everything below them) and `pinned` (single
names, every ancestor directory and every symbolic link on the way to a tree
or to `$DRIFTWARD_HOME`, that may not be renamed, removed or replaced; creating
entries inside a pinned directory stays allowed). `runner.run` asks for it in
every enforced session unless the policy opts out with
`protect_trusted_code: false`, and in every hooked session regardless.

The same rename exposure applies to every deny rule of a policy, not only to
trusted code: a deny on `~/.config/gcloud` says nothing about `~/.config`, and
after `mv ~/.config ~/.c` the credentials are readable under the new name
(measured on macOS 26 and 27, `sandbox-exec`, in every write posture whose
write rules cover the parent). `rule_root` and `rule_pins` are the shared
machinery both backends use to pin the names on the way to every denied path,
in every enforced session, with no opt-out: the deny list is what the user
asked for, and a deny that holds only until its parent is renamed is not a
deny. A name that does not exist yet is pinned all the same: creating it as a
symbolic link would re-point the rule as surely as renaming an existing
directory moves the tree.

What this does not cover, on purpose: shared libraries outside the interpreter
prefix, shell start-up files, launch agents and everything else a process with
the user's write access can change. Only `strict_fs` (writes confined to an
allow-list) removes that surface; see docs/LIMITATIONS.md.

Nothing here is imported by the in-sandbox clients (`run_shim`,
`run_delegate`).
"""

from __future__ import annotations

import json
import os
import sys

# The trees of the session that started a `_serve` child, handed to it through
# the environment by the broker (`mcp_broker.serve_env`). `_serve` refuses to
# import a hook from anywhere else. The variable is set by the trusted parent
# for a trusted child and is not in childenv's allow-list, so no sandboxed
# process ever receives it; it carries directory names, no secret.
TRUSTED_CODE_ENV = "DRIFTWARD_TRUSTED_CODE"
# Far above what a real interpreter produces (about a dozen trees); a bound so
# a pathological sys.path cannot turn into an unbounded sandbox profile.
MAX_PATHS = 4096
_MAX_LINK_HOPS = 64


def is_inside(path: str, root: str) -> bool:
    """True when `path` is `root` or lies below it (plain string comparison)."""
    if path == root:
        return True
    return path.startswith(root if root.endswith(os.sep) else root + os.sep)


def package_root() -> str:
    """The directory the running `driftward` package was imported from
    (site-packages, a virtual environment, or a checkout), resolved."""
    return os.path.dirname(os.path.dirname(os.path.realpath(__file__)))


def _spellings(path: str) -> list[tuple[str, str | None]]:
    """Every name the kernel walks to reach `path`, as written first, real last.

    Each element is `(spelling, link)`: one complete spelling of the path and
    the first symbolic link on it (a prefix of the spelling, or the spelling
    itself), which the next element has followed; `link` is None for the last
    element, which has none. Bounded: a link cycle ends the walk with what was
    seen so far.
    """
    out: list[tuple[str, str | None]] = []
    seen: set[str] = set()
    current = os.path.abspath(path)
    for _ in range(_MAX_LINK_HOPS):
        if current in seen:
            break
        seen.add(current)
        parts = current.split(os.sep)
        prefix = os.sep
        link = following = None
        for index in range(1, len(parts)):
            if not parts[index]:
                continue
            prefix = os.path.join(prefix, parts[index])
            try:
                target = os.readlink(prefix)
            except (OSError, ValueError):
                continue        # not a link, or not there: an ordinary name
            resolved = os.path.normpath(os.path.join(os.path.dirname(prefix), target))
            rest = [part for part in parts[index + 1:] if part]
            link, following = prefix, (os.path.join(resolved, *rest) if rest else resolved)
            break
        out.append((current, link))
        if following is None:
            break
        current = following
    return out


def _ancestors(path: str) -> list[str]:
    """Every proper ancestor directory of `path` except the file-system root."""
    out = []
    current = os.path.dirname(path)
    while current and current != os.sep and current != os.path.dirname(current):
        out.append(current)
        current = os.path.dirname(current)
    return out


def pins_for(path: str) -> set[str]:
    """Names that must not be renamed, removed or replaced for `path` to stay put.

    Every proper ancestor of every spelling of `path`, and every symbolic
    link on the way (re-pointing one moves the path as surely as renaming a
    directory does). The real path itself is not included: the caller
    write-denies it as a tree, or denies it outright as `$DRIFTWARD_HOME`.
    """
    pins: set[str] = set()
    for spelling, link in _spellings(path):
        pins.update(_ancestors(spelling))
        if link is not None:
            pins.add(link)
    return pins


def rule_root(rule: str) -> str | None:
    """The literal path a filesystem rule is about, expanded and absolute, or None.

    `~` and `$VARS` are expanded as the backends expand them; the glob tail
    from the first wildcard on is dropped (`/d/**`, `/d/*` and `/d/` are `/d`;
    `/d/f*` is `/d/f`; a plain file is itself). None when nothing literal is
    left: a `**/name` suffix rule matches a name anywhere, so there is no
    ancestor to pin, and a rule on the file-system root has none either.
    """
    if not isinstance(rule, str) or "\x00" in rule:
        return None
    expanded = os.path.expandvars(os.path.expanduser(rule))
    for index, char in enumerate(expanded):
        if char in "*?[":
            expanded = expanded[:index]
            break
    expanded = expanded.rstrip("/")
    if not expanded:
        return None
    root = os.path.abspath(expanded)
    return None if root == os.sep else root


def rule_pins(rules) -> list[str]:
    """Every name that must stay put for the deny rules in `rules` to keep holding.

    `pins_for` of every rule's root (see `rule_root`): all ancestor directories
    and all symbolic links on the way, as written and as resolved, without the
    root itself (the rule denies it) and without the file-system root. Sorted
    and without duplicates, so the backends emit one rule per name in a
    stable order.
    """
    pins: set[str] = set()
    for rule in rules:
        root = rule_root(rule)
        if root is not None:
            pins.update(pins_for(root))
    pins.discard(os.sep)
    return sorted(pins)


def _module_locations() -> list[str]:
    """Directories and files the already imported modules were loaded from.

    A module can be importable without its directory being on `sys.path` (an
    editable install through a path finder, a package that extended its own
    `__path__`), so `sys.path` alone does not say where the running code is.
    Top-level packages contribute their `__path__`; a top-level single-file
    module contributes the file and the `__pycache__` beside it. Submodules
    live inside their package and add nothing.
    """
    out: list[str] = []
    for name, module in list(sys.modules.items()):
        if not isinstance(name, str) or "." in name:
            continue
        try:
            search = getattr(module, "__path__", None)
            entries = [entry for entry in search if isinstance(entry, str)] if search is not None else None
            origin = getattr(module, "__file__", None)
        except Exception:           # a lazy or broken module object: nothing to learn
            continue
        if entries is not None:
            out.extend(entry for entry in entries if entry)
        elif isinstance(origin, str) and origin:
            out.append(origin)
            out.append(os.path.join(os.path.dirname(os.path.abspath(origin)), "__pycache__"))
    return out


def _spells_cwd(entry: str, cwd: str | None) -> bool:
    """True when the module-path entry `entry` means the working directory."""
    if entry in ("", "."):
        return True
    if cwd is None:
        return False
    try:
        return os.path.realpath(entry) == os.path.realpath(cwd)
    except (OSError, ValueError):
        return False


def _candidates() -> list[str]:
    """Every location code may be loaded from, as absolute paths, as written."""
    raw: list[str] = []
    try:
        cwd = os.getcwd()
    except OSError:
        cwd = None
    for entry in sys.path:
        if not isinstance(entry, str):
            continue
        if entry:
            raw.append(entry)
        elif cwd is not None:
            raw.append(cwd)         # '' is the current directory
    # As the `_serve` child will read it: the same variable, minus every
    # spelling of the working directory, which `mcp_broker.serve_env` drops
    # before the child starts and `driftward/__main__.py` drops from this
    # process's own path before anything is imported. A working directory
    # that IS still on `sys.path` (a console script started with
    # `PYTHONPATH=.`, a `python -c`) is listed by the loop above.
    raw.extend(entry for entry in os.environ.get("PYTHONPATH", "").split(os.pathsep)
               if entry and not _spells_cwd(entry, cwd))
    # The directory `driftward` was imported from. `mcp_broker.serve_env` puts
    # it FIRST on the `_serve` child's PYTHONPATH, ahead of the standard
    # library, so everything directly inside it is importable there (a
    # `sitecustomize.py`, a module named like a standard one, a hook package).
    # With an editable install only `<root>/driftward` is on this process's
    # path; the root itself has to be named here or it would stay writable.
    raw.append(package_root())
    for name in ("prefix", "exec_prefix", "base_prefix", "base_exec_prefix", "pycache_prefix",
                 "executable", "_base_executable"):
        value = getattr(sys, name, None)
        if isinstance(value, str) and value:
            raw.append(value)
    try:
        # Included even when the user site is disabled here: `_serve` is a
        # fresh interpreter and decides that for itself.
        import site

        user_site = site.getusersitepackages()
        if isinstance(user_site, str) and user_site:
            raw.append(user_site)
        # Named even if this process was started without them (`-S`): the
        # child is not.
        raw.extend(entry for entry in site.getsitepackages() if isinstance(entry, str) and entry)
    except Exception:
        pass
    raw.extend(_module_locations())
    out: list[str] = []
    seen: set[str] = set()
    for entry in raw:
        if "\x00" in entry:
            continue
        absolute = os.path.abspath(entry)
        if absolute not in seen:
            seen.add(absolute)
            out.append(absolute)
    return out


def _minimal(paths: set[str]) -> list[str]:
    """`paths` without those that lie below another one; sorted."""
    kept: list[str] = []
    for path in sorted(paths, key=lambda item: (len(item), item)):
        if not any(is_inside(path, root) for root in kept):
            kept.append(path)
    return sorted(kept)


def protection(pin: list[str] | tuple[str, ...] = ()) -> dict:
    """{"trees": [...], "pinned": [...]} for this process, as real paths.

    `trees` are the code roots (see the module docstring), minimal: no tree is
    listed below another. `pinned` are the names on the way to a tree and to
    every path in `pin` (the caller passes `$DRIFTWARD_HOME`), without the
    file-system root and without names that are inside a tree already.

    A location that does not exist is kept: a path rule denies creating it,
    which is exactly what is wanted for a user site directory that is not
    there yet (created as a symbolic link, it would point the next trusted
    launch at the agent's code). Computed from the calling process, so it
    has to be called in the trusted parent before the agent starts; it reads
    link targets and nothing else.
    """
    candidates = _candidates()
    trees = _minimal({os.path.realpath(path) for path in candidates})
    pins: set[str] = set()
    for path in candidates:
        if any(is_inside(path, tree) for tree in trees):
            # Reached through the tree's own (real) name, whose ancestors are
            # pinned below; everything under a tree is write-denied anyway.
            continue
        pins.update(pins_for(path))
    for tree in trees:
        pins.update(_ancestors(tree))
    for path in pin:
        pins.update(pins_for(str(path)))
    pinned = sorted(path for path in pins
                    if path != os.sep and not any(is_inside(path, tree) for tree in trees))
    result = {"trees": trees, "pinned": pinned}
    checked_protection(result)
    return result


def checked_protection(value) -> tuple[list[str], list[str]]:
    """(trees, pinned) of a protection mapping, or ValueError.

    The paths are written into a sandbox profile or a bubblewrap argument
    vector, so the shape is closed and every path must be absolute, normalised
    and free of NUL and line breaks. A malformed mapping is refused rather
    than partly applied: a session that asked for the protection must not
    start with half of it.
    """
    if not isinstance(value, dict) or set(value) != {"trees", "pinned"}:
        raise ValueError("protect must be a mapping with exactly 'trees' and 'pinned'")
    out = []
    for member in ("trees", "pinned"):
        paths = value[member]
        if not isinstance(paths, list) or len(paths) > MAX_PATHS:
            raise ValueError(f"protect.{member} must be a list of at most {MAX_PATHS} paths")
        for path in paths:
            if (not isinstance(path, str) or not os.path.isabs(path)
                    or any(char in path for char in "\x00\n\r")
                    or os.path.normpath(path) != path):
                raise ValueError(f"protect.{member} entries must be absolute, normalised paths")
        out.append(list(paths))
    return out[0], out[1]


def covering_tree(path: str, trees: list[str]) -> str | None:
    """The tree that `path` (resolved) is inside, or None."""
    try:
        real = os.path.realpath(path)
    except (OSError, ValueError):
        return None
    for tree in trees:
        if is_inside(real, tree):
            return tree
    return None


def working_directory_notes(cwd: str, trees: list[str]) -> list[str]:
    """What to tell the user about trusted code and the working directory.

    The protection fails closed, and a session that silently cannot write its
    own project is hard to diagnose. Two cases are worth a line on stderr:
    the working directory lies inside a tree (the parent was started with the
    project on its module path: a console script under `PYTHONPATH=.`, a
    `python -c` or a script that lives in the project; `python -m driftward`
    drops the working directory from its own path before it imports
    anything, see `driftward/__main__.py`), and trees that exist lie inside the working
    directory (a virtual environment in the project, a `PYTHONPATH=src`). A
    tree that does not exist is protected too (it cannot be created) but is
    not announced: nobody misses a directory that was never there. Returns
    the lines, at most one.
    """
    try:
        real = os.path.realpath(cwd)
    except (OSError, ValueError):
        return []
    for tree in trees:
        if is_inside(real, tree):
            return [f"the working directory is inside trusted code ({tree}); "
                    "this session's sandbox cannot write there."]
    inside = [tree for tree in trees if is_inside(tree, real) and os.path.lexists(tree)]
    if not inside:
        return []
    shown = ", ".join(inside[:4]) + (f" and {len(inside) - 4} more" if len(inside) > 4 else "")
    return [f"trusted code inside the working directory is read-only in this session: {shown}"]


def encode_trees(trees: list[str]) -> str:
    """The value of `TRUSTED_CODE_ENV` for a `_serve` child."""
    return json.dumps(list(trees), separators=(",", ":"))


def trees_from_env(environ=None) -> list[str] | None:
    """The trees a broker handed to this `_serve`, None when it handed none.

    A value that is present but not a JSON list of absolute paths is a
    ValueError: the parent asked for the check, so a value this process cannot
    read must stop the import, not skip the check.
    """
    raw = (os.environ if environ is None else environ).get(TRUSTED_CODE_ENV)
    if raw is None:
        return None
    try:
        value = json.loads(raw)
    except (ValueError, RecursionError) as exc:
        raise ValueError(f"{TRUSTED_CODE_ENV} is not valid JSON") from exc
    if (not isinstance(value, list) or len(value) > MAX_PATHS
            or not all(isinstance(item, str) and os.path.isabs(item) and "\x00" not in item
                       for item in value)):
        raise ValueError(f"{TRUSTED_CODE_ENV} must be a JSON list of absolute paths")
    return value
