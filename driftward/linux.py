"""Linux enforcement backend via bubblewrap (bwrap).

Mirrors the Seatbelt model with mount namespaces, the same approach Anthropic's
own sandbox-runtime uses on Linux:

  * allow-by-default        →  --ro-bind / /   (whole host visible, read-only)
  * writable project tree   →  --bind <dir> <dir>
  * deny a credential dir   →  --tmpfs <dir>            (appears empty)
  * deny a single secret    →  --ro-bind /dev/null <file>
  * deny exec of a binary   →  --ro-bind /dev/null <path-to-binary>
  * strict writes           →  start from an empty root, bind only system dirs
                               + the project (default-deny writes by omission)

Network: the child gets HTTP(S)_PROXY pointing at Driftward's loopback proxy so
egress is recorded. Hard-pinning egress into a fresh network namespace
(--unshare-net) plus an AF_UNIX/socat bridge is the stronger v2 posture and is
noted in docs; this v1 keeps the proxy reachable and records cooperating clients,
matching the documented recording assumption.

bwrap runs unprivileged via user namespaces. Where a hardened distro disables
those (e.g. Ubuntu's AppArmor userns restriction), bwrap fails and Driftward
refuses to start an enforced child. Proxy-only fallback requires an explicit
`--allow-record-fallback` opt-in — never a silent false sense of enforcement.

This module only *generates* the command (fully unit-tested); running it is the
job of the runner on a Linux host and of CI.

Renaming an ancestor of a denied path (the Seatbelt defect fixed in 0.3.0a1)
---------------------------------------------------------------------------
On macOS a deny is a rule on a path string that Seatbelt evaluates at access
time, so `mv parent parent2` took a denied tree out from under its rule. Here
a deny is a MOUNT, and a mount is attached to the directory entry, not to the
name: `rename(2)` of an ancestor carries the mounted subtree along, so the
tmpfs over `~/.ssh` is still over `~/.ssh` when `~` is called something else,
and the `/dev/null` bind over `~/.netrc` moves with it. The denied node itself
is a mount point and cannot be renamed, removed or exchanged
(`is_local_mountpoint` in fs/namei.c answers EBUSY), and the sandbox cannot
unmount a mask: bubblewrap drops every capability in the child, and mounts
inherited into a less privileged user namespace are locked. A deny by
omission (`strict_fs`, where the root starts empty and only the policy's trees
are bound) has no path to rename at all. So the read bypass measured on
Seatbelt does not exist in this backend, in any write posture. Every ancestor
of a default deny (`~`, `/home`) is read-only here anyway: only the working
directory, the write list and `/tmp` are writable.

What the mount model does leave open is the OLD NAME: inside a writable tree
the agent may rename a directory that contains a mask and then create a fresh
directory at the old name, with its own content. For a credential deny that
leaks nothing (the real files stay masked wherever they went); for a path the
TRUSTED PARENT keeps using by name, `$DRIFTWARD_HOME` or a trusted-code tree
inside the working directory, it is a substitution attack: the parent would
read the agent's key or import the agent's module from the old name on its
next lookup. The answer is the same principle again: every name on the way to
such a path inside a writable tree is made a mount point too, with a bind of
the directory onto itself (`mount_pins`). It cannot be renamed, removed or
replaced, and creating entries inside it stays allowed, which is exactly
Seatbelt's `(deny file-write* (literal D))`. This is done for every rooted deny
rule of the policy and for the trusted-code mapping, in every enforced
session.

Verified on a live Linux host when this was written: NOTHING. Docker was down
and no Linux machine was available, so the argument vector is unit-tested
(`tests/test_rename_pinning.py`, `tests/test_code_protection.py`) and the
mount semantics above are reasoning from the kernel's `vfs_rename` /
`vfs_rmdir` checks and bubblewrap's documented capability and namespace
handling, not from a measurement. `driftward doctor` on a Linux host runs the
same rename probe as on macOS and is the way to turn the reasoning into a
measurement.
"""

from __future__ import annotations

import os
import shutil
from pathlib import Path

from .policy import Policy


def bubblewrap_available() -> bool:
    return shutil.which("bwrap") is not None


_bwrap_works_cache: bool | None = None


def bubblewrap_works() -> bool:
    """bwrap is present AND can actually create the namespaces it needs (cached).

    On default Docker and some hardened distros (Ubuntu's AppArmor restriction,
    userns sysctl off) unprivileged user namespaces are disabled and bwrap fails
    at `Creating new namespace`. Probing here lets Driftward report honestly instead
    of dying with a cryptic error mid-run."""
    global _bwrap_works_cache
    if _bwrap_works_cache is not None:
        return _bwrap_works_cache
    if not bubblewrap_available():
        _bwrap_works_cache = False
        return False
    import subprocess

    try:
        r = subprocess.run(["bwrap", "--ro-bind", "/", "/", "--unshare-user",
                            "--unshare-net", "--", "/bin/true"],
                           capture_output=True, timeout=10)
        _bwrap_works_cache = r.returncode == 0
    except (OSError, subprocess.SubprocessError):
        _bwrap_works_cache = False
    return _bwrap_works_cache


def _expand(path: str) -> str:
    return os.path.expandvars(os.path.expanduser(path))


def _real(path: str) -> str:
    """Resolve the longest existing prefix so masks land on the real inode
    (credential dirs like ~/.aws are frequently symlinks)."""
    p = Path(_expand(path))
    existing = p
    while not existing.exists() and existing != existing.parent:
        existing = existing.parent
    try:
        base = os.path.realpath(existing)
    except OSError:
        base = str(existing)
    if existing == p:
        return base
    return base + str(p)[len(str(existing)):]


def _deny_root(path: str) -> str:
    """The literal directory/file a glob refers to (drop trailing wildcards)."""
    for suffix in ("/**", "/*"):
        if path.endswith(suffix):
            return path[: -len(suffix)]
    return path


def _strictly_inside(path: str, root: str) -> bool:
    return path != root and path.startswith(root.rstrip(os.sep) + os.sep)


def _shallowest_first(paths) -> list[str]:
    return sorted(set(paths), key=lambda item: (len(item), item))


def links_inside(pinned: list[str], writable_roots: list[str]) -> list[tuple[str, str]]:
    """(writable root, pinned symbolic link strictly inside it), in root order.

    The names that make `mount_pins` bind a whole writable tree read-only,
    and what `read_only_notes` tells the user about it. A root appears once
    per link; a root without a link inside does not appear.
    """
    out: list[tuple[str, str]] = []
    for root in writable_roots:
        for name in pinned:
            if _strictly_inside(name, root) and os.path.islink(name) and (root, name) not in out:
                out.append((root, name))
    return out


def mount_pins(pinned: list[str], writable_roots: list[str]) -> list[tuple[str, str]]:
    """How to keep each pinned name in place inside a writable tree, in mount order.

    The principle (module docstring): a mount point cannot be renamed, removed
    or exchanged, and the sandbox cannot unmount it, so every name on the way
    to a protected path that the sandbox could otherwise write is made one.
    Each element is:

    * ("bind", D): the directory bound onto itself, read-write. Creating,
      editing and removing entries inside it stays allowed; the name itself
      cannot move. The equivalent of Seatbelt's `(deny file-write* (literal D))`;
    * ("tmpfs", D): a name that does not exist yet. There is nothing to bind,
      and the name must not be creatable as a symbolic link (that would
      re-point the path), so an empty tmpfs is mounted there: a mount point
      like any other, and what the sandbox writes under it never reaches the
      host. bubblewrap creates the mount point itself, which leaves an empty
      directory on the host at that name, as it already does for the mask of
      every denied path that is not there;
    * ("ro", W): a pinned name inside the writable tree W is a symbolic link.
      A link cannot be a mount point (the mount lands on its target) and
      re-pointing it moves the path as surely as a rename does, so the whole
      writable tree is bound read-only, last (fail closed: the agent then
      cannot write there at all). No other pin is emitted for that tree; the
      read-only bind covers them.

    Only names strictly inside a writable root need anything: the root is a
    mount point already, and everything above or beside it is read-only or
    absent in this backend. Shallowest first, because a later mount covers an
    earlier one: a self-bind of `W/a` placed after a mount on `W/a/b` would
    hide that mount under a fresh view of the host's `W/a`. The caller places
    these after the writable binds and before the trusted trees and the masks,
    for the same reason.
    """
    readonly: list[str] = []
    for root, _link in links_inside(pinned, writable_roots):
        if root not in readonly:
            readonly.append(root)
    out: list[tuple[str, str]] = []
    for name in _shallowest_first(pinned):
        if name in writable_roots:
            continue                        # a mount point already
        roots = [root for root in writable_roots if _strictly_inside(name, root)]
        if not roots or any(root in readonly for root in roots):
            continue
        out.append(("bind", name) if os.path.lexists(name) else ("tmpfs", name))
    out.extend(("ro", root) for root in readonly)
    return out


def readonly_targets(trees: list[str], writable_roots: list[str]) -> list[str]:
    """Paths to bind read-only so the trusted trees stay unwritable.

    In this backend a process can write only inside the trees that were bound
    read-write (the working directory and the policy's write rules); the rest
    of the host is read-only or absent. So only a trusted tree that meets a
    writable tree needs anything:

    * a trusted tree that is a writable tree, or contains one: that whole
      writable tree is trusted code and is bound read-only;
    * a trusted tree strictly inside a writable tree: the tree itself. The
      names between the writable tree and it are made mount points by
      `mount_pins` (the caller pins every ancestor of every tree), so nothing
      on the way can be renamed to free the old name for the agent's copy;
      earlier versions bound the first directory below the writable tree
      read-only instead, which was wider than the tree.

    Generated here and covered by unit tests of the argument vector; like the
    rest of this module it is not executed on the machine that built it.
    """
    targets: list[str] = []

    def add(path: str) -> None:
        if path not in targets:
            targets.append(path)

    for root in writable_roots:
        for path in trees:
            if path == root or _strictly_inside(root, path):
                add(root)
            elif _strictly_inside(path, root):
                add(path)
    return targets


def _writable_trees(policy: Policy, workdir: str) -> list[str]:
    """The trees bound read-write, working directory first: those of the
    policy's write rules that exist, as `bwrap_command` binds them."""
    bound = [_real(_deny_root(w)) for w in policy.filesystem.write]
    return [_real(workdir), *[real for real in bound if os.path.exists(real)]]


def _pin_plan(policy: Policy, protect: dict | None) -> tuple[list[str], list[str]]:
    """(trusted trees, pinned names) that `bwrap_command` makes mount points of.

    The pinned names are every name on the way to a rooted deny rule of the
    policy (`codepath.rule_pins`), to a trusted tree, and every pinned name
    of `protect`, sorted; names inside a trusted tree are left out, because a
    read-write self-bind inside a read-only tree would reopen that part of
    it. `protect` is validated here, so a malformed mapping is refused before
    anything is generated from it.
    """
    from . import codepath

    trees, protect_pins = (codepath.checked_protection(protect) if protect is not None
                           else ([], []))
    pins = set(codepath.rule_pins(policy.filesystem.deny)) | set(protect_pins)
    for tree in trees:
        pins |= codepath.pins_for(tree)          # robust to a mapping without them
    return trees, sorted(name for name in pins
                         if name != os.sep and not any(codepath.is_inside(name, tree) for tree in trees))


def read_only_notes(policy: Policy, workdir: str | None = None,
                    protect: dict | None = None) -> list[str]:
    """What to tell the user when this backend binds a writable tree read-only.

    Two mount-order rules of `bwrap_command` fail closed on a whole writable
    tree, and a session that silently cannot write its own project is hard to
    diagnose from an EPERM (`codepath.working_directory_notes` has the same
    reasoning for the trees inside the working directory, on every backend):

    * a symbolic link on the way to trusted code or to a denied path, inside
      a writable tree (`mount_pins`): the link cannot be a mount point, so the
      tree is bound read-only. On Seatbelt the same layout is one harmless
      literal rule on the link, so nothing says so there. The usual shapes
      are a `.venv` that is a link to a shared cache, a `PYTHONPATH=src` whose
      `src` is a link, and a launcher symlink;
    * a writable tree of the policy's write list that is trusted code or lies
      inside it (`readonly_targets`). The working directory inside trusted
      code is left out: `codepath.working_directory_notes` announces that on
      every backend, and twice is noise.

    Only whole writable trees are reported. A trusted tree that lies INSIDE
    a writable tree is bound read-only too, but that is the protection as
    documented, not a surprise (and `codepath.working_directory_notes` names
    the ones inside the working directory). One line per tree, in mount
    order, each naming the tree and the reason. Same arguments as
    `bwrap_command`, same plan (`_pin_plan`), no side effects.
    """
    workdir = workdir or os.getcwd()
    trees, pins = _pin_plan(policy, protect)
    writable = _writable_trees(policy, workdir)
    real_wd = writable[0]
    notes: list[str] = []
    said: set[str] = set()
    for root, link in links_inside(pins, writable):
        if root in said:
            continue
        said.add(root)
        notes.append(f"{root} is read-only in this session: a symbolic link on the way to "
                     f"trusted code or a denied path ({link}) cannot be made a mount point, so "
                     "the whole writable tree is bound read-only (bubblewrap).")
    for root in readonly_targets(trees, writable):
        if root in said or root == real_wd or root not in writable:
            continue
        said.add(root)
        tree = next(path for path in trees if path == root or _strictly_inside(root, path))
        notes.append(f"{root} is read-only in this session: it is trusted code"
                     f"{'' if tree == root else f' (inside {tree})'}, which the sandbox "
                     "must not write (bubblewrap).")
    return notes


def bwrap_command(policy: Policy, argv: list[str], proxy_port: int | None = None,
                  workdir: str | None = None, protect: dict | None = None) -> list[str]:
    """Build the bubblewrap invocation enforcing `policy` around `argv`.

    After the writable binds and BEFORE the credential masks (a later mount
    covers an earlier one, so a bind placed after the masks would uncover the
    secrets below it), in this order:

    1. `mount_pins` of every name on the way to a rooted deny rule of the
       policy (`codepath.rule_pins`), to a trusted tree, and to every pinned
       name of `protect`, shallowest first; names inside a trusted tree are
       left out, because a read-write self-bind inside a read-only tree would
       reopen that part of it;
    2. `readonly_targets` of the trusted trees (`--ro-bind`; `--tmpfs` for a
       tree that does not exist yet, so what the sandbox writes there never
       reaches the real path), and the writable trees that a symbolic link
       on the way made read-only.

    `protect` is a `codepath.protection()` mapping or None; the deny-list
    pins are emitted either way. With None and a policy whose rooted denies
    all lie outside the writable trees, the vector is exactly what it was.
    `read_only_notes` says, from the same plan, which writable trees these
    two steps bound read-only and why; the runner prints it.
    """
    workdir = workdir or os.getcwd()
    cmd: list[str] = ["bwrap"]

    if policy.strict_fs:
        # Default-deny writes: empty root, bind only what's needed read-only,
        # then the project read-write.
        cmd += ["--ro-bind", "/usr", "/usr", "--ro-bind-try", "/bin", "/bin",
                "--ro-bind-try", "/sbin", "/sbin", "--ro-bind-try", "/lib", "/lib",
                "--ro-bind-try", "/lib64", "/lib64", "--ro-bind-try", "/etc", "/etc"]
    else:
        # Allow-by-default: whole host read-only.
        cmd += ["--ro-bind", "/", "/"]

    cmd += ["--proc", "/proc", "--dev", "/dev", "--tmpfs", "/tmp"]

    # Enforce filesystem.read on Linux. In strict-fs the root starts empty, so
    # explicit read roots must be mounted. Otherwise overlay the real home with
    # an empty tmpfs, then reveal only the declared read roots beneath it.
    if policy.strict_read and not policy.strict_fs:
        cmd += ["--tmpfs", _real(os.path.expanduser("~"))]
    if policy.strict_read or policy.strict_fs:
        for readable in policy.filesystem.read:
            real = _real(_deny_root(readable))
            if os.path.exists(real):
                cmd += ["--ro-bind", real, real]

    # Writable trees.
    writable_trees = _writable_trees(policy, workdir)
    real_wd, bound_writable = writable_trees[0], writable_trees[1:]
    for real in bound_writable:
        cmd += ["--bind", real, real]
    cmd += ["--bind", real_wd, real_wd, "--chdir", real_wd]

    # Every name on the way to a denied path or to trusted code that lies
    # inside a writable tree becomes a mount point (see the module docstring);
    # then the trusted trees themselves go read-only. A tree that does not
    # exist yet (a user site directory) gets an empty tmpfs instead: what the
    # sandbox writes there never reaches the real path.
    trees, pins = _pin_plan(policy, protect)
    readonly: list[str] = []
    for kind, path in mount_pins(pins, writable_trees):
        if kind == "bind":
            cmd += ["--bind", path, path]
        elif kind == "tmpfs":
            cmd += ["--tmpfs", path]
        else:
            readonly.append(path)
    for target in [*readonly_targets(trees, writable_trees), *readonly]:
        if os.path.exists(target):
            cmd += ["--ro-bind", target, target]
        else:
            cmd += ["--tmpfs", target]

    # Deny credential paths:
    #   dir glob  (~/.ssh/**)  → --tmpfs  (dir appears empty)
    #   leading ** (**/.env)   → mask that filename in each writable tree
    #                            (bwrap can't glob; a mangled path with '*' would
    #                             silently no-op and leave the secret readable)
    #   literal file (~/.netrc)→ --ro-bind /dev/null over it
    writable_roots = [real_wd] + [_real(_deny_root(w)) for w in policy.filesystem.write]
    for d in policy.filesystem.deny:
        if d.endswith("/**") or d.endswith("/*"):
            cmd += ["--tmpfs", _real(_deny_root(d))]
        elif d.startswith("**/"):
            name = d[3:]
            if "*" not in name and "?" not in name:
                # Mask this filename at the root of every writable tree — the
                # realistic case (a project-level .env the agent could read/exfil).
                for root in writable_roots:
                    cmd += ["--ro-bind-try", "/dev/null", os.path.join(root, name)]
            # A glob filename (**/.env.*) can't be enumerated for bwrap; strict_fs
            # (deny-all-writes) plus the proxy are the backstop. Skip rather than
            # emit a bogus path.
        elif "*" not in d and "?" not in d:
            cmd += ["--ro-bind-try", "/dev/null", _real(d)]

    # Deny exec of named binaries by masking each on PATH. Skip PATH entries
    # containing glob metacharacters — bwrap does not expand them, so a masked
    # path with '*' would silently no-op.
    for name in policy.process.deny:
        for d in os.environ.get("PATH", "/usr/bin:/bin").split(":"):
            if not d or "*" in d or "?" in d:
                continue
            cmd += ["--ro-bind-try", "/dev/null", os.path.join(d, name)]

    # Network: route egress through the recording proxy (env-based).
    if proxy_port:
        proxy = f"http://127.0.0.1:{proxy_port}"
        for var in ("HTTP_PROXY", "HTTPS_PROXY", "http_proxy", "https_proxy", "ALL_PROXY"):
            cmd += ["--setenv", var, proxy]

    cmd += ["--die-with-parent", "--new-session", "--unshare-pid", "--unshare-uts",
            "--unshare-ipc", "--"]
    cmd += list(argv)
    return cmd
