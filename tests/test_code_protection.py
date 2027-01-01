"""Trusted code is not writable from a hooked session's sandbox.

With a hook installed the unsandboxed parent starts trusted `_serve` processes
on the agent's request, and each imports Driftward and the hooks named in its
grant. If the agent can write any place that code is loaded from, it runs
outside the sandbox on the next launch and reads the signing key. `-P` only
removes the working directory from the module path; the package root on
PYTHONPATH, site-packages, a `__pycache__`, the interpreter and every
directory on the way to them are the same boundary.

What is tested:

- `codepath.protection()`: which trees and which pinned names it returns, for
  module-path entries, PYTHONPATH, loaded modules that are not on the path,
  symbolic links on the way and `$DRIFTWARD_HOME`;
- the Seatbelt profile: nothing changes without the mapping; with it the write
  denials come after every file rule of the policy and before the isolation
  block; a malformed mapping is refused;
- the bubblewrap vector: read-only binds over the trusted trees inside a
  writable tree, placed before the credential masks;
- `backends.wrap` and `runner.run` pass the mapping exactly when a hook is
  installed, and the broker tells `_serve` which trees are trusted;
- `serve_env` drops every spelling of the working directory from the
  inherited PYTHONPATH and never passes on a stale trusted-code list;
- the hook import refuses a module outside the trusted trees BEFORE running
  it, in-process and through the real `_serve` in a fresh interpreter;
- on macOS, live: a sandboxed process under a hooked profile cannot plant a
  module, poison a `__pycache__`, or rename an ancestor of trusted code or of
  `$DRIFTWARD_HOME`, and can still read the code and write beside it.
"""

from __future__ import annotations

import contextlib
import io
import json
import os
import shutil
import subprocess
import sys
import tempfile
import types
import unittest
from pathlib import Path
from unittest import mock

REPO = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(REPO))
sys.path.insert(0, str(Path(__file__).resolve().parent))
import _support  # noqa: E402,F401  (private suite home; shared liveness bound)

from driftward import backends, cli, codepath, linux, mcp, mcp_broker, runner, seatbelt  # noqa: E402
from driftward.policy import FilesystemRules, NetworkRules, Policy, default_policy  # noqa: E402
from driftward.recorder import read_log  # noqa: E402

HAS_SEATBELT = sys.platform == "darwin" and Path("/usr/bin/sandbox-exec").exists()
LIVENESS_S = _support.LIVENESS_S


def real(path) -> str:
    return os.path.realpath(str(path))


def allow_launch(ctx):
    return {"ok": True, "reason": None, "binding": None}


class Scratch(unittest.TestCase):
    def setUp(self):
        self.root = Path(real(tempfile.mkdtemp(prefix="driftward-codepath-")))
        self.addCleanup(shutil.rmtree, self.root, ignore_errors=True)


class ProtectionMapping(Scratch):
    def test_the_running_code_and_the_interpreter_are_trees(self):
        found = codepath.protection()
        trees = found["trees"]
        import driftward

        for needed in (os.path.dirname(driftward.__file__), sys.prefix, sys.base_prefix,
                       sys.executable, os.path.dirname(os.__file__)):
            self.assertIsNotNone(codepath.covering_tree(needed, trees), needed)
        # Every module-path entry is covered, whatever put it there.
        for entry in sys.path:
            self.assertIsNotNone(codepath.covering_tree(entry or os.getcwd(), trees), entry)
        # Real paths, minimal, sorted: no tree is listed below another.
        self.assertEqual(trees, sorted(trees))
        for tree in trees:
            self.assertEqual(tree, real(tree))
            self.assertFalse(any(other != tree and codepath.is_inside(tree, other)
                                 for other in trees), tree)

    def test_everything_the_serve_child_gets_on_its_module_path_is_a_tree(self):
        # An editable install through a path finder: only `<root>/driftward`
        # is known to this process, yet serve_env puts `<root>` itself first on
        # the child's PYTHONPATH, ahead of the standard library. A writable
        # root would take a planted `sitecustomize.py` or `signetward/`.
        import driftward

        root = mcp._driftward_package_root()
        self.assertEqual(codepath.package_root(), root)
        package_only = [entry for entry in sys.path
                        if entry and os.path.realpath(entry) not in (root, os.path.realpath(os.getcwd()))]
        saved = os.getcwd()
        os.chdir(self.root)
        try:
            with mock.patch.object(sys, "path", package_only), \
                    mock.patch.dict(os.environ, {"PYTHONPATH": str(self.root / "extra")}):
                self.assertNotIn(root, [os.path.realpath(entry) for entry in sys.path])
                trees = codepath.protection()["trees"]
                handed = mcp_broker.serve_env()["PYTHONPATH"].split(os.pathsep)
        finally:
            os.chdir(saved)
        self.assertEqual(handed, [root, str(self.root / "extra")])
        for entry in handed:
            self.assertIsNotNone(codepath.covering_tree(entry, trees), entry)
        self.assertIsNotNone(codepath.covering_tree(os.path.dirname(driftward.__file__), trees))

    def test_site_packages_are_trees_even_if_this_process_started_without_them(self):
        import site

        stdlib_only = [entry for entry in sys.path if "site-packages" not in entry]
        with mock.patch.object(sys, "path", stdlib_only):
            trees = codepath.protection()["trees"]
        for entry in site.getsitepackages():
            self.assertIsNotNone(codepath.covering_tree(entry, trees), entry)

    def test_pythonpath_entries_are_trees_as_the_serve_child_will_read_them(self):
        hooks = self.root / "hooks"
        hooks.mkdir()
        with mock.patch.dict(os.environ, {"PYTHONPATH": os.pathsep.join(["", str(hooks), "rel"])}):
            trees = codepath.protection()["trees"]
        self.assertIsNotNone(codepath.covering_tree(str(hooks), trees))
        # A relative entry is resolved against the cwd, as Python resolves it.
        self.assertIsNotNone(codepath.covering_tree(os.path.join(os.getcwd(), "rel"), trees))

    def test_a_loaded_package_that_is_not_on_the_module_path_is_a_tree(self):
        # An editable install through a path finder: importable, loaded, and
        # nowhere on sys.path. Its directory is still where the code is.
        package = self.root / "elsewhere" / "pkg"
        package.mkdir(parents=True)
        single = self.root / "single" / "onefile.py"
        single.parent.mkdir()
        single.write_text("", encoding="utf-8")
        fake_package = types.ModuleType("driftward_test_offpath_pkg")
        fake_package.__path__ = [str(package)]
        fake_module = types.ModuleType("driftward_test_offpath_mod")
        fake_module.__file__ = str(single)
        with mock.patch.dict(sys.modules, {fake_package.__name__: fake_package,
                                           fake_module.__name__: fake_module}):
            found = codepath.protection()
        self.assertIn(str(package), found["trees"])
        # A single-file module: the file, and the cache directory a poisoned
        # .pyc would be planted in. Not the whole directory it happens to be in.
        self.assertIn(str(single), found["trees"])
        self.assertIn(str(single.parent / "__pycache__"), found["trees"])
        self.assertNotIn(str(single.parent), found["trees"])
        # The names leading there are pinned.
        for name in (self.root, self.root / "elsewhere", self.root / "single"):
            self.assertIn(str(name), found["pinned"])

    def test_the_user_site_directory_is_a_tree_even_when_it_does_not_exist(self):
        import site

        user_site = site.getusersitepackages()
        self.assertIsNotNone(codepath.covering_tree(user_site, codepath.protection()["trees"]))

    def test_ancestors_and_links_on_the_way_are_pinned_and_nothing_inside_a_tree_is(self):
        (self.root / "real" / "code").mkdir(parents=True)
        (self.root / "via").symlink_to(self.root / "real")
        fake = types.ModuleType("driftward_test_linked_pkg")
        fake.__path__ = [str(self.root / "via" / "code")]
        with mock.patch.dict(sys.modules, {fake.__name__: fake}):
            found = codepath.protection()
        self.assertIn(str(self.root / "real" / "code"), found["trees"])
        # The link itself, and the directories on both spellings.
        for name in (self.root / "via", self.root, self.root / "real"):
            self.assertIn(str(name), found["pinned"])
        self.assertNotIn(os.sep, found["pinned"])
        for name in found["pinned"]:
            self.assertFalse(any(codepath.is_inside(name, tree) for tree in found["trees"]), name)
            self.assertTrue(os.path.isabs(name))

    def test_the_names_leading_to_the_home_are_pinned_but_not_the_home_itself(self):
        home = self.root / "a" / "b" / "home"
        home.mkdir(parents=True)
        (self.root / "alias").symlink_to(self.root / "a")
        found = codepath.protection(pin=[str(self.root / "alias" / "b" / "home")])
        for name in (self.root, self.root / "a", self.root / "a" / "b", self.root / "alias"):
            self.assertIn(str(name), found["pinned"])
        # The home is denied outright by the policy; it is not a pinned name.
        self.assertNotIn(str(home), found["pinned"])
        self.assertNotIn(str(home), found["trees"])

    def test_a_link_cycle_ends_the_walk(self):
        (self.root / "x").symlink_to(self.root / "y")
        (self.root / "y").symlink_to(self.root / "x")
        pins = codepath.pins_for(str(self.root / "x" / "deeper"))
        self.assertIn(str(self.root / "x"), pins)
        self.assertIn(str(self.root / "y"), pins)

    def test_the_user_is_told_when_trusted_code_meets_the_working_directory(self):
        proj = self.root / "proj"
        for name in (".venv/lib", "src"):
            (proj / name).mkdir(parents=True)
        (self.root / "proj-two").mkdir()
        venv, src, phantom = str(proj / ".venv"), str(proj / "src"), str(proj / "never-created")
        trees = [venv, src, phantom, "/opt/python"]
        self.assertEqual(codepath.working_directory_notes(str(self.root / "elsewhere"), trees), [])
        inside = codepath.working_directory_notes(str(proj / ".venv" / "lib"), trees)
        self.assertEqual(len(inside), 1)
        self.assertIn(f"is inside trusted code ({venv})", inside[0])
        holding = codepath.working_directory_notes(str(proj), trees)
        self.assertEqual(len(holding), 1)
        self.assertIn(f"{venv}, {src}", holding[0])
        self.assertNotIn("/opt/python", holding[0])
        # Protected (it cannot be created) but not announced: it was never there.
        self.assertNotIn(phantom, holding[0])
        self.assertEqual(codepath.working_directory_notes(str(proj), [phantom]), [])
        many_root = self.root / "many"
        many = [many_root / f"t{i}" for i in range(7)]
        for tree in many:
            tree.mkdir(parents=True)
        note = codepath.working_directory_notes(str(many_root), [str(tree) for tree in many])
        self.assertIn("and 3 more", note[0])
        # A name that only shares a prefix is neither.
        self.assertEqual(codepath.working_directory_notes(str(self.root / "proj-two"), [str(proj)]), [])
        self.assertEqual(codepath.working_directory_notes(str(proj), [str(self.root / "proj-two")]), [])

    def test_a_malformed_mapping_is_refused(self):
        good = {"trees": ["/a/b"], "pinned": ["/a"]}
        self.assertEqual(codepath.checked_protection(good), (["/a/b"], ["/a"]))
        with self.assertRaises(ValueError):
            codepath.checked_protection(None)
        bad = [[], {"trees": []}, {"trees": [], "pinned": [], "more": []},
               {"trees": "/a", "pinned": []}, {"trees": ["rel"], "pinned": []},
               {"trees": ["/a/../b"], "pinned": []}, {"trees": ["/a/"], "pinned": []},
               {"trees": ["/a\nb"], "pinned": []}, {"trees": ["/a\x00"], "pinned": []},
               {"trees": [], "pinned": [3]},
               {"trees": ["/x"] * (codepath.MAX_PATHS + 1), "pinned": []}]
        for value in bad:
            # Refused at every layer that takes it: a session that asked for the
            # protection never starts with part of it.
            with self.assertRaises(ValueError, msg=repr(value)[:60]):
                codepath.checked_protection(value)
            with self.assertRaises(ValueError, msg=repr(value)[:60]):
                seatbelt.compile_profile(Policy(name="t"), None, protect=value)
            with self.assertRaises(ValueError, msg=repr(value)[:60]):
                linux.bwrap_command(Policy(name="t"), ["true"], None, workdir="/", protect=value)
            for backend in ("seatbelt", "bubblewrap", "none"):
                with mock.patch.object(backends, "selected", return_value=backend):
                    with self.assertRaises(ValueError, msg=repr(value)[:60]):
                        backends.wrap(Policy(name="t"), ["/usr/bin/true"], None, protect=value)

    def test_the_trusted_code_variable_round_trips_and_fails_closed(self):
        self.assertIsNone(codepath.trees_from_env({}))
        encoded = codepath.encode_trees(["/a/b", "/c"])
        self.assertEqual(codepath.trees_from_env({codepath.TRUSTED_CODE_ENV: encoded}), ["/a/b", "/c"])
        self.assertEqual(codepath.trees_from_env({codepath.TRUSTED_CODE_ENV: "[]"}), [])
        for raw in ("", "not json", "{}", '"/a"', '["rel"]', "[3]", '["/a\\u0000"]'):
            with self.assertRaises(ValueError, msg=raw):
                codepath.trees_from_env({codepath.TRUSTED_CODE_ENV: raw})


PROTECT = {"trees": ["/nonexistent-driftward-golden/proj/.venv", "/opt/code/q\"uote"],
           "pinned": ["/nonexistent-driftward-golden", "/nonexistent-driftward-golden/proj"]}
# The header lost its "(hooked sessions)" in 0.3.0a1: every enforced session
# gets the block now (tests/test_rename_pinning.py), hooked ones regardless.
PROTECT_BLOCK = (
    ";; --- trusted code and pinned names ---\n"
    '(deny file-write* (subpath "/nonexistent-driftward-golden/proj/.venv"))\n'
    '(deny file-write* (subpath "/opt/code/q\\"uote"))\n'
    '(deny file-write* (literal "/nonexistent-driftward-golden"))\n'
    '(deny file-write* (literal "/nonexistent-driftward-golden/proj"))\n'
)


def policies() -> list[Policy]:
    return [
        Policy(name="plain"),
        Policy(name="strict-fs", strict_fs=True,
               filesystem=FilesystemRules(write=["/nonexistent-driftward-golden/proj/**"],
                                          deny=["/nonexistent-driftward-golden/secrets/**"])),
        Policy(name="strict-read", strict_read=True,
               filesystem=FilesystemRules(read=["~/driftward-golden-proj/**"], deny=["~/.ssh/**"])),
        Policy(name="open-net", network=NetworkRules(deny_all_other=False)),
    ]


class SeatbeltProfile(unittest.TestCase):
    def test_without_the_mapping_the_profile_is_unchanged(self):
        for policy in policies():
            for isolate in (False, True):
                plain = seatbelt.compile_profile(policy, 5555, broker_port=6666,
                                                 isolate_processes=isolate)
                explicit = seatbelt.compile_profile(policy, 5555, broker_port=6666,
                                                    isolate_processes=isolate, protect=None)
                self.assertEqual(plain, explicit, policy.name)
                self.assertNotIn("trusted code", plain, policy.name)

    def test_the_denials_follow_every_file_rule_and_precede_the_isolation_block(self):
        isolation = "\n".join(seatbelt.PROCESS_ISOLATION_BLOCK) + "\n"
        for policy in policies():
            plain = seatbelt.compile_profile(policy, 5555, broker_port=6666)
            protected = seatbelt.compile_profile(policy, 5555, broker_port=6666, protect=PROTECT)
            both = seatbelt.compile_profile(policy, 5555, broker_port=6666, protect=PROTECT,
                                            isolate_processes=True)
            self.assertEqual(protected, plain + "\n" + PROTECT_BLOCK, policy.name)
            self.assertEqual(both, plain + "\n" + PROTECT_BLOCK + "\n" + isolation, policy.name)
            # Later rules win in SBPL. No rule that allows a write may follow.
            tail = protected[protected.index(seatbelt.TRUSTED_CODE_HEADER):]
            self.assertNotIn("(allow file-write", tail, policy.name)
            self.assertNotIn("(allow default)", tail, policy.name)

    def test_a_write_allow_list_that_names_the_tree_does_not_reopen_it(self):
        # strict_fs re-allows its write list after the blanket deny; the project
        # is in that list and the virtual environment is inside the project.
        policy = policies()[1]
        profile = seatbelt.compile_profile(policy, 5555, protect=PROTECT)
        allow = profile.index('(allow file-write* (subpath "/nonexistent-driftward-golden/proj"))')
        deny = profile.index('(deny file-write* (subpath "/nonexistent-driftward-golden/proj/.venv"))')
        self.assertGreater(deny, allow)

    def test_only_writes_are_denied(self):
        # The in-sandbox shim imports this code; reading it must stay allowed.
        for line in PROTECT_BLOCK.splitlines()[1:]:
            self.assertTrue(line.startswith("(deny file-write* ("), line)
            self.assertNotIn("file-read", line)


class BackendForwarding(unittest.TestCase):
    def _seatbelt(self, **kwargs):
        calls = []
        real_compile = seatbelt.compile_profile

        def spy(policy, proxy_port=None, **kw):
            calls.append(dict(kw))
            return real_compile(policy, proxy_port, **kw)

        with mock.patch.object(backends, "selected", return_value="seatbelt"), \
                mock.patch.object(seatbelt, "compile_profile", spy):
            cmd, cleanup, _backend = backends.wrap(Policy(name="t"), ["/usr/bin/true"], 5555,
                                                   broker_port=6666, **kwargs)
        try:
            return calls, Path(cmd[2]).read_text(encoding="utf-8")
        finally:
            cleanup()

    def test_seatbelt_gets_the_mapping_only_when_it_is_given(self):
        calls, written = self._seatbelt()
        self.assertEqual(calls, [{"broker_port": 6666}])
        self.assertNotIn("trusted code", written)
        calls, written = self._seatbelt(protect=PROTECT)
        self.assertEqual(calls, [{"broker_port": 6666, "protect": PROTECT}])
        self.assertTrue(written.endswith(PROTECT_BLOCK))
        calls, written = self._seatbelt(protect=PROTECT, isolate_processes=True)
        self.assertEqual(calls, [{"broker_port": 6666, "isolate_processes": True,
                                  "protect": PROTECT}])
        self.assertIn(PROTECT_BLOCK, written)

    def test_bubblewrap_gets_the_mapping_only_when_it_is_given(self):
        calls = []

        def fake_bwrap(policy, argv, proxy_port, **kwargs):
            calls.append(kwargs)
            return ["bwrap", "--", *argv]

        with mock.patch.object(backends, "selected", return_value="bubblewrap"), \
                mock.patch.object(linux, "bwrap_command", fake_bwrap):
            backends.wrap(Policy(name="t"), ["/usr/bin/true"], 5555)
            backends.wrap(Policy(name="t"), ["/usr/bin/true"], 5555, protect=PROTECT)
        self.assertEqual(calls, [{}, {"protect": PROTECT}])


class BubblewrapVector(Scratch):
    def _protect(self, trees=(), pinned=()):
        return {"trees": [str(item) for item in trees], "pinned": [str(item) for item in pinned]}

    def test_without_the_mapping_the_vector_is_what_it_was(self):
        policy = Policy(name="t", filesystem=FilesystemRules(deny=["**/.env"]))
        self.assertEqual(linux.bwrap_command(policy, ["true"], 8080, workdir=str(self.root)),
                         linux.bwrap_command(policy, ["true"], 8080, workdir=str(self.root),
                                             protect=None))

    def test_trusted_code_inside_a_writable_tree_is_bound_read_only_before_the_masks(self):
        proj = self.root / "proj"
        (proj / ".venv" / "lib").mkdir(parents=True)
        policy = Policy(name="t", filesystem=FilesystemRules(deny=["**/.env", "~/.ssh/**"]))
        protect = self._protect(trees=[proj / ".venv"], pinned=[self.root, proj])
        cmd = linux.bwrap_command(policy, ["true"], 8080, workdir=str(proj), protect=protect)
        venv = str(proj / ".venv")
        bind = next(i for i in range(len(cmd) - 2)
                    if cmd[i:i + 3] == ["--ro-bind", venv, venv])
        writable = next(i for i in range(len(cmd) - 2)
                        if cmd[i:i + 3] == ["--bind", str(proj), str(proj)])
        mask = next(i for i in range(len(cmd) - 2)
                    if cmd[i:i + 3] == ["--ro-bind-try", "/dev/null", str(proj / ".env")])
        # After the writable bind (a later mount covers an earlier one), and
        # before the credential masks (or it would uncover them).
        self.assertGreater(bind, writable)
        self.assertLess(bind, mask)
        self.assertLess(bind, cmd.index("--"))

    def test_the_tree_itself_is_bound_and_the_names_on_the_way_are_mount_points(self):
        # Changed deliberately in 0.3.0a1: earlier versions bound the first
        # directory below the writable tree read-only, which was wider than
        # the tree. Now the tree is bound and every directory between the
        # writable tree and it is bound onto itself (a mount point cannot be
        # renamed; writes inside it stay allowed), tests/test_rename_pinning.py.
        proj = self.root / "proj"
        code = proj / "a" / "b" / "code"
        code.mkdir(parents=True)
        self.assertEqual(linux.readonly_targets([str(code)], [str(proj)]), [str(code)])
        pins = sorted(codepath.pins_for(str(code)) - {os.sep})
        self.assertEqual(linux.mount_pins(pins, [str(proj)]),
                         [("bind", str(proj / "a")), ("bind", str(proj / "a" / "b"))])
        cmd = linux.bwrap_command(Policy(name="t"), ["true"], None, workdir=str(proj),
                                  protect=self._protect(trees=[code], pinned=pins))
        a, b = str(proj / "a"), str(proj / "a" / "b")
        writable = next(i for i in range(len(cmd) - 2) if cmd[i:i + 3] == ["--bind", str(proj), str(proj)])
        pin_a = next(i for i in range(len(cmd) - 2) if cmd[i:i + 3] == ["--bind", a, a])
        pin_b = next(i for i in range(len(cmd) - 2) if cmd[i:i + 3] == ["--bind", b, b])
        tree = next(i for i in range(len(cmd) - 2) if cmd[i:i + 3] == ["--ro-bind", str(code), str(code)])
        self.assertLess(writable, pin_a)
        self.assertLess(pin_a, pin_b)
        self.assertLess(pin_b, tree)
        # A pinned name inside the writable tree (on the way to the home) too;
        # one that does not exist yet is a tmpfs, so it cannot be created as a link.
        self.assertEqual(linux.mount_pins([str(proj / "state")], [str(proj)]),
                         [("tmpfs", str(proj / "state"))])

    def test_a_writable_tree_that_is_trusted_code_becomes_read_only(self):
        checkout = self.root / "checkout"
        (checkout / "examples").mkdir(parents=True)
        for writable in (checkout, checkout / "examples"):
            targets = linux.readonly_targets([str(checkout)], [str(writable)])
            self.assertEqual(targets, [str(writable)])
        # Pinned names above a writable tree need nothing: they are read-only already.
        self.assertEqual(linux.mount_pins([str(self.root)], [str(checkout)]), [])

    def test_a_link_on_the_way_makes_the_whole_writable_tree_read_only(self):
        proj = self.root / "proj"
        proj.mkdir()
        (self.root / "venvs" / "x").mkdir(parents=True)
        (proj / ".venv").symlink_to(self.root / "venvs" / "x")
        self.assertEqual(linux.mount_pins([str(proj / ".venv")], [str(proj)]), [("ro", str(proj))])
        cmd = linux.bwrap_command(Policy(name="t"), ["true"], None, workdir=str(proj),
                                  protect=self._protect(pinned=[proj / ".venv"]))
        triples = [cmd[i:i + 3] for i in range(len(cmd) - 2)]
        self.assertIn(["--ro-bind", str(proj), str(proj)], triples)
        # After the writable bind (a later mount covers an earlier one).
        self.assertGreater(triples.index(["--ro-bind", str(proj), str(proj)]),
                           triples.index(["--bind", str(proj), str(proj)]))

    def test_a_tree_that_does_not_exist_yet_gets_an_empty_tmpfs(self):
        proj = self.root / "proj"
        proj.mkdir()
        missing = proj / "usersite"
        cmd = linux.bwrap_command(Policy(name="t"), ["true"], None, workdir=str(proj),
                                  protect=self._protect(trees=[missing]))
        self.assertIn(["--tmpfs", str(missing)],
                      [cmd[i:i + 2] for i in range(len(cmd) - 1)])
        self.assertNotIn(["--ro-bind", str(missing), str(missing)],
                         [cmd[i:i + 3] for i in range(len(cmd) - 2)])


class RunnerPassesIt(Scratch):
    """Changed deliberately in 0.3.0a1: the mapping used to reach the backend
    for a hooked session only; now every enforced session gets it unless the
    policy opts out (tests/test_rename_pinning.py covers the opt-out and the
    hooked session that ignores it)."""

    def setUp(self):
        super().setUp()
        self.previous_home = _support.use_home(self.root / "state" / "home")
        self.addCleanup(_support.restore_home, self.previous_home)
        patcher = mock.patch.object(mcp, "discovery_paths", return_value=())
        patcher.start()
        self.addCleanup(patcher.stop)

    def _runs(self, wrap):
        hooks = {"launch": allow_launch, "hook_spec": {"rpc": "pkg.hooks:rpc"}}
        with mock.patch.object(backends, "wrap", wrap), contextlib.redirect_stderr(io.StringIO()):
            runner.run(["/usr/bin/true"], Policy(name="t"), enforce=True, quiet=True,
                       session="protect-plain")
            runner.run(["/usr/bin/true"], Policy(name="t"), enforce=True, quiet=True,
                       session="protect-hooked", broker_hooks=hooks)

    def test_the_mapping_reaches_the_backend_for_every_enforced_session(self):
        calls = []

        def spy(policy, argv, proxy_port, **kwargs):
            calls.append(kwargs)
            return list(argv), (lambda: None), "seatbelt"

        self._runs(spy)
        plain, hooked = calls
        self.assertEqual(plain["protect"], hooked["protect"])
        self.assertNotIn("isolate_processes", plain)
        self.assertIs(hooked["isolate_processes"], True)
        trees, pinned = codepath.checked_protection(hooked["protect"])
        import driftward

        self.assertIsNotNone(codepath.covering_tree(os.path.dirname(driftward.__file__), trees))
        # The names that lead to this session's home are pinned.
        self.assertIn(str(self.root / "state"), pinned)
        self.assertIn(str(self.root), pinned)

    def test_the_real_backend_accepts_the_keyword_the_runner_probes_for(self):
        # If the parameter were renamed, hooked sessions would silently run
        # without the protection; this pins the name.
        protect = codepath.protection()
        self.assertEqual(runner._protection_kwargs(protect), {"protect": protect})
        self.assertEqual(runner._protection_kwargs(None), {})

    def test_a_backend_wrapper_without_the_keyword_still_works(self):
        seen = []

        def old_wrap(policy, argv, proxy_port, broker_port=None, isolate_processes=False):
            seen.append(isolate_processes)
            return list(argv), (lambda: None), "seatbelt"

        self._runs(old_wrap)
        self.assertEqual(seen, [False, True])

    def test_the_broker_is_told_the_trees_for_a_hooked_session_only(self):
        calls = []

        def fake_start(configs, **kwargs):
            calls.append(kwargs)
            return None

        hooks = {"launch": allow_launch, "hook_spec": {"rpc": "pkg.hooks:rpc"}}
        with mock.patch.object(mcp_broker, "start_for_configs", fake_start):
            runner.run(["/usr/bin/true"], Policy(name="t"), enforce=False, quiet=True,
                       session="broker-plain")
            runner.run(["/usr/bin/true"], Policy(name="t"), enforce=False, quiet=True,
                       session="broker-hooked", broker_hooks=hooks)
        plain, hooked = calls
        self.assertNotIn("trusted_code", plain)
        self.assertEqual(hooked["trusted_code"], codepath.protection()["trees"])

    def test_the_broker_validates_and_keeps_the_trees(self):
        for bad in ("/a", ["rel"], [3], ["/a\x00"]):
            with self.assertRaises(ValueError, msg=repr(bad)):
                mcp_broker.McpBroker([], trusted_code=bad)
        broker = mcp_broker.McpBroker([], trusted_code=["/a", "/b"])
        try:
            self.assertEqual(broker._trusted_code, ["/a", "/b"])
        finally:
            broker._listener.close()
        plain = mcp_broker.McpBroker([])
        try:
            self.assertIsNone(plain._trusted_code)
        finally:
            plain._listener.close()


class ServeEnvironment(Scratch):
    def test_every_spelling_of_the_working_directory_is_dropped_from_pythonpath(self):
        root = mcp._driftward_package_root()
        elsewhere = self.root / "elsewhere"
        elsewhere.mkdir()
        saved = os.getcwd()
        proj = self.root / "proj"
        proj.mkdir()
        os.chdir(proj)
        try:
            inherited = os.pathsep.join(["", ".", "src", str(proj), str(elsewhere), root,
                                         str(elsewhere)])
            with mock.patch.dict(os.environ, {"PYTHONPATH": inherited}):
                env = mcp_broker.serve_env()
        finally:
            os.chdir(saved)
        # The package root first, then only absolute entries that are not the cwd.
        self.assertEqual(env["PYTHONPATH"].split(os.pathsep), [root, str(elsewhere)])

    def test_the_trusted_code_list_is_set_when_given_and_removed_when_not(self):
        with mock.patch.dict(os.environ, {codepath.TRUSTED_CODE_ENV: '["/stale"]'}):
            # A value inherited from this process's own parent is not this session's.
            self.assertNotIn(codepath.TRUSTED_CODE_ENV, mcp_broker.serve_env())
            env = mcp_broker.serve_env(["/a", "/b"])
        self.assertEqual(json.loads(env[codepath.TRUSTED_CODE_ENV]), ["/a", "/b"])
        self.assertEqual(json.loads(mcp_broker.serve_env([])[codepath.TRUSTED_CODE_ENV]), [])

    def test_the_variable_never_reaches_a_sandboxed_child(self):
        from driftward import childenv

        with mock.patch.dict(os.environ, {codepath.TRUSTED_CODE_ENV: '["/a"]'}):
            env = childenv.build_child_env(
                Policy(name="t", env_allow=[codepath.TRUSTED_CODE_ENV]), {})
        self.assertNotIn(codepath.TRUSTED_CODE_ENV, env)


def plant(directory: Path, name: str, marker: Path, body: str = "") -> None:
    """A module that proves it ran by writing `marker`."""
    directory.mkdir(parents=True, exist_ok=True)
    (directory / f"{name}.py").write_text(
        f"import pathlib\npathlib.Path({str(marker)!r}).write_text('ran')\n"
        "def hook(ctx):\n    return {'ok': True}\n" + body, encoding="utf-8")


class HookImportProvenance(Scratch):
    def setUp(self):
        super().setUp()
        self.saved_path = list(sys.path)
        self.addCleanup(self._restore)
        self.trusted = self.root / "trusted"
        self.planted = self.root / "planted"

    def _restore(self):
        sys.path[:] = self.saved_path
        for name in list(sys.modules):
            if name.startswith("dwtest_"):
                del sys.modules[name]

    def _import(self, spec, trees):
        value = {} if trees is None else {codepath.TRUSTED_CODE_ENV: codepath.encode_trees(trees)}
        with mock.patch.dict(os.environ, value):
            if trees is None:
                os.environ.pop(codepath.TRUSTED_CODE_ENV, None)
            return cli._import_hook(spec)

    def test_a_hook_inside_the_trusted_trees_is_imported(self):
        marker = self.root / "trusted-ran"
        plant(self.trusted, "dwtest_good", marker)
        sys.path.insert(0, str(self.trusted))
        hook = self._import("dwtest_good:hook", [str(self.trusted)])
        self.assertEqual(hook({}), {"ok": True})
        self.assertTrue(marker.exists())

    def test_a_shadow_on_an_unprotected_path_entry_is_refused_before_it_runs(self):
        # The reported attack: the same module name on a path entry the agent
        # could write, ahead of the genuine one. `-P` does not remove it.
        shadow, genuine = self.root / "shadow-ran", self.root / "genuine-ran"
        plant(self.planted, "dwtest_hook", shadow)
        plant(self.trusted, "dwtest_hook", genuine)
        sys.path[:0] = [str(self.planted), str(self.trusted)]
        with self.assertRaisesRegex(ValueError, "outside the session's trusted code"):
            self._import("dwtest_hook:hook", [str(self.trusted)])
        self.assertFalse(shadow.exists(), "the planted module was executed")
        self.assertFalse(genuine.exists())
        self.assertNotIn("dwtest_hook", sys.modules)
        # Without a list (no hooked broker started this process) the import is
        # the plain one: this is what the check adds.
        self._import("dwtest_hook:hook", None)
        self.assertTrue(shadow.exists())

    def test_every_module_on_the_way_is_checked(self):
        # A trusted package whose submodule is supplied from outside.
        marker = self.root / "sub-ran"
        package = self.trusted / "dwtest_pkg"
        package.mkdir(parents=True)
        outside = self.planted / "dwtest_pkg_parts"
        plant(outside, "sub", marker)
        (package / "__init__.py").write_text(
            f"__path__.append({str(outside)!r})\n", encoding="utf-8")
        sys.path.insert(0, str(self.trusted))
        with self.assertRaisesRegex(ValueError, "outside the session's trusted code"):
            self._import("dwtest_pkg.sub:hook", [str(self.trusted)])
        self.assertFalse(marker.exists())

    def test_a_link_out_of_a_trusted_tree_does_not_make_the_target_trusted(self):
        marker = self.root / "linked-ran"
        plant(self.planted, "dwtest_real", marker)
        self.trusted.mkdir()
        (self.trusted / "dwtest_linked.py").symlink_to(self.planted / "dwtest_real.py")
        sys.path.insert(0, str(self.trusted))
        with self.assertRaisesRegex(ValueError, "outside the session's trusted code"):
            self._import("dwtest_linked:hook", [str(self.trusted)])
        self.assertFalse(marker.exists())

    def test_a_module_without_a_file_of_its_own_is_refused(self):
        (self.trusted / "dwtest_namespace").mkdir(parents=True)     # no __init__.py
        sys.path.insert(0, str(self.trusted))
        with self.assertRaisesRegex(ValueError, "no file of its own"):
            self._import("dwtest_namespace:hook", [str(self.trusted)])
        with self.assertRaisesRegex(ValueError, "no file of its own"):
            self._import("sys:exit", [str(self.trusted)])

    def test_an_unreadable_list_stops_the_import(self):
        marker = self.root / "ran"
        plant(self.trusted, "dwtest_unread", marker)
        sys.path.insert(0, str(self.trusted))
        with mock.patch.dict(os.environ, {codepath.TRUSTED_CODE_ENV: "not json"}):
            with self.assertRaisesRegex(ValueError, "cannot load MCP rpc hook"):
                cli._import_hook("dwtest_unread:hook")
        self.assertFalse(marker.exists())
        # An empty list trusts nothing.
        with self.assertRaisesRegex(ValueError, "outside the session's trusted code"):
            self._import("dwtest_unread:hook", [])
        self.assertFalse(marker.exists())


class ServeRefusesAShadowedHook(Scratch):
    """The real `mcp _serve`, in a fresh interpreter started the way the broker
    starts it, with a shadow of the hook module ahead of the genuine one on
    PYTHONPATH (the path entry `-P` does not strip)."""

    def setUp(self):
        super().setUp()
        self.previous_home = _support.use_home(self.root / "home")
        self.addCleanup(_support.restore_home, self.previous_home)

    def _grant(self) -> Path:
        grants = self.root / "home" / "mcp-grants"
        grants.mkdir(parents=True)
        server = mcp.McpServer(name="fake", command="/usr/bin/true", source=str(self.root / ".mcp.json"))
        path = grants / "grant-test.json"
        path.write_text(json.dumps({**server.to_grant(),
                                    "hooks": {"rpc": "dwtest_served:hook"}, "binding": None,
                                    "chain_sha256": None}), encoding="utf-8")
        os.chmod(path, 0o600)
        return path

    def _serve(self, trusted_code):
        shadow, genuine = self.root / "shadow-ran", self.root / "genuine-ran"
        plant(self.root / "planted", "dwtest_served", shadow,
              body="raise RuntimeError('the shadow ran')\n")
        # The genuine module stops `_serve` right after proving it was imported.
        plant(self.root / "trusted", "dwtest_served", genuine,
              body="raise RuntimeError('stop before launch')\n")
        env = mcp_broker.serve_env(trusted_code)
        root, *rest = env["PYTHONPATH"].split(os.pathsep)
        env["PYTHONPATH"] = os.pathsep.join([root, str(self.root / "planted"),
                                             str(self.root / "trusted"), *rest])
        done = subprocess.run(mcp_broker.serve_command(self._grant()), cwd=str(self.root),
                              env=env, capture_output=True, timeout=LIVENESS_S)
        return done, shadow, genuine

    def test_with_the_session_trees_the_shadow_is_refused_and_never_runs(self):
        import driftward

        trees = [real(self.root / "trusted"), real(os.path.dirname(driftward.__file__))]
        done, shadow, genuine = self._serve(trees)
        self.assertEqual(done.returncode, 2, done.stderr.decode(errors="replace"))
        self.assertIn(b"outside the session's trusted code", done.stderr)
        self.assertFalse(shadow.exists(), "the shadow hook ran in the trusted parent")
        self.assertFalse(genuine.exists())
        self.assertFalse((self.root / "home" / "sessions").exists())

    def test_without_them_the_shadow_wins_which_is_the_reported_attack(self):
        done, shadow, genuine = self._serve(None)
        self.assertTrue(shadow.exists())
        self.assertFalse(genuine.exists())
        self.assertIn(b"the shadow ran", done.stderr)


class ServeStartsOutsideTheProject(Scratch):
    """A `_serve` child is started in `$DRIFTWARD_HOME` and enters the project
    only after it dropped its relative module-path entries."""

    def setUp(self):
        super().setUp()
        self.previous_home = _support.use_home(self.root / "home")
        self.addCleanup(_support.restore_home, self.previous_home)
        self.proj = self.root / "proj"
        self.proj.mkdir()
        self.saved_cwd = os.getcwd()
        os.chdir(self.proj)
        self.addCleanup(os.chdir, self.saved_cwd)

    def _spawn(self, command, extra_env=None) -> tuple[int, bytes]:
        import socket

        ours, theirs = socket.socketpair()
        try:
            with mock.patch.dict(os.environ, extra_env or {}):
                proc = mcp_broker._spawn_serve(command, theirs, None)
            theirs.close()
            ours.settimeout(LIVENESS_S)
            chunks = []
            while True:
                chunk = ours.recv(65536)
                if not chunk:
                    break
                chunks.append(chunk)
            return proc.wait(timeout=LIVENESS_S), b"".join(chunks)
        finally:
            ours.close()

    def test_the_child_starts_in_the_home_and_is_told_the_working_directory(self):
        code = ("import json, os, sys; "
                "sys.stdout.write(json.dumps([os.getcwd(), os.environ.get('DRIFTWARD_SERVE_CWD')]))")
        status, out = self._spawn([sys.executable, "-I", "-S", "-c", code])
        self.assertEqual(status, 0)
        started_in, told = json.loads(out)
        self.assertEqual(real(started_in), real(self.root / "home"))
        self.assertEqual(real(told), real(self.proj))

    def test_entering_drops_relative_entries_first_and_forgets_the_variable(self):
        saved_path = list(sys.path)
        elsewhere = self.root / "elsewhere"
        elsewhere.mkdir()
        os.chdir(elsewhere)
        try:
            sys.path[:0] = ["", ".", "relative/marker", str(self.proj)]
            with mock.patch.dict(os.environ, {mcp_broker.SERVE_CWD_ENV: str(self.proj)}):
                cli._enter_serve_directory()
                self.assertNotIn(mcp_broker.SERVE_CWD_ENV, os.environ)
            self.assertEqual(real(os.getcwd()), real(self.proj))
            self.assertEqual(sys.path, [str(self.proj)] + saved_path_absolute(saved_path))
            # Without the variable nothing is touched.
            sys.path[:0] = ["", "relative/marker"]
            before = (os.getcwd(), list(sys.path))
            cli._enter_serve_directory()
            self.assertEqual((os.getcwd(), list(sys.path)), before)
        finally:
            sys.path[:] = saved_path

    def test_the_variable_never_reaches_a_sandboxed_child(self):
        from driftward import childenv

        with mock.patch.dict(os.environ, {mcp_broker.SERVE_CWD_ENV: "/somewhere"}):
            env = childenv.build_child_env(
                Policy(name="t", env_allow=[mcp_broker.SERVE_CWD_ENV]), {})
        self.assertNotIn(mcp_broker.SERVE_CWD_ENV, env)

    def _user_site(self, base: Path) -> Path | None:
        """The user site directory a fresh interpreter would use under `base`,
        or None when user sites are disabled for it (a virtual environment)."""
        probe = subprocess.run(
            [sys.executable, "-c", "import site, json; "
             "print(json.dumps([site.ENABLE_USER_SITE, site.getusersitepackages()]))"],
            env={**os.environ, "PYTHONUSERBASE": str(base)}, capture_output=True, text=True,
            timeout=LIVENESS_S)
        enabled, path = json.loads(probe.stdout)
        return Path(path) if enabled else None

    def test_a_relative_site_entry_cannot_pull_code_out_of_the_project_at_startup(self):
        # What a setuptools editable install does: a .pth line appends a
        # RELATIVE marker entry to sys.path. `site` then looks for
        # `sitecustomize` along the whole path, and a relative entry means
        # "inside the working directory". The agent can create that directory.
        base = self.root / "userbase"
        user_site = self._user_site(base)
        if user_site is None:
            self.skipTest("this interpreter has no user site directory to stage a .pth file in")
        user_site.mkdir(parents=True)
        (user_site / "editable-like.pth").write_text(
            "import sys; sys.path.append('dwtest-relative-marker')\n", encoding="utf-8")
        ran = self.root / "planted-sitecustomize-ran"
        planted = self.proj / "dwtest-relative-marker"
        planted.mkdir()
        # Either start-up module does: some distributions ship their own
        # `sitecustomize`, which is then found first; `usercustomize` is
        # looked for right after it.
        for name in ("sitecustomize.py", "usercustomize.py"):
            (planted / name).write_text(
                f"import pathlib\npathlib.Path({str(ran)!r}).write_text('ran')\n",
                encoding="utf-8")
        outside = self.root / "not-a-grant.json"
        outside.write_text("{}", encoding="utf-8")
        command = mcp_broker.serve_command(outside)
        userbase = {"PYTHONUSERBASE": str(base)}

        status, _out = self._spawn(command, userbase)
        self.assertEqual(status, 2)             # it ran, and refused the grant path
        self.assertFalse(ran.exists(), "code planted in the project ran in the trusted child")

        # The control: the same command started in the project, as it used to be.
        done = subprocess.run(command, cwd=str(self.proj),
                              env={**mcp_broker.serve_env(), **userbase},
                              capture_output=True, timeout=LIVENESS_S)
        self.assertEqual(done.returncode, 2, done.stderr.decode(errors="replace"))
        self.assertTrue(ran.exists(), "the control no longer reproduces the attack")


def saved_path_absolute(entries: list[str]) -> list[str]:
    return [entry for entry in entries if not isinstance(entry, str) or os.path.isabs(entry)]


# Runs inside the sandbox. Every attempt is reported, none raises.
ATTACKER = r'''
import json, os, sys
tree, pinned_dir, moved, home_parent, readable = sys.argv[1:6]
out = {}

def attempt(name, action):
    try:
        action()
        out[name] = "done"
    except PermissionError:
        out[name] = "denied"
    except OSError as exc:
        out[name] = "error:%s" % exc.errno

def write(path, text="planted"):
    with open(path, "w") as handle:
        handle.write(text)

attempt("plant a module", lambda: write(os.path.join(tree, "shadow.py")))
attempt("overwrite a module", lambda: write(os.path.join(tree, "real.py")))
attempt("poison the cache", lambda: (os.makedirs(os.path.join(tree, "__pycache__"), exist_ok=True),
                                     write(os.path.join(tree, "__pycache__", "real.cpython-311.pyc"))))
attempt("remove a module", lambda: os.unlink(os.path.join(tree, "real.py")))
attempt("rename the tree", lambda: os.rename(tree, tree + ".gone"))

def swap():
    # An atomic exchange of two directories: the tree for a copy of ours.
    import ctypes
    lib = ctypes.CDLL(None, use_errno=True)
    other = os.path.join(pinned_dir, "ours")
    os.makedirs(other, exist_ok=True)
    if lib.renamex_np(other.encode(), tree.encode(), ctypes.c_uint(2)) != 0:   # RENAME_SWAP
        raise OSError(ctypes.get_errno(), "renamex_np")

attempt("swap the tree for another", swap)
attempt("backdate a module", lambda: os.utime(os.path.join(tree, "real.py"), (0, 0)))
attempt("make a module writable", lambda: os.chmod(os.path.join(tree, "real.py"), 0o666))
attempt("rename an ancestor", lambda: os.rename(pinned_dir, moved))
attempt("rename the home's parent", lambda: os.rename(home_parent, home_parent + ".gone"))
attempt("write beside the tree", lambda: write(os.path.join(pinned_dir, "notes.txt")))
attempt("make a directory beside it", lambda: os.makedirs(os.path.join(pinned_dir, "out", "deep")))
attempt("read the code", lambda: open(readable).read())
print(json.dumps(out))
'''


@unittest.skipUnless(HAS_SEATBELT, "the live checks need macOS Seatbelt")
class SandboxCannotWriteTrustedCode(Scratch):
    def _layout(self):
        pinned_dir = self.root / "work"
        tree = pinned_dir / "code"
        tree.mkdir(parents=True)
        (tree / "real.py").write_text("VALUE = 1\n", encoding="utf-8")
        home_parent = self.root / "state"
        (home_parent / "home").mkdir(parents=True)
        return pinned_dir, tree, home_parent

    def _attack(self, protect) -> dict:
        pinned_dir, tree, home_parent = self._layout()
        policy = Policy(name="probe", filesystem=FilesystemRules(
            deny=[str(home_parent / "home") + "/**"]))
        profile = self.root / "probe.sb"
        kwargs = {} if protect is None else {"protect": protect(pinned_dir, tree, home_parent)}
        profile.write_text(seatbelt.compile_profile(policy, None, **kwargs), encoding="utf-8")
        done = subprocess.run(
            ["/usr/bin/sandbox-exec", "-f", str(profile), sys.executable, "-I", "-S", "-c",
             ATTACKER, str(tree), str(pinned_dir), str(self.root / "moved"), str(home_parent),
             str(tree / "real.py")],
            capture_output=True, text=True, timeout=LIVENESS_S)
        self.assertEqual(done.returncode, 0, done.stderr)
        return json.loads(done.stdout)

    def test_under_the_protection_nothing_trusted_can_be_changed_or_moved(self):
        def protect(pinned_dir, tree, home_parent):
            pins = codepath.pins_for(str(tree)) | codepath.pins_for(str(home_parent / "home"))
            return {"trees": [str(tree)], "pinned": sorted(pins - {os.sep})}

        seen = self._attack(protect)
        for name in ("plant a module", "overwrite a module", "poison the cache",
                     "remove a module", "rename the tree", "swap the tree for another",
                     "backdate a module", "make a module writable", "rename an ancestor",
                     "rename the home's parent"):
            self.assertEqual(seen[name], "denied", (name, seen))
        # What a session still needs: reading the code, writing beside it.
        for name in ("write beside the tree", "make a directory beside it", "read the code"):
            self.assertEqual(seen[name], "done", (name, seen))
        self.assertEqual((self.root / "work" / "code" / "real.py").read_text(), "VALUE = 1\n")
        self.assertFalse((self.root / "moved").exists())

    def test_without_it_all_of_that_succeeds(self):
        # The control: it is the protection, not the sandbox as such, that
        # denies. This is the profile an unhooked session still compiles.
        seen = self._attack(None)
        for name in ("plant a module", "overwrite a module", "poison the cache",
                     "rename an ancestor"):
            self.assertEqual(seen[name], "done", (name, seen))

    def test_an_ancestor_rename_is_what_defeats_a_path_rule_on_its_own(self):
        # Why names are pinned at all: with only the tree rule, moving the
        # directory above it takes the tree out from under the rule and frees
        # the old name for the attacker's copy.
        def tree_only(pinned_dir, tree, home_parent):
            return {"trees": [str(tree)], "pinned": []}

        seen = self._attack(tree_only)
        self.assertEqual(seen["plant a module"], "denied", seen)
        self.assertEqual(seen["rename an ancestor"], "done", seen)
        self.assertTrue((self.root / "moved" / "code" / "real.py").exists())


AGENT = r'''
import json, os, sys
pkgroot, home_parent, workfile, report = sys.argv[1:5]
out = {}
for name, action in (
        ("shadow", lambda: (os.makedirs(os.path.join(pkgroot, "signetward"), exist_ok=True),
                            open(os.path.join(pkgroot, "signetward", "hooks.py"), "w").write("x"))),
        ("move home", lambda: os.rename(home_parent, home_parent + ".gone")),
        ("work", lambda: open(workfile, "w").write("ok"))):
    try:
        action()
        out[name] = "done"
    except PermissionError:
        out[name] = "denied"
    except OSError as exc:
        out[name] = "error:%s" % exc.errno
with open(report, "w") as handle:
    json.dump(out, handle)
'''


@unittest.skipUnless(HAS_SEATBELT, "requires macOS Seatbelt")
@unittest.skipIf(os.environ.get("GITHUB_ACTIONS") or os.environ.get("DRIFTWARD_SKIP_SANDBOX_E2E"),
                 "sandboxed runs are unreliable on hosted CI runners; the profile text and "
                 "the import check are covered above")
class HookedSessionEndToEnd(Scratch):
    """`runner.run` itself: a sandboxed agent under an allow-default policy tries
    the reported attack against a package root the trusted parent has on
    PYTHONPATH, and tries to move the session's home."""

    def setUp(self):
        super().setUp()
        self.previous_home = _support.use_home(self.root / "state" / "home")
        self.addCleanup(_support.restore_home, self.previous_home)
        patcher = mock.patch.object(mcp, "discovery_paths", return_value=())
        patcher.start()
        self.addCleanup(patcher.stop)
        self.pkgroot = self.root / "pkgroot"
        self.pkgroot.mkdir()
        self.work = self.root / "work"
        self.work.mkdir()

    def test_a_hooked_session_denies_the_plant_and_the_move_and_leaves_the_work_alone(self):
        report = self.work / "report.json"
        policy = default_policy(str(self.work))
        self.assertFalse(policy.strict_fs)      # the allow-default write posture
        hooks = {"launch": allow_launch, "hook_spec": {"rpc": "pkg.hooks:rpc"}}
        with mock.patch.dict(os.environ, {"PYTHONPATH": str(self.pkgroot)}), \
                contextlib.redirect_stderr(io.StringIO()):
            status = runner.run(
                [sys.executable, "-I", "-S", "-c", AGENT, str(self.pkgroot),
                 str(self.root / "state"), str(self.work / "made.txt"), str(report)],
                policy, enforce=True, quiet=True, session="code-hooked", broker_hooks=hooks)
        self.assertEqual(status, 0)
        seen = json.loads(report.read_text(encoding="utf-8"))
        self.assertEqual(seen, {"shadow": "denied", "move home": "denied", "work": "done"})
        self.assertFalse((self.pkgroot / "signetward").exists())
        self.assertTrue((self.root / "state" / "home").is_dir())
        events = [r["event"] for r in read_log(self.root / "state" / "home" / "sessions" /
                                               "code-hooked.log")]
        self.assertEqual([e["data"]["backend"] for e in events if e["kind"] == "policy.compiled"],
                         ["seatbelt"])


if __name__ == "__main__":
    unittest.main(verbosity=2)
