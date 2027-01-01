"""`python -m driftward` does not load code from the project it is started in.

CPython puts the working directory first on `sys.path` for `-m`. Started from
a project, the trusted parent then (a) resolved every lazy import of a
standard-library module (`json`, `socket`, ...) against the project first, so
a module planted there by the agent ran unsandboxed in the parent, and (b)
listed the project among the trees `codepath.protection()` write-denies, so
the agent could not write its own project (the usability trap the hardening
gate recorded). `driftward/__main__.py` now drops every spelling of the
working directory from the module path before anything else is imported,
mirroring `cli._enter_serve_directory` for a `_serve` child; `codepath` no
longer counts a `PYTHONPATH` entry that spells the working directory on its
own, because `serve_env` never hands that entry to a `_serve` child and the
parent's own `sys.path` is scanned anyway.

What is tested, in a fresh interpreter started with `-m` from a project that
holds a planted `json.py` (writes a marker and exits when imported):

- a cheap subcommand that imports `json` lazily (`policy show`) runs the
  standard-library module, the project is on no module-path entry when the
  parent exits, and `protection()` computed in that parent excludes the
  project (observed through a `sitecustomize` probe that reports at exit);
- a planted `driftward/` package is not imported by `python -P -m driftward`
  or by the console-script path, and `--version` still answers;
- the documented limit: a planted `driftward/` package IS what plain
  `python -m driftward` runs from that project, because `-m` imports the
  package before `__main__.py` gets control (docs/LIMITATIONS.md);
- in-process: `_drop_working_directory` removes `''`, `'.'`, relative
  entries and every real-path spelling of the cwd and nothing else; the
  codepath `PYTHONPATH` exclusion applies exactly to spellings of the cwd.
"""

from __future__ import annotations

import importlib
import json
import os
import shutil
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path
from unittest import mock

REPO = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(REPO))
sys.path.insert(0, str(Path(__file__).resolve().parent))
import _support  # noqa: E402,F401  (private suite home; shared liveness bound)

import driftward  # noqa: E402
from driftward import codepath  # noqa: E402

LIVENESS_S = _support.LIVENESS_S
STDLIB = os.path.dirname(os.path.realpath(os.__file__))

PROBE = '''\
import atexit, os, sys

def _dump():
    # Runs at exit, after the parent did everything it was going to do.
    import json
    from driftward import codepath
    report = {"sys_path": [entry for entry in sys.path if isinstance(entry, str)],
              "json_origin": getattr(json, "__file__", None),
              "trees": codepath.protection()["trees"],
              "cwd": os.path.realpath(os.getcwd())}
    with open(os.environ["DRIFTWARD_TEST_PROBE"], "w", encoding="utf-8") as fh:
        json.dump(report, fh)

atexit.register(_dump)
'''


def real(path) -> str:
    return os.path.realpath(str(path))


class PlantedProject(unittest.TestCase):
    """A scratch project with a planted `json.py`, a probe and a private home."""

    def setUp(self):
        self.root = Path(real(tempfile.mkdtemp(prefix="driftward-main-entry-")))
        self.addCleanup(shutil.rmtree, self.root, ignore_errors=True)
        self.proj = self.root / "proj"
        self.proj.mkdir()
        self.marker = self.root / "planted.marker"
        (self.proj / "json.py").write_text(
            "import pathlib\n"
            f"pathlib.Path({str(self.marker)!r}).write_text('json')\n"
            "raise SystemExit('planted json imported')\n", encoding="utf-8")
        self.probe_dir = self.root / "probe"
        self.probe_dir.mkdir()
        (self.probe_dir / "sitecustomize.py").write_text(PROBE, encoding="utf-8")
        self.probe_out = self.root / "probe.json"
        (self.root / "home").mkdir()

    def plant_driftward_package(self) -> None:
        package = self.proj / "driftward"
        package.mkdir()
        self.package_marker = self.root / "package.marker"
        (package / "__init__.py").write_text(
            "import pathlib\n"
            f"pathlib.Path({str(self.package_marker)!r}).write_text('driftward')\n", encoding="utf-8")
        (package / "__main__.py").write_text("raise SystemExit(99)\n", encoding="utf-8")

    def env(self) -> dict[str, str]:
        env = dict(os.environ)
        # The checkout under test, then the probe; never the project. The
        # safe-path switch would hide what plain `-m` does, so it is not
        # inherited from whoever runs the suite.
        env["PYTHONPATH"] = os.pathsep.join([codepath.package_root(), str(self.probe_dir)])
        env.pop("PYTHONSAFEPATH", None)
        env["DRIFTWARD_HOME"] = str(self.root / "home")
        env["DRIFTWARD_TEST_PROBE"] = str(self.probe_out)
        return env

    def run_driftward(self, *argv: str, flags: tuple[str, ...] = ()) -> subprocess.CompletedProcess:
        return subprocess.run([sys.executable, *flags, "-m", "driftward", *argv], cwd=str(self.proj),
                              env=self.env(), capture_output=True, timeout=LIVENESS_S)

    def report(self) -> dict:
        self.assertTrue(self.probe_out.exists(), "the probe did not report at exit")
        return json.loads(self.probe_out.read_text(encoding="utf-8"))


class ModuleEntryFromAProject(PlantedProject):
    def test_a_lazy_stdlib_import_resolves_to_the_standard_library_not_the_project(self):
        # `policy show` imports `json` inside the command, after `__main__` ran.
        done = self.run_driftward("policy", "show")
        self.assertEqual(done.returncode, 0, done.stderr.decode())
        self.assertFalse(self.marker.exists(), "the planted json.py was imported")
        self.assertNotIn(b"planted json imported", done.stderr)
        self.assertEqual(json.loads(done.stdout)["name"], "default")
        report = self.report()
        self.assertTrue(report["json_origin"].startswith(STDLIB + os.sep), report["json_origin"])
        self.assertFalse(codepath.is_inside(report["json_origin"], real(self.proj)))

    def test_the_project_is_on_no_module_path_entry_when_the_parent_runs(self):
        done = self.run_driftward("--version")
        self.assertEqual(done.returncode, 0, done.stderr.decode())
        self.assertEqual(done.stdout.decode().strip(), f"driftward {driftward.__version__}")
        report = self.report()
        self.assertEqual(report["cwd"], real(self.proj))
        for entry in report["sys_path"]:
            self.assertTrue(entry and os.path.isabs(entry), f"relative entry kept: {entry!r}")
            self.assertNotEqual(real(entry), real(self.proj), entry)
        # What the parent loads from is still there: the checkout and the probe.
        kept = [real(entry) for entry in report["sys_path"]]
        self.assertIn(real(codepath.package_root()), kept)
        self.assertIn(real(self.probe_dir), kept)

    def test_protection_computed_in_that_parent_excludes_the_project(self):
        done = self.run_driftward("--version")
        self.assertEqual(done.returncode, 0, done.stderr.decode())
        trees = self.report()["trees"]
        self.assertIsNone(codepath.covering_tree(str(self.proj), trees), trees)
        self.assertFalse(any(codepath.is_inside(tree, real(self.proj)) for tree in trees), trees)
        # The same parent still protects what it does load code from.
        self.assertIsNotNone(codepath.covering_tree(codepath.package_root(), trees))
        self.assertIsNotNone(codepath.covering_tree(str(self.probe_dir), trees))
        self.assertIsNotNone(codepath.covering_tree(sys.executable, trees))
        self.assertEqual(codepath.working_directory_notes(str(self.proj), trees), [])

    def test_a_pythonpath_spelling_of_the_project_is_dropped_with_it(self):
        # `PYTHONPATH=.` from the project: the interpreter puts the absolute
        # project on sys.path a second time; both spellings go, and codepath
        # does not resurrect the project from the variable.
        env = self.env()
        env["PYTHONPATH"] = os.pathsep.join([".", env["PYTHONPATH"], str(self.proj)])
        done = subprocess.run([sys.executable, "-m", "driftward", "policy", "show"], cwd=str(self.proj),
                              env=env, capture_output=True, timeout=LIVENESS_S)
        self.assertEqual(done.returncode, 0, done.stderr.decode())
        self.assertFalse(self.marker.exists(), "the planted json.py was imported")
        report = self.report()
        self.assertNotIn(real(self.proj), [real(entry) for entry in report["sys_path"]])
        self.assertIsNone(codepath.covering_tree(str(self.proj), report["trees"]), report["trees"])

    def test_a_planted_driftward_package_is_not_imported_by_the_recommended_entries(self):
        self.plant_driftward_package()
        expected = f"driftward {driftward.__version__}"
        # `python -P -m driftward`: the working directory is never on the path.
        done = self.run_driftward("--version", flags=("-P",))
        self.assertEqual(done.returncode, 0, done.stderr.decode())
        self.assertEqual(done.stdout.decode().strip(), expected)
        self.assertFalse(self.package_marker.exists(), "the planted package was imported under -P")
        self.assertFalse(self.marker.exists(), "the planted json.py was imported under -P")
        # The console-script path: sys.path[0] is the launcher's directory.
        launcher = self.root / "bin" / "driftward"
        launcher.parent.mkdir()
        launcher.write_text("import sys\nfrom driftward.cli import main\nsys.exit(main())\n",
                            encoding="utf-8")
        done = subprocess.run([sys.executable, str(launcher), "--version"], cwd=str(self.proj),
                              env=self.env(), capture_output=True, timeout=LIVENESS_S)
        self.assertEqual(done.returncode, 0, done.stderr.decode())
        self.assertEqual(done.stdout.decode().strip(), expected)
        self.assertFalse(self.package_marker.exists(), "the planted package was imported by the launcher")
        self.assertFalse(self.marker.exists(), "the planted json.py was imported by the launcher")

    def test_the_limit_plain_m_from_the_project_runs_a_planted_driftward_package(self):
        # `-m` imports the package through the unstripped path before
        # `driftward/__main__.py` runs, so nothing in Driftward can undo this;
        # docs/LIMITATIONS.md says so and recommends `-P` or the command.
        # The test pins the documented behaviour rather than a guarantee.
        self.plant_driftward_package()
        done = self.run_driftward("--version")
        self.assertEqual(done.returncode, 99, done.stderr.decode())
        self.assertEqual(self.package_marker.read_text(encoding="utf-8"), "driftward")
        self.assertNotIn(driftward.__version__.encode(), done.stdout)


class DropWorkingDirectory(unittest.TestCase):
    """The strip itself, in this process, with the module path put back after."""

    def setUp(self):
        self.root = Path(real(tempfile.mkdtemp(prefix="driftward-main-entry-")))
        self.addCleanup(shutil.rmtree, self.root, ignore_errors=True)
        self.proj = self.root / "proj"
        self.proj.mkdir()
        self.elsewhere = self.root / "elsewhere"
        self.elsewhere.mkdir()
        self.link = self.root / "link"
        self.link.symlink_to(self.proj)
        self.saved_cwd = os.getcwd()
        self.addCleanup(os.chdir, self.saved_cwd)
        os.chdir(self.proj)

    @staticmethod
    def _entry_module():
        # Importing the module runs the strip on this process's path once;
        # the patch puts the path back when the test is over.
        with mock.patch.object(sys, "path", list(sys.path)):
            return importlib.import_module("driftward.__main__")

    def test_every_spelling_of_the_working_directory_goes_and_nothing_else(self):
        entry = self._entry_module()
        sentinel = object()
        with mock.patch.object(sys, "path", ["", ".", "rel/marker", "__editable__.x.finder.__path_hook__",
                                             str(self.proj), str(self.link), os.path.join(str(self.proj), ""),
                                             str(self.elsewhere), str(self.proj / ".."), sentinel,
                                             str(self.proj / "inner")]):
            entry._drop_working_directory()
            self.assertEqual(sys.path, [str(self.elsewhere), str(self.proj / ".."), sentinel,
                                        str(self.proj / "inner")])

    def test_the_module_does_not_run_the_command_on_import(self):
        # The `__name__` guard: importing the entry module must not parse argv.
        with mock.patch.object(sys, "argv", ["driftward", "--version"]):
            entry = self._entry_module()
        self.assertTrue(callable(entry.main))

    def test_codepath_counts_a_pythonpath_entry_only_when_it_is_not_the_working_directory(self):
        with mock.patch.dict(os.environ, {"PYTHONPATH": os.pathsep.join(
                [".", str(self.proj), str(self.link), str(self.elsewhere)])}):
            without_cwd = [entry for entry in sys.path
                           if not isinstance(entry, str) or
                           (entry and os.path.isabs(entry) and real(entry) != real(self.proj))]
            with mock.patch.object(sys, "path", without_cwd):
                trees = codepath.protection()["trees"]
            self.assertIsNotNone(codepath.covering_tree(str(self.elsewhere), trees))
            self.assertIsNone(codepath.covering_tree(str(self.proj), trees), trees)
            # Still on sys.path (a console script started with PYTHONPATH=.,
            # a `python -c`): the parent can load from it, so it is a tree.
            with mock.patch.object(sys, "path", [""] + without_cwd):
                trees = codepath.protection()["trees"]
            self.assertIsNotNone(codepath.covering_tree(str(self.proj), trees))

    def test_spells_cwd(self):
        cwd = str(self.proj)
        for entry in ("", ".", cwd, str(self.link), os.path.join(cwd, "")):
            self.assertTrue(codepath._spells_cwd(entry, cwd), entry)
        for entry in (str(self.elsewhere), "rel", str(self.proj / "inner"), str(self.proj / "..")):
            self.assertFalse(codepath._spells_cwd(entry, cwd), entry)
        self.assertTrue(codepath._spells_cwd(".", None))
        self.assertFalse(codepath._spells_cwd(cwd, None))


if __name__ == "__main__":
    unittest.main()
