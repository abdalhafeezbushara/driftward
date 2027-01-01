"""The suite never runs against the developer's real Driftward home.

Driftward keeps its signing key, session logs, grants and trust store under
`$DRIFTWARD_HOME` (default `~/.driftward`). Several test cases used to remove
that variable in `tearDown` instead of putting the previous value back. The
first of them runs early, so every later test that did not set a home of its
own fell back to `~/.driftward`, even when the invoker had exported a scratch
directory: session logs were written there and `signing.pub` was rewritten.

Three things keep that from coming back, and each is checked here:

- `tests/_support.py` gives the process a private scratch home when none was
  exported, and every test module imports it;
- no test module deletes the variable unconditionally;
- the cases that set their own home restore the previous one.
"""

from __future__ import annotations

import os
import re
import sys
import unittest
from pathlib import Path

HERE = Path(__file__).resolve().parent
sys.path.insert(0, str(HERE.parent))
sys.path.insert(0, str(HERE))
import _support  # noqa: E402,F401  (private suite home; shared liveness bound)

REAL_HOME = os.path.realpath(os.path.join(os.path.expanduser("~"), ".driftward"))

# The cases whose tearDown used to delete the variable.
FORMERLY_POPPING = [
    ("test_agents_dashboard", "SessionsAndDashboard"),
    ("test_behavior", "BehavioralIntegrity"),
    ("test_config_drift", "DriftDetection"),
    ("test_crypto_profiler", "TrustStoreRejectsWeakKeys"),
    ("test_crypto_profiler", "KeyManagement"),
    ("test_integration", "FullPipeline"),
    ("test_gate", "GateEndToEnd"),
    ("test_mcp", "McpBehavioralSubject"),
    ("test_intelligence", "Baselines"),
]


class SuiteHome(unittest.TestCase):
    def test_a_home_is_set_and_it_is_not_the_real_one(self):
        home = os.environ.get("DRIFTWARD_HOME")
        self.assertTrue(home, "tests/_support.py did not provide a home")
        self.assertNotEqual(os.path.realpath(home), REAL_HOME,
                            "the suite is pointed at the real ~/.driftward")
        # Every place Driftward works out its home agrees with the variable.
        from driftward import crypto, runner, sessions

        self.assertEqual(os.path.realpath(runner._driftward_home()), os.path.realpath(home))
        self.assertTrue(os.path.realpath(sessions.sessions_dir()).startswith(os.path.realpath(home)))
        self.assertEqual(os.path.realpath(crypto._key_dir()), os.path.realpath(home))

    def test_every_test_module_imports_the_support_module(self):
        for path in sorted(HERE.glob("test_*.py")):
            self.assertIn("\nimport _support", path.read_text(encoding="utf-8"), path.name)

    def test_no_test_module_deletes_the_variable_unconditionally(self):
        # Allowed: the restore idiom, where the removal sits under
        # `if <saved> is None:`. Anything else sends later tests to the default.
        removal = re.compile(r'os\.environ\.pop\(\s*"DRIFTWARD_HOME"')
        for path in sorted(HERE.glob("test_*.py")):
            if path.name == Path(__file__).name:
                continue
            lines = path.read_text(encoding="utf-8").splitlines()
            for number, line in enumerate(lines):
                if not removal.search(line):
                    continue
                before = next((lines[i] for i in range(number - 1, -1, -1) if lines[i].strip()), "")
                self.assertRegex(before.strip(), r"^if .+ is None:$",
                                 f"{path.name}:{number + 1} removes DRIFTWARD_HOME without "
                                 "restoring the previous value")

    def test_cases_with_their_own_home_put_the_previous_one_back(self):
        import importlib

        before = os.environ["DRIFTWARD_HOME"]
        for module_name, class_name in FORMERLY_POPPING:
            case_class = getattr(importlib.import_module(module_name), class_name)
            method = unittest.defaultTestLoader.getTestCaseNames(case_class)[0]
            case = case_class(method)
            case.setUp()
            try:
                self.assertNotEqual(os.environ["DRIFTWARD_HOME"], before, class_name)
            finally:
                case.tearDown()
                case.doCleanups()
            self.assertEqual(os.environ.get("DRIFTWARD_HOME"), before,
                             f"{module_name}.{class_name} did not restore the home")

    def test_use_and_restore_round_trip(self):
        before = os.environ["DRIFTWARD_HOME"]
        previous = _support.use_home("/nonexistent-driftward-suite/a")
        self.assertEqual(previous, before)
        inner = _support.use_home("/nonexistent-driftward-suite/b")
        self.assertEqual(inner, "/nonexistent-driftward-suite/a")
        _support.restore_home(inner)
        _support.restore_home(previous)
        self.assertEqual(os.environ["DRIFTWARD_HOME"], before)
        # A saved "it was not set" is restored as "not set".
        saved = os.environ.pop("DRIFTWARD_HOME")
        try:
            previous = _support.use_home("/nonexistent-driftward-suite/c")
            self.assertIsNone(previous)
            _support.restore_home(previous)
            self.assertNotIn("DRIFTWARD_HOME", os.environ)
        finally:
            os.environ["DRIFTWARD_HOME"] = saved


if __name__ == "__main__":
    unittest.main(verbosity=2)
