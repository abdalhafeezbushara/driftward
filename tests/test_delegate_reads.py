"""What a delegated session can read that its caller cannot (strict-read only).

A delegated session runs under the delegating session's configured policy.
There is one addition, the same one every session gets: under `strict_read`,
`runner.run` adds read rules for the executable it launches (the file, its
directory and, for a Node-installed tool, its `node_modules` tree), because a
sandbox that cannot read its own program cannot start it. For a delegate that
executable is the delegate's, so its directory can be one the caller's sandbox
could not read. "A delegation cannot widen the sandbox" is true of hosts,
writes and environment variables, and of reads with this one exception.

Tested here: the rule is one function used for both kinds of session, what it
contains, and that a session with registered delegates says so on stderr
before the agent starts, once per delegate whose rules its policy does not
already contain.
"""

from __future__ import annotations

import contextlib
import io
import os
import shutil
import sys
import tempfile
import unittest
from pathlib import Path
from unittest import mock

REPO = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(REPO))
sys.path.insert(0, str(Path(__file__).resolve().parent))
import _support  # noqa: E402,F401  (private suite home; shared liveness bound)

from driftward import backends, mcp, runner  # noqa: E402
from driftward.agentdef import AgentDefinition  # noqa: E402
from driftward.policy import FilesystemRules, Policy  # noqa: E402

HOME = os.path.realpath(os.path.expanduser("~"))
# Never created: the rule is about names, and nothing is launched from here.
TOOL_DIR = os.path.join(HOME, ".driftward-test-no-such-dir", "bin")
TOOL = os.path.join(TOOL_DIR, "reviewer-tool")


class ExecutableReads(unittest.TestCase):
    def test_the_rule_is_the_file_its_directory_and_the_resolved_spellings(self):
        root = Path(os.path.realpath(tempfile.mkdtemp(prefix="driftward-reads-")))
        self.addCleanup(shutil.rmtree, root, ignore_errors=True)
        (root / "real").mkdir()
        (root / "bin").mkdir()
        target = root / "real" / "tool"
        target.write_text("#!/bin/sh\n", encoding="utf-8")
        os.chmod(target, 0o755)
        (root / "bin" / "tool").symlink_to(target)
        link = str(root / "bin" / "tool")
        self.assertEqual(runner._executable_reads(link),
                         [link, str(target), str(root / "bin") + "/**", str(root / "real") + "/**"])

    def test_a_node_installed_tool_gets_its_whole_node_modules_tree(self):
        path = "/nonexistent-driftward-golden/lib/node_modules/@scope/agent/bin/cli.js"
        reads = runner._executable_reads(path)
        self.assertEqual(reads[-1], "/nonexistent-driftward-golden/lib/node_modules/**")
        self.assertEqual(len(reads), 5)

    def test_a_top_level_session_gets_exactly_this_rule_for_its_agent(self):
        # The refactoring must not have changed what a session's policy holds:
        # its digest is recorded, and Signetward binds decisions to it.
        seen = []

        def spy(policy, argv, proxy_port, **kwargs):
            seen.append(policy)
            return list(argv), (lambda: None), "seatbelt"

        previous = _support.use_home(tempfile.mkdtemp(prefix="driftward-reads-home-"))
        self.addCleanup(shutil.rmtree, os.environ["DRIFTWARD_HOME"], ignore_errors=True)
        self.addCleanup(_support.restore_home, previous)
        policy = Policy(name="t", strict_read=True, filesystem=FilesystemRules(read=["/data/**"]))
        with mock.patch.object(backends, "wrap", spy), \
                mock.patch.object(mcp, "discovery_paths", return_value=()), \
                contextlib.redirect_stderr(io.StringIO()):
            runner.run(["/usr/bin/true"], policy, enforce=True, quiet=True, session="reads-1")
        reads = seen[0].filesystem.read
        expected = ["/data/**", *runner._executable_reads("/usr/bin/true")]
        self.assertEqual(reads[:len(expected)], expected)
        self.assertEqual(reads[-1], str(Path(runner.__file__).resolve().parent) + "/**")


class ReadsBeyondThePolicy(unittest.TestCase):
    def test_only_trees_under_the_home_that_the_policy_does_not_contain_are_reported(self):
        policy = Policy(name="t", strict_read=True,
                        filesystem=FilesystemRules(read=["~/proj/**", "~/tools/*", "~/one-file"]))
        reads = [TOOL, TOOL_DIR + "/**",                    # under home, not held
                 os.path.join(HOME, "proj", "sub") + "/**",  # inside a held tree
                 os.path.join(HOME, "tools") + "/**",        # a held tree itself
                 "/opt/elsewhere/bin/**",                    # outside home: strict-read confines nothing there
                 TOOL_DIR + "/**"]                           # reported once
        self.assertEqual(runner._reads_beyond(policy, reads), [TOOL_DIR])

    def test_a_name_that_only_shares_a_prefix_is_not_contained(self):
        policy = Policy(name="t", strict_read=True,
                        filesystem=FilesystemRules(read=[os.path.join(HOME, "proj") + "/**"]))
        other = os.path.join(HOME, "project-two")
        self.assertEqual(runner._reads_beyond(policy, [other + "/**"]), [other])


class RegistrationSaysSo(unittest.TestCase):
    def setUp(self):
        self.root = Path(tempfile.mkdtemp(prefix="driftward-reads-run-"))
        self.previous = _support.use_home(self.root / "home")
        patcher = mock.patch.object(mcp, "discovery_paths", return_value=())
        patcher.start()
        self.addCleanup(patcher.stop)

    def tearDown(self):
        _support.restore_home(self.previous)
        shutil.rmtree(self.root, ignore_errors=True)

    def _stderr(self, policy, defs, session) -> str:
        err = io.StringIO()
        with contextlib.redirect_stderr(err):
            code = runner.run(["/usr/bin/true"], policy, enforce=False, quiet=True,
                              session=session, agent_defs=defs)
        self.assertEqual(code, 0)
        return err.getvalue()

    def test_a_delegate_whose_executable_the_session_cannot_read_is_announced(self):
        defs = [AgentDefinition("reviewer", [TOOL, "--print"]),
                AgentDefinition("system", ["/usr/bin/true"])]
        strict = Policy(name="t", strict_read=True)
        text = self._stderr(strict, defs, "reads-warn-1")
        self.assertIn("delegate 'reviewer' will be able to read", text)
        self.assertIn(TOOL_DIR, text)
        self.assertIn("LIMITATIONS.md item 13", text)
        self.assertNotIn("delegate 'system'", text)

    def test_nothing_is_said_when_the_policy_already_contains_it_or_reads_are_not_confined(self):
        defs = [AgentDefinition("reviewer", [TOOL])]
        covered = Policy(name="t", strict_read=True,
                         filesystem=FilesystemRules(read=[os.path.dirname(TOOL_DIR) + "/**"]))
        self.assertNotIn("will be able to read", self._stderr(covered, defs, "reads-warn-2"))
        # Without strict-read no rule is added for any executable.
        self.assertNotIn("will be able to read", self._stderr(Policy(name="t"), defs, "reads-warn-3"))
        self.assertNotIn("will be able to read",
                         self._stderr(Policy(name="t", strict_read=True), None, "reads-warn-4"))


if __name__ == "__main__":
    unittest.main(verbosity=2)
