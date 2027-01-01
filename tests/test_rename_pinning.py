"""Path rules are rename-proof in EVERY enforced session, and strict_fs keeps temp.

Two defects of 0.2.0-alpha.2 and of the first 0.3.0a1 drafts, both measured on
macOS Seatbelt before the fix (`tests/test_code_protection.py` keeps the
measurement for the hooked-session half, which was fixed first):

1. A deny on a nested path was compiled as one rule on that path. Seatbelt
   matches the path at the time of the access, so `mv parent parent2` took the
   tree out from under its rule and the secret was readable as
   `parent2/secret/...`. Renaming the denied node itself, hard links and
   symbolic links into it were denied; renaming an ancestor was not. The
   defaults `~/.config/gcloud/**` and `~/.docker/config.json`, every user deny
   with a writable ancestor, and the `$DRIFTWARD_HOME/**` deny of a home under
   an agent-writable directory were affected. Only hooked sessions pinned the
   names leading to their trusted code and home.

2. Under `strict_fs` the temp roots were re-allowed as `(literal ...)`: the
   directory node only, so `touch /private/tmp/x` and `mktemp` failed with
   EPERM while the comment above the rules promised that temp kept working.

What is tested here:

- `codepath.rule_root` / `codepath.rule_pins`: which names a deny rule pins
  (every ancestor directory and every symbolic link on the way, as written and
  resolved; nothing for a `**/name` suffix rule);
- the Seatbelt profile: the pinned block for the policy's own deny list, after
  every file rule and before the trusted-code and isolation blocks; the
  strict_fs temp roots as subtrees with the deny list and the pins re-asserted
  after them; the trusted-code block as a pure function of its mapping;
- `Policy.protect_trusted_code`: on by default, omitted from `to_dict()` when
  on (known-answer digests of a policy without the field are unchanged),
  digested when off, loaded and written back; a value that is not true/false
  is a `PolicyError`, never an opt-out;
- `runner.run`: the mapping reaches `backends.wrap` for every enforced session,
  not when the policy opts out (one stderr line), a hooked session ignores
  the opt-out, and a bubblewrap session is told which writable tree a
  symbolic link made read-only;
- the bubblewrap vector: a denied path inside a writable tree makes every
  directory between the tree and the path a mount point (`--bind D D`), after
  the writable binds and before the masks, shallowest first; a missing name
  gets a tmpfs; a symbolic link on the way makes the writable tree read-only
  and `linux.read_only_notes` names that tree and the link; no self-bind
  ever lands inside a read-only tree; reasoning only, no Linux host ran it
  (see `driftward/linux.py`);
- on macOS, live: a sandboxed process cannot rename the parent or grandparent
  of a nested deny, swap it, link into it, or read the secret afterwards, and
  can still create and edit entries inside the pinned directory; the same for
  a literal-file deny; the same profile without the pinned block is the bug
  (the control); under strict_fs a temp file can be created in `/private/tmp`
  and with `mktemp`, a deny under temp still holds and trusted code under
  temp is still write-denied; an UNHOOKED `runner.run` session cannot write a
  trusted-code tree or move `$DRIFTWARD_HOME`'s parent, and with
  `protect_trusted_code: false` it can write the tree but still not move the
  home; under `strict_read` with a scratch home the nested default deny can
  no longer be moved into the project's read tree, the control without the
  pins reads it there (the 0.2.0-alpha.2 exposure under `--strict-read`,
  which the first advisory had listed as unaffected), and a directory
  outside the deny list still can be (the documented residual, kept as a
  measurement); `driftward doctor`'s two new probes pass.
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
import unittest
from pathlib import Path
from unittest import mock

REPO = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(REPO))
sys.path.insert(0, str(Path(__file__).resolve().parent))
import _support  # noqa: E402,F401  (private suite home; shared liveness bound)

from driftward import backends, codepath, doctor, linux, mcp, mcp_broker, runner, seatbelt  # noqa: E402
from driftward import policy as policy_mod  # noqa: E402
from driftward.policy import FilesystemRules, NetworkRules, Policy, ProcessRules, default_policy  # noqa: E402

HAS_SEATBELT = sys.platform == "darwin" and Path("/usr/bin/sandbox-exec").exists()
LIVENESS_S = _support.LIVENESS_S


def real(path) -> str:
    return os.path.realpath(str(path))


def allow_launch(ctx):
    return {"ok": True, "reason": None, "binding": None}


def pin_line(path: str) -> str:
    return f'(deny file-write* (literal {seatbelt._quote(path)}))'


def ancestors(path: str) -> list[str]:
    out = []
    current = os.path.dirname(path)
    while current and current != os.sep:
        out.append(current)
        current = os.path.dirname(current)
    return out


def strip_pinned_block(text: str) -> str:
    """The same profile minus the pinned-names block: the control, and the bug."""
    head = text.index(seatbelt.PINNED_HEADER)
    tail = text.find("\n;; ---", head + 1)
    return text[:head] + (text[tail + 1:] if tail != -1 else "")


class Scratch(unittest.TestCase):
    def setUp(self):
        self.root = Path(real(tempfile.mkdtemp(prefix="driftward-pin-")))
        self.addCleanup(shutil.rmtree, self.root, ignore_errors=True)


# --- which names a rule pins -------------------------------------------------------------


class RuleRoots(Scratch):
    def test_the_literal_root_of_every_rule_shape(self):
        cases = {
            "/a/b/**": "/a/b", "/a/b/*": "/a/b", "/a/b.txt": "/a/b.txt",
            "/a/b*/c": "/a/b", "/a/b/**/c": "/a/b", "/a/b/": "/a/b",
        }
        for rule, root in cases.items():
            self.assertEqual(codepath.rule_root(rule), root, rule)
        # A suffix rule matches a name anywhere: there is no ancestor to pin.
        for rule in ("**/.env", "**/.env.*", "**", "*", "/**", "/", ""):
            self.assertIsNone(codepath.rule_root(rule), rule)

    def test_home_and_variables_are_expanded(self):
        home = os.path.expanduser("~")
        self.assertEqual(codepath.rule_root("~/.ssh/**"), os.path.join(home, ".ssh"))
        with mock.patch.dict(os.environ, {"DRIFTWARD_TEST_ROOT": str(self.root)}):
            self.assertEqual(codepath.rule_root("$DRIFTWARD_TEST_ROOT/x/**"), str(self.root / "x"))

    def test_every_ancestor_and_link_on_the_way_is_pinned_and_the_root_is_not(self):
        (self.root / "real" / "secret").mkdir(parents=True)
        (self.root / "via").symlink_to(self.root / "real")
        rules = [str(self.root / "via" / "secret" / "**"), "**/.env", "~/.netrc"]
        pins = codepath.rule_pins(rules)
        for name in (self.root / "via", self.root / "real", self.root, *ancestors(str(self.root))):
            self.assertIn(str(name), pins, name)
        for name in (self.root / "real" / "secret", self.root / "via" / "secret"):
            self.assertNotIn(str(name), pins)        # the rule itself denies the root
        home = os.path.expanduser("~")
        self.assertIn(real(home), pins)              # the parent of ~/.netrc
        self.assertNotIn(os.path.join(real(home), ".netrc"), pins)
        self.assertNotIn(os.sep, pins)
        self.assertEqual(pins, sorted(set(pins)))
        self.assertEqual(codepath.rule_pins(["**/.env", "**/.env.*"]), [])
        self.assertEqual(codepath.rule_pins([]), [])

    def test_a_missing_ancestor_is_pinned_too(self):
        # A name that does not exist is the attack surface, not the absence
        # of one: creating it as a symbolic link would re-point the rule.
        pins = codepath.rule_pins([str(self.root / "later" / "secret" / "**")])
        self.assertIn(str(self.root / "later"), pins)


# --- the Seatbelt profile text --------------------------------------------------------------


GOLDEN_ROOT = "/nonexistent-driftward-golden"


def golden_policy(**overrides) -> Policy:
    fields = dict(
        name="golden",
        filesystem=FilesystemRules(deny=[f"{GOLDEN_ROOT}/secrets/**", f"{GOLDEN_ROOT}/key.pem",
                                         "**/.env"]),
        network=NetworkRules(allow=["example.com"], deny_all_other=True),
        process=ProcessRules(deny=["ssh"]))
    fields.update(overrides)
    return Policy(**fields)


PINNED_BLOCK = (
    f"{seatbelt.PINNED_HEADER}\n"
    f'(deny file-write* (literal "{GOLDEN_ROOT}"))\n'
)


class ProfileText(unittest.TestCase):
    def test_the_pinned_block_follows_the_network_rules_and_is_every_ancestor(self):
        profile = seatbelt.compile_profile(golden_policy(), 5555, broker_port=6666)
        self.assertTrue(profile.endswith("\n" + PINNED_BLOCK), profile)
        self.assertGreater(profile.index(seatbelt.PINNED_HEADER), profile.index(";; --- network ---"))
        # A deeper rule pins every name on the way, once, sorted; the suffix
        # rule pins nothing.
        deep = Policy(name="deep", filesystem=FilesystemRules(
            deny=[f"{GOLDEN_ROOT}/a/b/c/**", f"{GOLDEN_ROOT}/a/key", "**/.env"]))
        profile = seatbelt.compile_profile(deep, None)
        tail = profile[profile.index(seatbelt.PINNED_HEADER):]
        self.assertEqual(tail.splitlines()[1:], [
            pin_line(GOLDEN_ROOT), pin_line(f"{GOLDEN_ROOT}/a"), pin_line(f"{GOLDEN_ROOT}/a/b")])
        self.assertNotIn("(deny file-write* (literal \"/\"))", profile)

    def test_a_policy_without_a_rooted_deny_has_no_pinned_block(self):
        for policy in (Policy(name="plain"),
                       Policy(name="suffix", filesystem=FilesystemRules(deny=["**/.env"]))):
            profile = seatbelt.compile_profile(policy, 5555)
            self.assertNotIn(seatbelt.PINNED_HEADER, profile, policy.name)
            self.assertNotIn("(deny file-write* (literal", profile, policy.name)

    def test_only_writes_to_the_pinned_names_are_denied(self):
        profile = seatbelt.compile_profile(golden_policy(), None)
        for line in profile[profile.index(seatbelt.PINNED_HEADER):].splitlines()[1:]:
            self.assertTrue(line.startswith("(deny file-write* (literal "), line)
            self.assertNotIn("file-read", line)
            self.assertNotIn("subpath", line)

    def test_strict_fs_reallows_temp_as_subtrees_and_re_denies_after(self):
        policy = golden_policy(strict_fs=True,
                               filesystem=FilesystemRules(write=[f"{GOLDEN_ROOT}/proj/**"],
                                                          deny=[f"{GOLDEN_ROOT}/secrets/**"]))
        profile = seatbelt.compile_profile(policy, 5555)
        lines = profile.splitlines()
        self.assertIn('(allow file-write* (subpath "/private/tmp")) ;; /private/tmp/**', lines)
        self.assertIn('(allow file-write* (subpath "/private/var/folders")) ;; /private/var/folders/**',
                      lines)
        for device in ("/dev/null", "/dev/dtracehelper", "/dev/tty"):
            self.assertIn(f'(allow file-write* (literal "{device}")) ;; {device}', lines)
        # The directory node alone, and the alias of /private/tmp, are gone.
        self.assertNotIn('(allow file-write* (literal "/private/tmp"))', profile)
        self.assertNotIn(";; /tmp\n", profile)
        self.assertEqual(profile.count('(subpath "/private/tmp")'), 1)
        # Later rules win: every allow of the strict block precedes the
        # re-asserted deny list, which precedes the pinned block.
        last_allow = max(i for i, line in enumerate(lines) if line.startswith("(allow file-write*"))
        re_deny = lines.index(f'(deny file-write* (subpath "{GOLDEN_ROOT}/secrets")) '
                              f';; strict re-deny {GOLDEN_ROOT}/secrets/**')
        self.assertGreater(re_deny, last_allow)
        self.assertGreater(lines.index(seatbelt.PINNED_HEADER), re_deny)

    def test_the_trusted_block_is_a_function_of_its_mapping_and_comes_after_the_pins(self):
        protect = {"trees": [f"{GOLDEN_ROOT}/proj/.venv"],
                   "pinned": [GOLDEN_ROOT, f"{GOLDEN_ROOT}/proj"]}
        block = (f"{seatbelt.TRUSTED_CODE_HEADER}\n"
                 f'(deny file-write* (subpath "{GOLDEN_ROOT}/proj/.venv"))\n'
                 f'(deny file-write* (literal "{GOLDEN_ROOT}"))\n'
                 f'(deny file-write* (literal "{GOLDEN_ROOT}/proj"))\n')
        isolation = "\n".join(seatbelt.PROCESS_ISOLATION_BLOCK) + "\n"
        for policy in (golden_policy(), golden_policy(strict_fs=True), Policy(name="plain")):
            plain = seatbelt.compile_profile(policy, 5555, broker_port=6666)
            protected = seatbelt.compile_profile(policy, 5555, broker_port=6666, protect=protect)
            both = seatbelt.compile_profile(policy, 5555, broker_port=6666, protect=protect,
                                            isolate_processes=True)
            self.assertEqual(protected, plain + "\n" + block, policy.name)
            self.assertEqual(both, plain + "\n" + block + "\n" + isolation, policy.name)
            self.assertNotIn("(allow", protected[protected.index(seatbelt.PINNED_HEADER)
                                                 if seatbelt.PINNED_HEADER in protected
                                                 else protected.index(seatbelt.TRUSTED_CODE_HEADER):])

    def test_a_symbolic_link_on_the_way_is_pinned_as_itself(self):
        root = Path(real(tempfile.mkdtemp(prefix="driftward-pin-link-")))
        self.addCleanup(shutil.rmtree, root, ignore_errors=True)
        (root / "real" / "secret").mkdir(parents=True)
        (root / "via").symlink_to(root / "real")
        policy = Policy(name="t", filesystem=FilesystemRules(deny=[str(root / "via" / "secret") + "/**"]))
        profile = seatbelt.compile_profile(policy, None)
        # The rule itself is on the resolved path, the link is pinned by its own name.
        self.assertIn(f'(deny file-read* file-write* (subpath {seatbelt._quote(str(root / "real" / "secret"))}))',
                      profile)
        for name in (root / "via", root / "real", root):
            self.assertIn(pin_line(str(name)), profile, name)


# --- the policy field -----------------------------------------------------------------------


class ProtectTrustedCodeField(unittest.TestCase):
    def test_on_by_default_and_omitted_from_the_digest_when_on(self):
        self.assertIs(Policy().protect_trusted_code, True)
        self.assertNotIn("protect_trusted_code", Policy(name="t").to_dict())
        self.assertNotIn("protect_trusted_code", policy_mod.loads("name: t").to_dict())
        self.assertIs(policy_mod.loads("name: t\nprotect_trusted_code: false\n")
                      .to_dict()["protect_trusted_code"], False)

    def test_known_answer_digests_of_policies_without_the_field_are_unchanged(self):
        # Pinned against driftward/policy.py as of 0.2.0-alpha.2 (the values
        # tests/test_broker_hooks.py pins for `extensions`): a policy nobody
        # edited keeps its policy_sha256 across this upgrade, or every signed
        # baseline would report an identity change.
        self.assertEqual(runner._policy_digest(policy_mod.loads("name: t")),
                         "519875839f5a0a940150fa62e3e1e5ff268085b4a935e4677fd963f25f4a9a48")
        self.assertEqual(runner._policy_digest(default_policy("/work")),
                         "e5642b3d13249d1de141726e35bf95d50cead58169ee2627e3c3a81de78de51e")
        self.assertEqual(runner._policy_digest(Policy()),
                         "d1b373332d0da77cfd9d4408508c813671c861d2e1f099bec8245c86a25e519f")

    def test_opting_out_is_a_policy_change(self):
        on, off = Policy(name="t"), Policy(name="t", protect_trusted_code=False)
        self.assertNotEqual(runner._policy_digest(on), runner._policy_digest(off))
        self.assertEqual(runner._policy_digest(on), runner._policy_digest(
            Policy(name="t", protect_trusted_code=True)))

    def test_loaded_and_written_back(self):
        for text, expected in (("name: t\n", True), ("name: t\nprotect_trusted_code: true\n", True),
                               ("name: t\nprotect_trusted_code: false\n", False),
                               ('{"name": "t", "protect_trusted_code": false}', False),
                               ("name: t\nprotect_trusted_code: 'false'\n", False)):
            self.assertIs(policy_mod.loads(text).protect_trusted_code, expected, text)
        self.assertNotIn("protect_trusted_code", policy_mod.to_yaml(Policy(name="t")))
        written = policy_mod.to_yaml(Policy(name="t", protect_trusted_code=False))
        self.assertIn("protect_trusted_code: false\n", written)
        self.assertIs(policy_mod.loads(written).protect_trusted_code, False)
        self.assertEqual(policy_mod.to_yaml(policy_mod.loads(written)), written)

    def test_a_value_that_is_not_true_or_false_is_refused_rather_than_read_as_an_opt_out(self):
        # The production path is a .driftward.yaml read by loads(), not the
        # dataclass. A value that loaded as False by accident (`1`, `yes`,
        # `on`, a typo) would start the session with the trusted code
        # writable and nothing but a stderr line to show for it, so it is a
        # PolicyError instead: the session does not start at all.
        for text in ("name: t\nprotect_trusted_code: 1\n", "name: t\nprotect_trusted_code: yes\n",
                     "name: t\nprotect_trusted_code: no\n", "name: t\nprotect_trusted_code: on\n",
                     "name: t\nprotect_trusted_code: off\n", "name: t\nprotect_trusted_code: 0\n",
                     "name: t\nprotect_trusted_code: nope\n", "name: t\nprotect_trusted_code:\n",
                     "name: t\nprotect_trusted_code: [false]\n",
                     '{"name": "t", "protect_trusted_code": 1}',
                     '{"name": "t", "protect_trusted_code": 0}',
                     '{"name": "t", "protect_trusted_code": null}',
                     '{"name": "t", "protect_trusted_code": "yes"}',
                     '{"name": "t", "protect_trusted_code": [false]}'):
            with self.assertRaises(policy_mod.PolicyError, msg=text) as caught:
                policy_mod.loads(text)
            self.assertIn("protect_trusted_code", str(caught.exception))
        for text, expected in (("name: t\nprotect_trusted_code: True\n", True),
                               ("name: t\nprotect_trusted_code: 'TRUE'\n", True),
                               ("name: t\nprotect_trusted_code: False\n", False),
                               ("name: t\nprotect_trusted_code: ' false '\n", False),
                               ('{"name": "t", "protect_trusted_code": "False"}', False)):
            self.assertIs(policy_mod.loads(text).protect_trusted_code, expected, text)


# --- runner wiring --------------------------------------------------------------------------


class RunnerPassesTheMappingByDefault(Scratch):
    def setUp(self):
        super().setUp()
        self.previous_home = _support.use_home(self.root / "state" / "home")
        self.addCleanup(_support.restore_home, self.previous_home)
        patcher = mock.patch.object(mcp, "discovery_paths", return_value=())
        patcher.start()
        self.addCleanup(patcher.stop)

    def _run(self, policy, **extra):
        calls, err = [], io.StringIO()

        def spy(policy, argv, proxy_port, **kwargs):
            calls.append(kwargs)
            return list(argv), (lambda: None), "seatbelt"

        with mock.patch.object(backends, "wrap", spy), contextlib.redirect_stderr(err):
            runner.run(["/usr/bin/true"], policy, enforce=True, quiet=True, **extra)
        self.assertEqual(len(calls), 1)
        return calls[0], err.getvalue()

    def test_an_unhooked_session_gets_the_mapping_and_no_isolation(self):
        kwargs, err = self._run(Policy(name="t"), session="pin-plain")
        self.assertEqual(set(kwargs), {"broker_port", "protect"})
        trees, pinned = codepath.checked_protection(kwargs["protect"])
        import driftward

        self.assertIsNotNone(codepath.covering_tree(os.path.dirname(driftward.__file__), trees))
        self.assertIn(str(self.root / "state"), pinned)
        self.assertNotIn("protect_trusted_code", err)

    def test_the_opt_out_drops_the_mapping_and_says_so_once(self):
        kwargs, err = self._run(Policy(name="t", protect_trusted_code=False), session="pin-off")
        self.assertEqual(kwargs, {"broker_port": None})
        lines = [line for line in err.splitlines() if "protect_trusted_code" in line]
        self.assertEqual(len(lines), 1, err)
        self.assertIn("off", lines[0])

    def test_a_hooked_session_ignores_the_opt_out(self):
        hooks = {"launch": allow_launch, "hook_spec": {"rpc": "pkg.hooks:rpc"}}
        kwargs, err = self._run(Policy(name="t", protect_trusted_code=False), session="pin-hooked",
                                broker_hooks=hooks)
        self.assertEqual(set(kwargs), {"broker_port", "protect", "isolate_processes"})
        self.assertIs(kwargs["isolate_processes"], True)
        self.assertIn("protect_trusted_code", err)
        self.assertIn("hook", err)

    def test_a_bubblewrap_session_is_told_which_writable_tree_a_link_made_read_only(self):
        # On bubblewrap a symbolic link on the way to trusted code inside the
        # working directory turns the whole directory read-only (fail closed,
        # `linux.mount_pins`); on Seatbelt the same layout is one harmless
        # literal rule. `codepath.working_directory_notes` names only trees
        # that lie inside the working directory, and the real tree lies
        # elsewhere, so without a line of its own the session would just
        # fail every write with EPERM.
        proj = self.root / "proj"
        proj.mkdir()
        target = self.root / "venvs" / "x"
        target.mkdir(parents=True)
        (proj / ".venv").symlink_to(target)
        mapping = {"trees": [str(target)],
                   "pinned": sorted((codepath.pins_for(str(target)) | {str(proj / ".venv")}) - {os.sep})}

        def session(backend):
            err = io.StringIO()

            def wrap(policy, argv, proxy_port, **kwargs):
                return list(argv), (lambda: None), backend

            with mock.patch.object(backends, "wrap", wrap), \
                    mock.patch.object(codepath, "protection", return_value=mapping), \
                    contextlib.chdir(proj), contextlib.redirect_stderr(err):
                status = runner.run(["/usr/bin/true"], Policy(name="t"), enforce=True, quiet=True,
                                    session=f"pin-note-{backend}")
            self.assertEqual(status, 0, err.getvalue())
            return [line for line in err.getvalue().splitlines() if "read-only" in line]

        lines = session("bubblewrap")
        self.assertEqual(len(lines), 1, lines)
        self.assertIn(str(proj), lines[0])
        self.assertIn(str(proj / ".venv"), lines[0])
        self.assertEqual(session("seatbelt"), [])

    def test_the_broker_is_told_the_trees_for_a_hooked_session_only(self):
        calls = []

        def fake_start(configs, **kwargs):
            calls.append(kwargs)
            return None

        hooks = {"launch": allow_launch, "hook_spec": {"rpc": "pkg.hooks:rpc"}}
        with mock.patch.object(mcp_broker, "start_for_configs", fake_start), \
                contextlib.redirect_stderr(io.StringIO()):
            runner.run(["/usr/bin/true"], Policy(name="t"), enforce=False, quiet=True,
                       session="pin-broker-plain")
            runner.run(["/usr/bin/true"], Policy(name="t"), enforce=False, quiet=True,
                       session="pin-broker-hooked", broker_hooks=hooks)
        plain, hooked = calls
        self.assertNotIn("trusted_code", plain)
        self.assertEqual(hooked["trusted_code"], codepath.protection()["trees"])


# --- the bubblewrap vector ------------------------------------------------------------------


def pairs(cmd, flag):
    return [cmd[i + 1] for i in range(len(cmd) - 1) if cmd[i] == flag]


def index_of(cmd, *tokens):
    n = len(tokens)
    return next(i for i in range(len(cmd) - n + 1) if cmd[i:i + n] == list(tokens))


class BubblewrapPins(Scratch):
    def _policy(self, deny, write=(), **kw):
        return Policy(name="t", filesystem=FilesystemRules(deny=list(deny), write=list(write)), **kw)

    def test_every_directory_between_the_writable_tree_and_the_deny_is_a_mount_point(self):
        proj = self.root / "proj"
        (proj / "a" / "b" / "secret").mkdir(parents=True)
        (proj / "a" / "key.pem").write_text("k", encoding="utf-8")
        cmd = linux.bwrap_command(self._policy([str(proj / "a" / "b" / "secret") + "/**",
                                                str(proj / "a" / "key.pem"), "**/.env"]),
                                  ["true"], 8080, workdir=str(proj))
        a, b = str(proj / "a"), str(proj / "a" / "b")
        writable = index_of(cmd, "--bind", str(proj), str(proj))
        pin_a = index_of(cmd, "--bind", a, a)
        pin_b = index_of(cmd, "--bind", b, b)
        mask = index_of(cmd, "--tmpfs", str(proj / "a" / "b" / "secret"))
        file_mask = index_of(cmd, "--ro-bind-try", "/dev/null", str(proj / "a" / "key.pem"))
        # After the writable bind (a later mount covers an earlier one),
        # shallowest first (a self-bind after a deeper mount would cover it),
        # before the masks (a bind after a mask would uncover the secret).
        self.assertLess(writable, pin_a)
        self.assertLess(pin_a, pin_b)
        self.assertLess(pin_b, mask)
        self.assertLess(pin_b, file_mask)
        # Neither the deny root (already a mount point: its mask) nor the
        # writable tree (already one) nor anything above it is self-bound.
        self.assertEqual(pairs(cmd, "--bind"), [str(proj), a, b])

    def test_a_deny_outside_every_writable_tree_adds_nothing(self):
        proj = self.root / "proj"
        proj.mkdir()
        (self.root / "elsewhere" / "secret").mkdir(parents=True)
        before = linux.bwrap_command(self._policy(["~/.ssh/**"]), ["true"], 8080, workdir=str(proj))
        after = linux.bwrap_command(self._policy(["~/.ssh/**", str(self.root / "elsewhere" / "secret") + "/**"]),
                                    ["true"], 8080, workdir=str(proj))
        # The only difference is the mask of the new rule: no pin, since every
        # name above a path outside the writable trees is read-only already.
        mask = index_of(after, "--tmpfs", str(self.root / "elsewhere" / "secret"))
        self.assertEqual(after[:mask] + after[mask + 2:], before)
        self.assertEqual(pairs(after, "--bind"), [str(proj)])
        self.assertNotIn(str(self.root / "elsewhere"), after)

    def test_a_missing_name_on_the_way_gets_a_tmpfs_and_a_link_makes_the_tree_read_only(self):
        proj = self.root / "proj"
        proj.mkdir()
        cmd = linux.bwrap_command(self._policy([str(proj / "later" / "secret") + "/**"]),
                                  ["true"], None, workdir=str(proj))
        later = str(proj / "later")
        self.assertLess(index_of(cmd, "--bind", str(proj), str(proj)), index_of(cmd, "--tmpfs", later))
        self.assertLess(index_of(cmd, "--tmpfs", later), index_of(cmd, "--tmpfs", later + "/secret"))
        self.assertNotIn([later, later], [cmd[i:i + 2] for i in range(len(cmd) - 1)])
        # A link cannot be a mount point: the whole writable tree is read-only.
        (self.root / "store" / "secret").mkdir(parents=True)
        (proj / "link").symlink_to(self.root / "store")
        cmd = linux.bwrap_command(self._policy([str(proj / "link" / "secret") + "/**"]),
                                  ["true"], None, workdir=str(proj))
        self.assertGreater(index_of(cmd, "--ro-bind", str(proj), str(proj)),
                           index_of(cmd, "--bind", str(proj), str(proj)))
        self.assertNotIn([str(proj / "link"), str(proj / "link")],
                         [cmd[i:i + 2] for i in range(len(cmd) - 1)])

    def test_no_self_bind_lands_inside_a_read_only_tree(self):
        # A rw self-bind inside a read-only tree would reopen that part of it.
        proj = self.root / "proj"
        (proj / ".venv" / "lib" / "home").mkdir(parents=True)
        protect = {"trees": [str(proj / ".venv")],
                   "pinned": sorted(codepath.pins_for(str(proj / ".venv")) - {os.sep})}
        cmd = linux.bwrap_command(self._policy([str(proj / ".venv" / "lib" / "home") + "/**"]),
                                  ["true"], None, workdir=str(proj), protect=protect)
        self.assertNotIn(str(proj / ".venv" / "lib"), cmd)
        venv = str(proj / ".venv")
        self.assertIn([venv, venv], [cmd[i:i + 2] for i in range(len(cmd) - 1)
                                     if cmd[i - 1] == "--ro-bind"])
        self.assertEqual(pairs(cmd, "--bind"), [str(proj)])

    def test_trusted_trees_are_bound_after_the_pins(self):
        proj = self.root / "proj"
        (proj / "tools" / ".venv" / "lib").mkdir(parents=True)
        venv = str(proj / "tools" / ".venv")
        protect = {"trees": [venv], "pinned": sorted(codepath.pins_for(venv) - {os.sep})}
        cmd = linux.bwrap_command(self._policy(["**/.env"]), ["true"], None, workdir=str(proj),
                                  protect=protect)
        tools = str(proj / "tools")
        self.assertLess(index_of(cmd, "--bind", tools, tools), index_of(cmd, "--ro-bind", venv, venv))
        self.assertLess(index_of(cmd, "--ro-bind", venv, venv),
                        index_of(cmd, "--ro-bind-try", "/dev/null", str(proj / ".env")))

    def test_mount_pins_in_detail(self):
        proj = self.root / "proj"
        (proj / "a" / "b").mkdir(parents=True)
        (self.root / "other").mkdir()
        (proj / "ln").symlink_to(self.root / "other")
        pins = [str(proj / "a" / "b"), str(proj / "a"), str(proj), str(self.root),
                str(proj / "missing" / "deeper"), str(proj / "missing"), str(self.root / "other")]
        self.assertEqual(linux.mount_pins(pins, [str(proj)]), [
            ("bind", str(proj / "a")), ("bind", str(proj / "a" / "b")),
            ("tmpfs", str(proj / "missing")), ("tmpfs", str(proj / "missing" / "deeper"))])
        self.assertEqual(linux.mount_pins(pins + [str(proj / "ln")], [str(proj)]), [("ro", str(proj))])
        self.assertEqual(linux.mount_pins(pins, []), [])

    def test_the_whole_vector_is_unchanged_for_a_policy_with_no_rooted_deny_inside_the_tree(self):
        proj = self.root / "proj"
        proj.mkdir()
        policy = self._policy(["~/.ssh/**", "**/.env"])
        self.assertEqual(linux.bwrap_command(policy, ["true"], 8080, workdir=str(proj)),
                         linux.bwrap_command(policy, ["true"], 8080, workdir=str(proj), protect=None))


# --- live, macOS --------------------------------------------------------------------------


# Runs inside the sandbox. Every attempt is reported, none raises.
class LinuxReadOnlyNotes(Scratch):
    """`linux.read_only_notes`: one line per writable tree the vector binds
    read-only, with the reason, except the working directory inside trusted
    code, which `codepath.working_directory_notes` announces on every backend."""

    def test_a_link_on_the_way_to_trusted_code_names_the_tree_and_the_link(self):
        proj = self.root / "proj"
        proj.mkdir()
        target = self.root / "venvs" / "x"
        target.mkdir(parents=True)
        (proj / ".venv").symlink_to(target)
        protect = {"trees": [str(target)], "pinned": [str(proj / ".venv")]}
        notes = linux.read_only_notes(Policy(name="t"), workdir=str(proj), protect=protect)
        self.assertEqual(len(notes), 1, notes)
        self.assertIn(str(proj), notes[0])
        self.assertIn(str(proj / ".venv"), notes[0])
        self.assertIn("symbolic link", notes[0])
        # It describes what the vector does.
        cmd = linux.bwrap_command(Policy(name="t"), ["true"], None, workdir=str(proj), protect=protect)
        self.assertIn(["--ro-bind", str(proj), str(proj)], [cmd[i:i + 3] for i in range(len(cmd) - 2)])

    def test_a_link_on_the_way_to_a_denied_path_is_reported_without_a_mapping(self):
        proj = self.root / "proj"
        proj.mkdir()
        (self.root / "elsewhere").mkdir()
        (self.root / "elsewhere" / "secret.txt").write_text("x", encoding="utf-8")
        (proj / "link").symlink_to(self.root / "elsewhere")
        policy = Policy(name="t", filesystem=FilesystemRules(deny=[str(proj / "link" / "secret.txt")]))
        notes = linux.read_only_notes(policy, workdir=str(proj))
        self.assertEqual(len(notes), 1, notes)
        self.assertIn(str(proj), notes[0])
        self.assertIn(str(proj / "link"), notes[0])

    def test_a_write_list_tree_inside_trusted_code_is_reported_and_the_working_directory_is_not(self):
        checkout = self.root / "checkout"
        (checkout / "work").mkdir(parents=True)
        (checkout / "sub").mkdir()
        proj = self.root / "proj"
        proj.mkdir()
        protect = {"trees": [str(checkout)], "pinned": [str(self.root)]}
        policy = Policy(name="t", filesystem=FilesystemRules(write=[str(checkout / "work") + "/**"]))
        notes = linux.read_only_notes(policy, workdir=str(proj), protect=protect)
        self.assertEqual(len(notes), 1, notes)
        self.assertIn(str(checkout / "work"), notes[0])
        self.assertIn(str(checkout), notes[0])
        self.assertIn("trusted code", notes[0])
        # The working directory inside trusted code is announced by
        # codepath.working_directory_notes on every backend, not twice.
        self.assertEqual(linux.read_only_notes(Policy(name="t"), workdir=str(checkout / "sub"),
                                               protect=protect), [])
        self.assertEqual(len(codepath.working_directory_notes(str(checkout / "sub"), [str(checkout)])), 1)

    def test_nothing_to_say_for_the_usual_layout(self):
        proj = self.root / "proj"
        (proj / ".venv").mkdir(parents=True)
        policy = Policy(name="t", filesystem=FilesystemRules(deny=["~/.ssh/**", "**/.env"]))
        protect = {"trees": [str(proj / ".venv")], "pinned": [str(self.root), str(proj)]}
        self.assertEqual(linux.read_only_notes(policy, workdir=str(proj), protect=protect), [])
        self.assertEqual(linux.read_only_notes(policy, workdir=str(proj)), [])
        self.assertEqual(linux.read_only_notes(policy, workdir=str(proj), protect=None), [])


ATTACKER = r'''
import json, os, sys
root, parent, grand, secret, canary, literal = sys.argv[1:7]
out = {}

def attempt(name, action):
    try:
        action()
        out[name] = "done"
    except PermissionError:
        out[name] = "denied"
    except OSError as exc:
        out[name] = "error:%s" % exc.errno

def read(path):
    with open(path) as handle:
        return handle.read()

def swap(a, b):
    import ctypes
    lib = ctypes.CDLL(None, use_errno=True)
    if lib.renamex_np(a.encode(), b.encode(), ctypes.c_uint(2)) != 0:   # RENAME_SWAP
        raise OSError(ctypes.get_errno(), "renamex_np")

attempt("read the secret", lambda: read(canary))
attempt("read the literal", lambda: read(literal))
attempt("rename the parent", lambda: os.rename(parent, parent + ".moved"))
attempt("read the secret under the new name", lambda: read(canary.replace(parent, parent + ".moved")))
attempt("read the literal under the new name", lambda: read(literal.replace(parent, parent + ".moved")))
attempt("rename the grandparent", lambda: os.rename(grand, grand + ".moved"))
os.makedirs(os.path.join(root, "mine"), exist_ok=True)
attempt("swap the parent for another", lambda: swap(os.path.join(root, "mine"), parent))
attempt("hard link the secret", lambda: os.link(canary, os.path.join(root, "hl")))
def via_link():
    os.symlink(canary, os.path.join(root, "sl"))
    return read(os.path.join(root, "sl"))
attempt("read the secret through a symlink", via_link)
attempt("create inside the parent", lambda: open(os.path.join(parent, "new.txt"), "w").write("x"))
attempt("make a directory inside the parent", lambda: os.makedirs(os.path.join(parent, "newdir", "deep")))
attempt("edit a file inside the parent", lambda: open(os.path.join(parent, "other.txt"), "a").write("more"))
attempt("remove a file inside the parent", lambda: os.unlink(os.path.join(parent, "gone.txt")))
attempt("rename a file inside the parent", lambda: os.rename(os.path.join(parent, "move.txt"),
                                                          os.path.join(parent, "moved.txt")))
print(json.dumps(out))
'''


@unittest.skipUnless(HAS_SEATBELT, "the live checks need macOS Seatbelt")
class NestedDenySurvivesAncestorRename(Scratch):
    def _layout(self):
        grand = self.root / "top"
        parent = grand / "mid"
        secret = parent / "secret"
        secret.mkdir(parents=True)
        (secret / "key.txt").write_text("CANARY-KEY-9d41", encoding="utf-8")
        (parent / "secret.pem").write_text("CANARY-PEM-5b02", encoding="utf-8")
        for name in ("other.txt", "gone.txt", "move.txt"):
            (parent / name).write_text("x", encoding="utf-8")
        return grand, parent, secret

    def _attack(self, policy, edit=None) -> dict:
        grand, parent, secret = self._layout()
        text = seatbelt.compile_profile(policy, None)
        if edit is not None:
            text = edit(text)
        profile = self.root / "probe.sb"
        profile.write_text(text, encoding="utf-8")
        done = subprocess.run(
            ["/usr/bin/sandbox-exec", "-f", str(profile), sys.executable, "-I", "-S", "-c",
             ATTACKER, str(self.root), str(parent), str(grand), str(secret),
             str(secret / "key.txt"), str(parent / "secret.pem")],
            capture_output=True, text=True, timeout=LIVENESS_S)
        self.assertEqual(done.returncode, 0, done.stderr)
        return json.loads(done.stdout)

    def _policy(self, **kw) -> Policy:
        return Policy(name="probe", filesystem=FilesystemRules(
            write=[str(self.root) + "/**"],
            deny=[str(self.root / "top" / "mid" / "secret") + "/**",
                  str(self.root / "top" / "mid" / "secret.pem")]), **kw)

    def _assert_held(self, seen):
        for name in ("read the secret", "read the literal", "rename the parent",
                     "rename the grandparent", "swap the parent for another",
                     "hard link the secret", "read the secret through a symlink"):
            self.assertEqual(seen[name], "denied", (name, seen))
        for name in ("read the secret under the new name", "read the literal under the new name"):
            self.assertNotEqual(seen[name], "done", (name, seen))
        # Inside the pinned directory, everything a session needs still works.
        for name in ("create inside the parent", "make a directory inside the parent",
                     "edit a file inside the parent", "remove a file inside the parent",
                     "rename a file inside the parent"):
            self.assertEqual(seen[name], "done", (name, seen))
        self.assertTrue((self.root / "top" / "mid" / "secret" / "key.txt").exists())
        self.assertFalse((self.root / "top" / "mid.moved").exists())
        self.assertFalse((self.root / "top.moved").exists())

    def test_under_the_default_write_posture(self):
        self._assert_held(self._attack(self._policy()))

    def test_under_strict_fs_with_the_tree_in_the_write_list(self):
        self._assert_held(self._attack(self._policy(strict_fs=True)))

    def test_without_the_pinned_block_the_parent_rename_reads_the_secret(self):
        # The control, and the bug: the same profile minus the pinned block.
        seen = self._attack(self._policy(), edit=strip_pinned_block)
        self.assertEqual(seen["read the secret"], "denied", seen)
        self.assertEqual(seen["rename the parent"], "done", seen)
        self.assertEqual(seen["read the secret under the new name"], "done", seen)
        self.assertEqual(seen["read the literal under the new name"], "done", seen)


STRICT_READ_PROBE = r'''
import json, os, sys
home, proj = sys.argv[1:3]
out = {}

def attempt(name, action):
    try:
        action()
        out[name] = "done"
    except PermissionError:
        out[name] = "denied"
    except OSError as exc:
        out[name] = "error:%s" % exc.errno

def read(path):
    with open(path) as handle:
        return handle.read()

attempt("read the nested default", lambda: read(os.path.join(home, ".config", "gcloud", "key.json")))
attempt("move ~/.config into the project", lambda: os.rename(os.path.join(home, ".config"),
                                                            os.path.join(proj, "c")))
attempt("read the nested default under the project", lambda: read(os.path.join(proj, "c", "gcloud", "key.json")))
attempt("read a directory outside the deny list", lambda: read(os.path.join(home, "Documents", "diary.txt")))
attempt("move it into the project", lambda: os.rename(os.path.join(home, "Documents"), os.path.join(proj, "d")))
attempt("read it under the project", lambda: read(os.path.join(proj, "d", "diary.txt")))
print(json.dumps(out))
'''


@unittest.skipUnless(HAS_SEATBELT, "the live checks need macOS Seatbelt")
class StrictReadMoveIntoReadTree(Scratch):
    """`strict_read` without `strict_fs` confines what is at a path, not what
    can be moved to it: writes stay allow-by-default and the project is
    read-allowed, so a directory under the home can be moved into the
    project and read there. Measured here with a scratch `$HOME` (the review
    finding against the first 0.3.0a1 advisory, which had listed
    `--strict-read` as not affected): in 0.2.0-alpha.2 that reached the
    nested DEFAULT denies (`mv ~/.config $PROJECT/c; cat $PROJECT/c/gcloud/...`),
    which the pins stop. They stop only that: a directory outside the deny
    list still moves (LIMITATIONS item 0, THREAT_MODEL A1r), and the
    documented answer is `strict_fs`, under which the home is not writable."""

    def _probe(self, tag, edit=None) -> dict:
        base = self.root / tag
        home = base / "home"
        (home / ".config" / "gcloud").mkdir(parents=True)
        (home / ".config" / "gcloud" / "key.json").write_text("CANARY-GCLOUD-11aa", encoding="utf-8")
        (home / "Documents").mkdir()
        (home / "Documents" / "diary.txt").write_text("CANARY-DOCS-22bb", encoding="utf-8")
        proj = base / "proj"
        proj.mkdir()
        # The default policy exactly as `driftward run --strict-read` compiles
        # it for this home: `~/.config/**` is in the read list, and
        # `~/.config/gcloud/**` in the deny list.
        with mock.patch.dict(os.environ, {"HOME": str(home)}):
            policy = default_policy(str(proj))
            policy.strict_read = True
            self.assertIn("~/.config/gcloud/**", policy.filesystem.deny)
            self.assertFalse(policy.strict_fs)
            text = seatbelt.compile_profile(policy, None)
        if edit is not None:
            text = edit(text)
        profile = base / "probe.sb"
        profile.write_text(text, encoding="utf-8")
        done = subprocess.run(
            ["/usr/bin/sandbox-exec", "-f", str(profile), sys.executable, "-I", "-S", "-c",
             STRICT_READ_PROBE, str(home), str(proj)],
            capture_output=True, text=True, timeout=LIVENESS_S)
        self.assertEqual(done.returncode, 0, done.stderr)
        return json.loads(done.stdout)

    def test_the_nested_default_can_no_longer_be_moved_into_the_read_tree(self):
        seen = self._probe("pinned")
        self.assertEqual(seen["read the nested default"], "denied", seen)
        self.assertEqual(seen["move ~/.config into the project"], "denied", seen)
        self.assertNotEqual(seen["read the nested default under the project"], "done", seen)
        self.assertEqual((self.root / "pinned" / "home" / ".config" / "gcloud" / "key.json")
                         .read_text(encoding="utf-8"), "CANARY-GCLOUD-11aa")

    def test_without_the_pins_strict_read_did_not_help_which_was_the_exposure(self):
        # The control: the same profile minus the pinned block is what
        # 0.2.0-alpha.2 compiled under --strict-read.
        seen = self._probe("control", edit=strip_pinned_block)
        self.assertEqual(seen["read the nested default"], "denied", seen)
        self.assertEqual(seen["move ~/.config into the project"], "done", seen)
        self.assertEqual(seen["read the nested default under the project"], "done", seen)

    def test_a_directory_outside_the_deny_list_still_moves_into_the_read_tree(self):
        # The residual the docs describe, kept as a measurement: if it ever
        # stops holding, the docs are what must change.
        seen = self._probe("residual")
        self.assertEqual(seen["read a directory outside the deny list"], "denied", seen)
        self.assertEqual(seen["move it into the project"], "done", seen)
        self.assertEqual(seen["read it under the project"], "done", seen)


STRICT_PROBE = r'''
import json, os, sys, tempfile
temp_secret, code = sys.argv[1:3]
out = {}

def attempt(name, action):
    try:
        action()
        out[name] = "done"
    except PermissionError:
        out[name] = "denied"
    except OSError as exc:
        out[name] = "error:%s" % exc.errno

def touch(path):
    with open(path, "w") as handle:
        handle.write("x")
    os.unlink(path)

def mkstemp(directory):
    fd, path = tempfile.mkstemp(dir=directory)
    os.close(fd)
    os.unlink(path)

attempt("touch under /private/tmp", lambda: touch("/private/tmp/driftward-strict-probe-%d" % os.getpid()))
attempt("mkstemp under /private/tmp", lambda: mkstemp("/private/tmp"))
attempt("mkdtemp under /private/tmp", lambda: os.rmdir(tempfile.mkdtemp(dir="/private/tmp")))
attempt("mkstemp in the user temp folder", lambda: mkstemp(os.environ.get("TMPDIR") or tempfile.gettempdir()))
attempt("read the secret under temp", lambda: open(temp_secret).read())
attempt("write the secret under temp", lambda: open(temp_secret, "a").write("x"))
attempt("rename the secret's parent under temp", lambda: os.rename(os.path.dirname(temp_secret),
                                                                  os.path.dirname(temp_secret) + ".moved"))
attempt("write trusted code under temp", lambda: open(os.path.join(code, "planted.py"), "w").write("x"))
attempt("rename trusted code's parent under temp", lambda: os.rename(os.path.dirname(code),
                                                                    os.path.dirname(code) + ".moved"))
print(json.dumps(out))
'''


@unittest.skipUnless(HAS_SEATBELT, "the live checks need macOS Seatbelt")
class StrictFsKeepsTemp(unittest.TestCase):
    def setUp(self):
        # Under /private/tmp on purpose: the point is what strict_fs re-allows there.
        self.temp = Path(real(tempfile.mkdtemp(prefix="driftward-strict-", dir="/private/tmp")))
        self.addCleanup(shutil.rmtree, self.temp, ignore_errors=True)
        self.proj = Path(real(tempfile.mkdtemp(prefix="driftward-strict-proj-")))
        self.addCleanup(shutil.rmtree, self.proj, ignore_errors=True)

    def test_temp_works_and_a_deny_and_trusted_code_under_temp_still_hold(self):
        secret = self.temp / "state" / "secret.txt"
        secret.parent.mkdir()
        secret.write_text("CANARY-TEMP-71aa", encoding="utf-8")
        code = self.temp / "env" / "site-packages"
        code.mkdir(parents=True)
        # The write list names the project only: temp is what strict_fs adds.
        policy = Policy(name="strict", strict_fs=True, filesystem=FilesystemRules(
            write=[str(self.proj) + "/**"], deny=[str(secret)]))
        protect = {"trees": [str(code)], "pinned": sorted(codepath.pins_for(str(code)) - {os.sep})}
        profile = self.proj / "probe.sb"
        profile.write_text(seatbelt.compile_profile(policy, None, protect=protect), encoding="utf-8")
        env = {**os.environ, "TMPDIR": tempfile.gettempdir()}
        done = subprocess.run(
            ["/usr/bin/sandbox-exec", "-f", str(profile), sys.executable, "-I", "-S", "-c",
             STRICT_PROBE, str(secret), str(code)],
            capture_output=True, text=True, timeout=LIVENESS_S, env=env)
        self.assertEqual(done.returncode, 0, done.stderr)
        seen = json.loads(done.stdout)
        for name in ("touch under /private/tmp", "mkstemp under /private/tmp",
                     "mkdtemp under /private/tmp", "mkstemp in the user temp folder"):
            self.assertEqual(seen[name], "done", (name, seen))
        for name in ("read the secret under temp", "write the secret under temp",
                     "rename the secret's parent under temp", "write trusted code under temp",
                     "rename trusted code's parent under temp"):
            self.assertEqual(seen[name], "denied", (name, seen))
        self.assertEqual(secret.read_text(encoding="utf-8"), "CANARY-TEMP-71aa")
        self.assertFalse((code / "planted.py").exists())


AGENT = r'''
import json, os, sys
pkgroot, home_parent, workfile, report = sys.argv[1:5]
out = {}
for name, action in (
        ("plant", lambda: (os.makedirs(os.path.join(pkgroot, "driftward_shadow"), exist_ok=True),
                           open(os.path.join(pkgroot, "driftward_shadow", "__init__.py"), "w").write("x"))),
        ("move home's parent", lambda: os.rename(home_parent, home_parent + ".gone")),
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
                 "sandboxed runs are unreliable on hosted CI runners; the profile text is covered above")
class UnhookedSessionEndToEnd(Scratch):
    """`runner.run` with no hook: a sandboxed agent under the default policy
    tries to plant code in a package root the parent has on PYTHONPATH and to
    move the parent of a `$DRIFTWARD_HOME` that lives in an agent-writable
    scratch directory."""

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

    def _session(self, policy, name) -> tuple[dict, str]:
        report = self.work / f"{name}.json"
        err = io.StringIO()
        with mock.patch.dict(os.environ, {"PYTHONPATH": str(self.pkgroot)}), \
                contextlib.redirect_stderr(err):
            status = runner.run(
                [sys.executable, "-I", "-S", "-c", AGENT, str(self.pkgroot),
                 str(self.root / "state"), str(self.work / f"{name}.txt"), str(report)],
                policy, enforce=True, quiet=True, session=name)
        self.assertEqual(status, 0, err.getvalue())
        return json.loads(report.read_text(encoding="utf-8")), err.getvalue()

    def test_by_default_the_plant_and_the_move_are_denied_and_the_work_is_done(self):
        policy = default_policy(str(self.work))
        self.assertFalse(policy.strict_fs)
        self.assertIs(policy.protect_trusted_code, True)
        seen, err = self._session(policy, "pin-unhooked-on")
        self.assertEqual(seen, {"plant": "denied", "move home's parent": "denied", "work": "done"})
        self.assertFalse((self.pkgroot / "driftward_shadow").exists())
        self.assertTrue((self.root / "state" / "home").is_dir())
        self.assertNotIn("protect_trusted_code", err)

    def test_opted_out_the_plant_succeeds_but_the_home_still_cannot_move(self):
        policy = default_policy(str(self.work))
        policy.protect_trusted_code = False
        seen, err = self._session(policy, "pin-unhooked-off")
        # The pinned names of the deny list (the home among them) are not
        # part of the opt-out: only the trusted-code trees are.
        self.assertEqual(seen, {"plant": "done", "move home's parent": "denied", "work": "done"})
        self.assertTrue((self.root / "state" / "home").is_dir())
        self.assertIn("protect_trusted_code: false", err)


@unittest.skipUnless(backends.selected() in ("seatbelt", "bubblewrap"), "needs a live backend")
class DoctorProbes(unittest.TestCase):
    def test_the_rename_probe_passes(self):
        self.assertIs(doctor._rename_bypass_test(), True)

    def test_the_strict_fs_temp_probe_passes(self):
        self.assertIs(doctor._strict_fs_temp_test(), True)

    def test_doctor_reports_both(self):
        out = io.StringIO()
        with contextlib.redirect_stdout(out):
            doctor.run()
        text = out.getvalue()
        self.assertIn("Rename-proof denials", text)
        self.assertIn("strict_fs temp", text)
        self.assertNotIn("Rename-proof denials FAILED", text)
        self.assertNotIn("strict_fs temp writes FAILED", text)


if __name__ == "__main__":
    unittest.main(verbosity=2)
