"""Registered agent definitions for the broker's `delegate` op.

A definition is a snapshot taken before the top-level agent starts: a label and
the exact argument vector a delegated agent session runs. The broker launches
only definitions registered this way, so the `delegate` op cannot become a
general process-launch primitive: a sandboxed caller names a registration, it
never supplies a command, a shell string, an environment or a policy.

What a definition deliberately does not carry:

* no policy and no environment names. A delegated session runs under the
  delegating session's configured policy and environment allow-list, so a
  delegation can never reach a host, a path or a variable its caller could
  not. Comparing two policies for containment would need path-glob and
  host-pattern containment, which Driftward does not attempt.
* no file digest. The definition pins strings, not file content: a hash
  checked before the spawn would race with any writer inside a sandbox that
  may write the file. Running caller-chosen code in the child yields the
  caller's own sandbox, so this is not an escalation, but the name is the
  label of a registration and not evidence of which code ran.

Driftward does not interpret tokens or authority here either. The digest below
exists so a hook and a log can name a definition exactly.
"""

from __future__ import annotations

import hashlib
import re
from dataclasses import dataclass

from . import crypto

# Lower case only: the name becomes part of a principal and of file names, and
# the default macOS file system folds case.
NAME_PATTERN = re.compile(r"[a-z0-9][a-z0-9._-]{0,63}")
MAX_ARGS = 64
MAX_ARG_CHARS = 4096


def checked_args(value, label: str, *, allow_empty: bool, allow_empty_items: bool) -> tuple[str, ...]:
    """`value` as a tuple of argument strings, or ValueError.

    One rule for a registered argv and for request-supplied extra arguments,
    because both end up in the same exec vector:

    * a list or tuple, never a bare string (a string would be split into
      characters and "rm -rf" would become seven arguments nobody wrote);
    * at most 64 items of at most 4,096 characters, so one request cannot
      build an argument vector the kernel refuses half-way through a launch;
    * no NUL (the C boundary would truncate the argument there, so what ran
      would differ from what was recorded and digested);
    * encodable as UTF-8 (a lone surrogate has no byte form, cannot be
      digested, and would fail inside the launch instead of before it).
    """
    if isinstance(value, (str, bytes)) or not isinstance(value, (list, tuple)):
        raise ValueError(f"{label} must be a list of strings")
    if len(value) > MAX_ARGS:
        raise ValueError(f"{label} has more than {MAX_ARGS} entries")
    if not value and not allow_empty:
        raise ValueError(f"{label} must not be empty")
    for item in value:
        if not isinstance(item, str):
            raise ValueError(f"{label} must be a list of strings")
        if not item and not allow_empty_items:
            raise ValueError(f"{label} must not contain an empty string")
        if len(item) > MAX_ARG_CHARS:
            raise ValueError(f"{label} has an entry longer than {MAX_ARG_CHARS} characters")
        if "\x00" in item:
            raise ValueError(f"{label} must not contain NUL")
        try:
            item.encode("utf-8")
        except UnicodeEncodeError:
            raise ValueError(f"{label} has an entry that is not valid Unicode") from None
    return tuple(value)


@dataclass(frozen=True)
class AgentDefinition:
    """One registered delegate: `name` runs `argv`, optionally with extra arguments.

    Invariants (enforced in `__post_init__`, ValueError otherwise):

    * `name` matches `[a-z0-9][a-z0-9._-]{0,63}` exactly (no path separator,
      no upper case, no trailing newline);
    * `argv` is 1 to 64 non-empty strings (see `checked_args`), stored as a
      tuple so a registration cannot be edited after it was digested;
    * `allow_extra_args` is a real bool. It is off by default: appended
      arguments are chosen by the sandboxed caller, and for most programs an
      argument is enough to choose what runs (`python3 x.py` vs `python3 -c`).
    """

    name: str
    argv: tuple[str, ...]
    allow_extra_args: bool = False

    def __post_init__(self):
        if not isinstance(self.name, str) or not NAME_PATTERN.fullmatch(self.name):
            raise ValueError("agent definition name must match [a-z0-9][a-z0-9._-]{0,63}")
        object.__setattr__(self, "argv", checked_args(
            self.argv, "agent definition argv", allow_empty=False, allow_empty_items=False))
        if not isinstance(self.allow_extra_args, bool):
            raise ValueError("agent definition allow_extra_args must be a boolean")

    @property
    def definition_sha256(self) -> str:
        """sha256 over the canonical JSON of {name, argv, allow_extra_args}.

        Canonical JSON (RFC 8785 for this subset), not `json.dumps`: the digest
        is compared by other implementations (a hook pins it), so there must
        be exactly one byte string per definition.
        """
        return hashlib.sha256(crypto.canonical_json({
            "name": self.name, "argv": list(self.argv),
            "allow_extra_args": self.allow_extra_args,
        })).hexdigest()

    def summary(self) -> dict:
        """What a delegate hook sees: plain data, argv as a list."""
        return {"name": self.name, "argv": list(self.argv),
                "allow_extra_args": self.allow_extra_args,
                "definition_sha256": self.definition_sha256}

    def to_grant(self) -> dict:
        """The form stored in an agent grant (private, mode 0600, under DRIFTWARD_HOME)."""
        return self.summary()

    @classmethod
    def from_grant(cls, value: dict) -> "AgentDefinition":
        """Rebuild a definition from a grant and re-check its digest.

        The digest is recomputed from the members, never trusted as written:
        a grant whose argv was edited without the digest (or the reverse) is
        refused, exactly as `McpServer.from_grant` refuses an edited server.
        """
        if not isinstance(value, dict):
            raise ValueError("agent grant definition must be an object")
        definition = cls(name=value.get("name"), argv=value.get("argv"),
                         allow_extra_args=value.get("allow_extra_args", False))
        expected = value.get("definition_sha256")
        if not isinstance(expected, str) or expected != definition.definition_sha256:
            raise ValueError("agent grant definition digest does not match")
        return definition


def checked_definitions(value) -> list[AgentDefinition]:
    """A list of `AgentDefinition` with unique names, or ValueError.

    Unique because the name is the only thing a request can say: two
    registrations under one name would make "which argv runs" depend on
    iteration order.
    """
    if not isinstance(value, (list, tuple)):
        raise ValueError("agent_defs must be a list of AgentDefinition")
    seen: set[str] = set()
    for item in value:
        if not isinstance(item, AgentDefinition):
            raise ValueError("agent_defs must be a list of AgentDefinition")
        if item.name in seen:
            raise ValueError(f"agent definition {item.name!r} is registered twice")
        seen.add(item.name)
    return list(value)
