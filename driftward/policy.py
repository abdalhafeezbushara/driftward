"""Driftward policy model and loader.

A policy is a small declarative document describing what an agent may touch:
filesystem read/write/deny globs, network allow/deny hosts, denied processes,
and what to do on a violation. To keep Driftward dependency-free, policies are
written in a minimal YAML subset that the loader below parses with the standard
library only. JSON policies are also accepted.

Design choices that matter:
  * Deny always wins over allow. A path or host that matches both is denied.
  * Filesystem paths are expanded (~, $VARS) and canonicalized to real paths
    at compile time, because macOS Seatbelt evaluates the real path and /tmp,
    /var, and /etc are all symlinks. Skipping this silently defeats every rule.
"""

from __future__ import annotations

import json
import os
import re
from dataclasses import dataclass, field, asdict, replace
from pathlib import Path


class PolicyError(ValueError):
    """Raised when a policy document is malformed."""


@dataclass
class FilesystemRules:
    read: list[str] = field(default_factory=list)
    write: list[str] = field(default_factory=list)
    deny: list[str] = field(default_factory=list)


@dataclass
class NetworkRules:
    allow: list[str] = field(default_factory=list)
    deny: list[str] = field(default_factory=list)
    deny_all_other: bool = True
    # Reject loopback, private, link-local, reserved, and multicast destinations
    # even when their hostname is allowed. Opt in only for an internal service.
    allow_private: bool = False


@dataclass
class ProcessRules:
    deny: list[str] = field(default_factory=list)


@dataclass
class Policy:
    name: str = "unnamed"
    description: str = ""
    filesystem: FilesystemRules = field(default_factory=FilesystemRules)
    network: NetworkRules = field(default_factory=NetworkRules)
    process: ProcessRules = field(default_factory=ProcessRules)
    # block+receipt | warn
    on_violation: str = "block+receipt"
    # When true, deny ALL filesystem writes except the write allow-list (instead
    # of the default allow-writes-but-deny-secrets). Stricter; opt-in because it
    # can break agents that write to unexpected caches.
    strict_fs: bool = False
    # When true, confine READS: deny everything under the user's home except the
    # read allow-list (project + agent config). System paths stay readable so the
    # agent still works. This is what makes `filesystem.read` actually enforced —
    # the agent can no longer read ~/Documents, other projects, browser data, etc.
    strict_read: bool = False
    # Extra environment-variable NAMES to pass through to the child, on top of a
    # safe base set. Everything not on the base set or here is scrubbed, so shell
    # secrets (AWS_*, GITHUB_TOKEN, DB creds) never reach the agent by default.
    env_allow: list[str] = field(default_factory=list)
    # Opaque, tool-owned configuration keyed by tool name (e.g. "signetward").
    # Driftward never interprets it, but it is part of to_dict and therefore of
    # policy_sha256: a change to what a layer built on Driftward enforces must
    # show up as a policy change in the session log, not hide beside it.
    extensions: dict = field(default_factory=dict)
    # Write-protect the Python environment the trusted parent runs from (the
    # interpreter, its site-packages, every module-path entry, the user site)
    # in every enforced session, whatever the write rules say; see
    # driftward/codepath.py. On by default because an agent that can write
    # that code runs outside the sandbox on the next launch and reads the
    # signing key. The one known cost: the agent cannot `pip install` into
    # the environment that holds Driftward (give Driftward its own venv or
    # pipx). `false` is the opt-out for an unhooked session; a session with a
    # hook keeps the protection and says so. Like `extensions`, omitted from
    # to_dict() when it has its default, so every existing policy_sha256 is
    # unchanged; the opt-out is digested, since it changes what is enforced.
    # `loads` accepts exactly true/false (a bool, or that word in any case)
    # and refuses anything else with a PolicyError: a value that loaded as
    # the opt-out by accident would start the session unprotected.
    protect_trusted_code: bool = True

    def to_dict(self) -> dict:
        """The policy as plain data; this is what policy_sha256 digests.

        An empty `extensions` and a `protect_trusted_code` that is on are
        omitted rather than written: the digest of a policy that has neither
        must stay what it was before the fields existed, or every signed
        baseline would report an identity change on upgrade without a single
        policy edit. Only the exact value True is the default; anything else
        is written out and digested.
        """
        data = asdict(self)
        if not data["extensions"]:
            del data["extensions"]
        if data["protect_trusted_code"] is True:
            del data["protect_trusted_code"]
        return data


# The credentials and key material a coding agent should never need to read.
# These become deny rules in every default policy; a user can override, but
# they must do so explicitly.
DEFAULT_SECRET_DENY = [
    "~/.ssh/**",
    "~/.aws/**",
    "~/.gnupg/**",
    "~/.config/gcloud/**",
    "~/.kube/**",
    "~/.docker/config.json",
    "~/.netrc",
    "~/.npmrc",
    "~/.pypirc",
    "~/.git-credentials",
    "**/.env",
    "**/.env.*",
    "~/Library/Keychains/**",
]

# The macOS login keychain. Denied by default (it holds every app's saved
# passwords and tokens), but some agents store their OWN login session here and
# cannot authenticate without it — cursor-agent is the known case. For those we
# open exactly this path and nothing else; see apply_keychain below.
KEYCHAIN_GLOB = "~/Library/Keychains/**"


def apply_keychain(policy: Policy, allow: bool) -> Policy:
    """Return a copy of ``policy`` with macOS Keychain access toggled.

    Driftward denies the keychain by default so an agent can't read the user's other
    saved secrets. But an agent that keeps its *own* login session in the keychain
    (cursor-agent) then can't authenticate at all. ``allow=True`` removes the
    keychain from the deny-list and adds it to the read/write allow-lists so the
    agent reaches it even under ``--strict-read``/``--strict-fs``; everything else
    in the secret deny-list (``~/.ssh``, ``~/.aws``, ``.env`` …) still stands.
    ``allow=False`` re-seals it. Idempotent either way.
    """
    fs = policy.filesystem
    deny = [d for d in fs.deny if d != KEYCHAIN_GLOB]
    read = [r for r in fs.read if r != KEYCHAIN_GLOB]
    write = [w for w in fs.write if w != KEYCHAIN_GLOB]
    if allow:
        read.append(KEYCHAIN_GLOB)
        write.append(KEYCHAIN_GLOB)
    else:
        deny.append(KEYCHAIN_GLOB)
    return replace(policy, filesystem=replace(fs, deny=deny, read=read, write=write))


def keychain_allowed(policy: Policy) -> bool:
    """True when the effective policy does NOT deny the macOS Keychain."""
    return not any("Library/Keychains" in d for d in policy.filesystem.deny)


def default_policy(workdir: str | os.PathLike[str] | None = None) -> Policy:
    """A sensible starting policy: work in the project dir, reach common
    developer hosts, never read credential stores, never spawn credential CLIs."""
    workdir = str(workdir or os.getcwd())
    return Policy(
        name="default",
        description="Driftward default: project-scoped filesystem, allow-listed egress, secrets denied.",
        filesystem=FilesystemRules(
            # Generous enough that --strict-read still lets an agent run: the
            # project, plus the common per-user config/cache dirs tools read.
            read=[workdir + "/**", "~/.gitconfig", "~/.config/**", "~/.cache/**",
                  "~/.local/**", "~/.npm/**", "~/.npm-global/**", "~/.nvm/**", "~/.pyenv/**",
                  "~/.rustup/**", "~/.cargo/**"],
            write=[workdir + "/**", "/tmp/**", "/private/tmp/**"],
            deny=list(DEFAULT_SECRET_DENY),
        ),
        network=NetworkRules(
            allow=[
                "api.anthropic.com",
                "github.com",
                "*.githubusercontent.com",
                "registry.npmjs.org",
                "pypi.org",
                "files.pythonhosted.org",
            ],
            deny=[],
            deny_all_other=True,
            allow_private=False,
        ),
        process=ProcessRules(deny=["ssh", "scp", "aws", "gcloud", "kubectl"]),
        on_violation="block+receipt",
    )


# --------------------------------------------------------------------------
# Minimal YAML-subset parser (stdlib only).
#
# Supported:
#   key: value
#   nested mappings by two-space indentation
#   lists as "- item" lines or inline [a, b, c]
#   booleans true/false, quoted or bare scalars, "# comments"
# This is intentionally small: policies are simple, and we refuse to add a
# third-party dependency for them. Anything more exotic should be JSON.
# --------------------------------------------------------------------------

_INLINE_LIST = re.compile(r"^\[(.*)\]$")


def _coerce(scalar: str):
    s = scalar.strip()
    if s == "":
        return ""
    if (s[0] == s[-1]) and s[0] in ("'", '"') and len(s) >= 2:
        return s[1:-1]
    low = s.lower()
    if low == "true":
        return True
    if low == "false":
        return False
    if low in ("null", "~", "none"):
        return None
    m = _INLINE_LIST.match(s)
    if m:
        inner = m.group(1).strip()
        if not inner:
            return []
        return [_coerce(part) for part in _split_top(inner)]
    return s


def _split_top(inner: str) -> list[str]:
    """Split a comma list, respecting quotes."""
    out, buf, quote = [], [], None
    for ch in inner:
        if quote:
            buf.append(ch)
            if ch == quote:
                quote = None
        elif ch in ("'", '"'):
            quote = ch
            buf.append(ch)
        elif ch == ",":
            out.append("".join(buf))
            buf = []
        else:
            buf.append(ch)
    if buf:
        out.append("".join(buf))
    return [p.strip() for p in out]


def _strip_comment(line: str) -> str:
    quote = None
    for i, ch in enumerate(line):
        if quote:
            if ch == quote:
                quote = None
        elif ch in ("'", '"'):
            quote = ch
        elif ch == "#":
            return line[:i]
    return line


def _parse_mini_yaml(text: str):
    # Build a list of (indent, key, value_or_None, is_list_item) then nest.
    lines = []
    for raw in text.splitlines():
        stripped = _strip_comment(raw).rstrip()
        if not stripped.strip():
            continue
        indent = len(stripped) - len(stripped.lstrip(" "))
        lines.append((indent, stripped.strip()))

    pos = 0

    def parse_block(min_indent: int):
        nonlocal pos
        # Decide: is this a list block or a mapping block?
        if pos >= len(lines):
            return {}
        indent, content = lines[pos]
        if content.startswith("- "):
            result_list = []
            while pos < len(lines):
                indent, content = lines[pos]
                if indent < min_indent or not content.startswith("- "):
                    break
                item = content[2:].strip()
                pos += 1
                result_list.append(_coerce(item))
            return result_list

        result_map = {}
        while pos < len(lines):
            indent, content = lines[pos]
            if indent < min_indent:
                break
            if ":" not in content:
                raise PolicyError(f"expected 'key: value', got: {content!r}")
            key, _, val = content.partition(":")
            key = key.strip()
            val = val.strip()
            pos += 1
            if val == "":
                # nested block belongs to this key
                child_indent = lines[pos][0] if pos < len(lines) else min_indent
                if pos < len(lines) and child_indent > indent:
                    result_map[key] = parse_block(child_indent)
                else:
                    result_map[key] = None
            else:
                result_map[key] = _coerce(val)
        return result_map

    return parse_block(0)


def _as_list(v) -> list[str]:
    if v is None:
        return []
    if isinstance(v, list):
        return [str(x) for x in v]
    return [str(v)]


def loads(text: str) -> Policy:
    """Parse a policy from YAML-subset or JSON text."""
    text = text.strip()
    if not text:
        raise PolicyError("empty policy document")
    data = json.loads(text) if text[0] in "{[" else _parse_mini_yaml(text)
    if not isinstance(data, dict):
        raise PolicyError("policy must be a mapping at the top level")

    fs = data.get("filesystem") or {}
    net = data.get("network") or {}
    proc = data.get("process") or {}
    if not isinstance(fs, dict) or not isinstance(net, dict) or not isinstance(proc, dict):
        raise PolicyError("filesystem/network/process must be mappings")

    on_violation = str(data.get("on_violation", "block+receipt"))
    if on_violation not in ("block+receipt", "warn", "ask"):
        raise PolicyError(
            f"invalid on_violation: {on_violation!r} (use 'block+receipt', 'warn', or 'ask')")

    # Preserved verbatim: no coercion, no key filtering. Only the shape is
    # checked, because a scalar here is a mistake that would otherwise be
    # digested silently as somebody's configuration.
    extensions = data.get("extensions")
    if extensions is None:
        extensions = {}
    if not isinstance(extensions, dict):
        raise PolicyError("extensions must be a mapping")

    deny_all = net.get("deny_all_other", True)

    def flag(name: str, default: bool) -> bool:
        # Exactly true or false: a bool (JSON, or the YAML words), or that
        # word as a string in any case. Everything else is refused, not
        # coerced. For a field whose false value weakens the session, `1`,
        # `yes`, `on`, `off` or a typo loaded as False would be fail-open:
        # the session would start without the protection, and the one
        # stderr line would be all there is to show for it. (`strict_fs`
        # and `strict_read` keep their older coercion for now; there a typo
        # weakens the session the same way and is a separate change.)
        value = data.get(name, default)
        if isinstance(value, bool):
            return value
        if isinstance(value, str) and value.strip().lower() in ("true", "false"):
            return value.strip().lower() == "true"
        raise PolicyError(f"{name} must be true or false, got {value!r}")

    return Policy(
        name=str(data.get("name", "unnamed")),
        description=str(data.get("description", "")),
        filesystem=FilesystemRules(
            read=_as_list(fs.get("read")),
            write=_as_list(fs.get("write")),
            deny=_as_list(fs.get("deny")),
        ),
        network=NetworkRules(
            allow=_as_list(net.get("allow")),
            deny=_as_list(net.get("deny")),
            deny_all_other=bool(deny_all) if isinstance(deny_all, bool) else str(deny_all).lower() != "false",
            allow_private=(bool(net.get("allow_private", False))
                           if isinstance(net.get("allow_private", False), bool)
                           else str(net.get("allow_private")).lower() == "true"),
        ),
        process=ProcessRules(deny=_as_list(proc.get("deny"))),
        on_violation=on_violation,
        strict_fs=bool(data.get("strict_fs", False)) if isinstance(data.get("strict_fs", False), bool)
        else str(data.get("strict_fs")).lower() == "true",
        strict_read=bool(data.get("strict_read", False)) if isinstance(data.get("strict_read", False), bool)
        else str(data.get("strict_read")).lower() == "true",
        env_allow=_as_list(data.get("env_allow")),
        extensions=extensions,
        protect_trusted_code=flag("protect_trusted_code", True),
    )


def load(path: str | os.PathLike[str]) -> Policy:
    return loads(Path(path).read_text(encoding="utf-8"))


def _yaml_list(items: list[str], indent: str) -> str:
    if not items:
        return " []"
    return "\n" + "\n".join(f"{indent}- {v}" for v in items)


_BARE_SCALAR = re.compile(r"^[A-Za-z0-9_./*~@+=-]+$")


def _yaml_scalar(value) -> str:
    """One scalar that `_coerce` reads back as the same value.

    Everything written here round-trips exactly, or is refused: the
    extensions block is digested into policy_sha256, so a value that came back
    retyped would change a policy's identity on a plain rewrite. The subset
    reads only strings, booleans and null (numbers come back as strings and
    there are no escapes), so numbers and strings holding a quote or a
    newline raise PolicyError and point at the JSON format, which carries
    every JSON value verbatim.
    """
    if value is True or value is False:
        return "true" if value else "false"
    if value is None:
        return "null"
    if not isinstance(value, str):
        raise PolicyError(f"extensions value {value!r} cannot be written as YAML "
                          "(the subset has no numbers); use a JSON policy")
    if '"' in value or "'" in value or "\n" in value or "\r" in value:
        raise PolicyError("extensions strings with quotes or newlines need a JSON policy")
    if _BARE_SCALAR.match(value) and value.lower() not in ("true", "false", "null", "none", "~"):
        return value
    return f'"{value}"'


def _yaml_block(value: dict, indent: str) -> list[str]:
    """Nested mappings and scalar lists, the shapes the loader can nest.

    Only shapes that read back identical are written. An empty mapping has no
    spelling in the subset (`{}` would read back as the string "{}"), and a
    list may hold scalars only, so both are refused with PolicyError; JSON
    policies round-trip exactly and remain the route for anything richer.
    """
    lines = []
    for key, item in value.items():
        if (not isinstance(key, str) or not key.strip() or key != key.strip()
                or any(ch in key for ch in ':#"\'\n\r') or key.startswith("-")):
            raise PolicyError(f"extensions key {key!r} cannot be written as YAML; use a JSON policy")
        if isinstance(item, dict):
            if not item:
                raise PolicyError(f"extensions key {key!r} holds an empty mapping, which the "
                                  "YAML subset cannot express; use a JSON policy")
            lines.append(f"{indent}{key}:")
            lines.extend(_yaml_block(item, indent + "  "))
        elif isinstance(item, list):
            lines.append(f"{indent}{key}:" + _yaml_list([_yaml_scalar(v) for v in item], indent + "  "))
        else:
            lines.append(f"{indent}{key}: {_yaml_scalar(item)}")
    return lines


def to_yaml(policy: Policy) -> str:
    """Serialize a Policy back to the YAML subset the loader accepts.

    `extensions` is written too: dropping it would silently change the policy
    digest of whatever tool owns that block.
    """
    p = policy
    lines = [
        f"name: {p.name}",
    ]
    if p.description:
        lines.append(f"description: {p.description}")
    lines.append("")
    lines.append("filesystem:")
    lines.append("  read:" + _yaml_list(p.filesystem.read, "    "))
    lines.append("  write:" + _yaml_list(p.filesystem.write, "    "))
    lines.append("  deny:" + _yaml_list(p.filesystem.deny, "    "))
    lines.append("")
    lines.append("network:")
    lines.append("  allow:" + _yaml_list(p.network.allow, "    "))
    lines.append("  deny:" + _yaml_list(p.network.deny, "    "))
    lines.append(f"  deny_all_other: {'true' if p.network.deny_all_other else 'false'}")
    lines.append(f"  allow_private: {'true' if p.network.allow_private else 'false'}")
    lines.append("")
    lines.append("process:")
    lines.append("  deny:" + _yaml_list(p.process.deny, "    "))
    lines.append("")
    lines.append(f"on_violation: {p.on_violation}")
    if p.strict_fs:
        lines.append("strict_fs: true")
    if p.strict_read:
        lines.append("strict_read: true")
    if p.env_allow:
        lines.append("env_allow:" + _yaml_list(p.env_allow, "  "))
    if p.protect_trusted_code is not True:
        # Written only when it is the opt-out, as to_dict() digests it.
        lines.append("protect_trusted_code: false")
    if p.extensions:
        lines.append("")
        lines.append("extensions:")
        lines.extend(_yaml_block(p.extensions, "  "))
    return "\n".join(lines) + "\n"
