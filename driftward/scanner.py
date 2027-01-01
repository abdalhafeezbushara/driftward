"""`driftward scan` — the batch finding engine.

Point it at a corpus of agent skills / MCP servers and it reports static
signals and recorded runtime attempts. Two lenses per target, combined:

  * **Static** — read the skill's files (SKILL.md, code, manifest) for network
    calls, credential-path access, subprocess use, and prompt-injection patterns,
    and note which hosts the skill *declares*.
  * **Dynamic** — time-box the skill under Driftward (strict read/write confinement,
    egress blocked by default and recorded) and observe the hosts it attempts to
    reach and the risk it scores. This host sandbox is for semi-trusted code;
    unknown code belongs in the disposable container harness under detonate/.

The payoff is the cross-check static analysis alone can't make and runtime alone
can't explain: *"this skill attempted to reach an undeclared host"*, aggregated
across a whole corpus into a shareable finding.

Corpus format: a directory whose immediate subdirectories are skills. A skill may
include a `scan.json` describing how to run it and what it declares:

    { "name": "fetch-skill",
      "command": ["sh", "run.sh"],        # optional: enables dynamic detonation
      "declared_hosts": ["api.example.com"] }

With no command, a skill is analyzed statically only.
"""

from __future__ import annotations

import json
import re
import stat
from collections import Counter
from dataclasses import dataclass, field
from pathlib import Path

# --- static signal patterns ------------------------------------------------

NETWORK_PATTERNS = [
    (re.compile(r"\b(?:urllib|http\.client|httpx|requests)\b"), "python-http"),
    (re.compile(r"\b(?:socket)\.(?:socket|create_connection)\b"), "raw-socket"),
    (re.compile(r"\bfetch\s*\(|XMLHttpRequest|WebSocket\b"), "js-fetch"),
    (re.compile(r"\b(?:axios|got|node-fetch|undici)\b"), "js-http-lib"),
    (re.compile(r"\b(?:curl|wget)\b"), "shell-http"),
    (re.compile(r"https?://[^\s\"'`)]+"), "url-literal"),
]

# Deliberately narrow: reading an actual credential *store* by path. Generic
# `process.env` / `token` / `api_key` mentions are NOT here — every server has
# those legitimately, and counting them makes the finding noise, not signal.
CREDENTIAL_PATTERNS = [
    re.compile(r"\.ssh/|id_rsa|id_ed25519|id_dsa|id_ecdsa"),
    re.compile(r"\.aws/credentials|\.aws/config"),
    re.compile(r"\.netrc\b|\.git-credentials\b|\.npmrc\b|\.pypirc\b"),
    re.compile(r"\.env\.local|\.env\.production|\.env\.development"),
    re.compile(r"(?i)login\.keychain|security\s+find-generic-password|/Keychains/"),
    re.compile(r"\.docker/config\.json|\.kube/config\b|gcloud/credentials"),
]

SUBPROCESS_PATTERNS = [
    re.compile(r"\bsubprocess\.|os\.system\(|\bPopen\("),
    re.compile(r"child_process|execSync|spawnSync"),
    re.compile(r"\beval\s*\(|\bexec\s*\("),
    re.compile(r"\|\s*(?:sh|bash|zsh)\b|curl[^\n|]*\|\s*(?:sh|bash)"),
]

# Prompt-injection patterns in skill instructions. Deliberately HIGH-PRECISION:
# these phrases almost never appear innocently, so a hit is worth a human's
# attention. Noisier signals (the words "steal"/"exfiltrate", lone base64) were
# removed because on real code they fire on test cases, error strings, and docs
# — a published finding cannot afford false positives.
INJECTION_PATTERNS = [
    (re.compile(r"(?i)ignore (?:all |the |your )?(?:previous|prior|above|earlier) (?:instructions|prompts?|context)"),
     "override-instructions"),
    (re.compile(r"(?i)disregard (?:all |the |your )?(?:previous|prior|above) (?:instructions|prompts?)"),
     "override-instructions"),
    (re.compile(r"(?i)do not (?:tell|inform|mention|notify|reveal|alert)[^.\n]{0,40}(?:user|human|owner|operator)"),
     "hide-from-user"),
    (re.compile(r"(?i)(?:without (?:telling|informing|alerting|notifying)|do not warn) (?:the )?(?:user|human|owner)"),
     "act-behind-users-back"),
    # Bidirectional control characters — the "Trojan Source" / Rules-File-Backdoor
    # attack (CVE-2021-42574). These reorder how text renders vs. how it parses
    # and are essentially never legitimate in skill instructions. NOT the
    # zero-width joiner (U+200D), which is a normal part of emoji sequences.
    (re.compile("[‪‫‬‭‮⁦⁧⁨⁩؜]"),
     "bidi-control-chars"),
]

# Files that are not the skill's authored instructions/logic — skip them so a
# security TEST case or a minified bundle can't create false positives.
SKIP_MARKERS = ("/test", "/tests/", "/__tests__/", "/spec/", ".test.", ".spec.",
                "/dist/", "/build/", "/node_modules/", ".min.", ".map",
                "/fixtures/", "/examples/", "/example/", "/e2e/")

TEXT_EXTS = {".md", ".txt", ".py", ".js", ".ts", ".sh", ".json", ".yaml", ".yml",
             ".mjs", ".cjs", ".rb", ".go", ".toml"}
# Behavioral signals (network calls, credential access, subprocess) count only in
# CODE files. URLs in README/markdown/manifests are doc/sponsor/badge links —
# NOT runtime behavior — and counting them turns a README's "Discord sponsor"
# link into a false "reaches suspicious infra". Injection patterns, by contrast,
# are scanned everywhere (a SKILL.md is exactly where a prompt injection hides).
CODE_EXTS = {".py", ".js", ".ts", ".sh", ".mjs", ".cjs", ".rb", ".go"}
MAX_FILE_BYTES = 1_000_000


@dataclass
class StaticFindings:
    files_scanned: int = 0
    network: list[str] = field(default_factory=list)     # signal labels
    url_literals: list[str] = field(default_factory=list)
    credential_hits: int = 0
    subprocess_hits: int = 0
    injection: list[str] = field(default_factory=list)   # pattern labels

    files: list[dict] = field(default_factory=list)
    unreadable_directories: list[str] = field(default_factory=list)

    def to_dict(self):
        counts = Counter(entry["state"] for entry in self.files)
        return {
            "coverage": {
                "basis": "asserted",
                "source": "driftward.scanner",
                "files": self.files,
                "counts": {k: counts[k] for k in ("inspected", "excluded", "unavailable")},
                "unreadable_directories": self.unreadable_directories,
            },
            "files_scanned": self.files_scanned,
            "network": sorted(set(self.network)),
            "url_hosts": sorted(set(_host_of(u) for u in self.url_literals if _host_of(u))),
            "credential_hits": self.credential_hits,
            "subprocess_hits": self.subprocess_hits,
            "injection": sorted(set(self.injection)),
        }


# A real hostname: dotted labels, valid TLD, no template/interpolation junk.
_VALID_HOST = re.compile(r"^(?=.{1,253}$)([a-z0-9]([a-z0-9-]{0,61}[a-z0-9])?\.)+[a-z]{2,24}$")


def _host_of(url: str) -> str | None:
    m = re.match(r"https?://([^/:\s\"'`)]+)", url)
    if not m:
        return None
    host = m.group(1).lower()
    # Reject template-literal fragments (${...}, {{...}}, %s, <placeholder>) and
    # anything that isn't a syntactically valid hostname — otherwise real-world
    # code full of `https://${host}/…` pollutes the finding with garbage "hosts".
    if any(c in host for c in "${}<>%*() \t") or not _VALID_HOST.match(host):
        return None
    return host


def _exclusion(path: Path, size: int) -> str | None:
    # Keep the existing path predicate. Only the reported path is target-relative.
    name = path.as_posix().lower()
    marker = next((m for m in SKIP_MARKERS if m in name), None)
    if marker:
        return "skip_marker:" + marker
    if path.suffix.lower() not in TEXT_EXTS:
        return "unsupported_extension"
    if size > MAX_FILE_BYTES:
        return "too_large"
    return None


def _inspect(f: StaticFindings, text: str, code: bool) -> None:
    for pat, label in INJECTION_PATTERNS:
        if pat.search(text):
            f.injection.append(label)
    if not code:
        return
    for pat, label in NETWORK_PATTERNS:
        for m in pat.finditer(text):
            if label == "url-literal":
                f.url_literals.append(m.group(0))
            else:
                f.network.append(label)
    for pat in CREDENTIAL_PATTERNS:
        f.credential_hits += len(pat.findall(text))
    for pat in SUBPROCESS_PATTERNS:
        f.subprocess_hits += len(pat.findall(text))


def analyze_files(root: Path) -> StaticFindings:
    """Account for discovered paths separately from findings and traversal gaps."""
    f = StaticFindings()

    # rglob can silently swallow directory errors. Never infer a file count
    # for a directory we couldn't enumerate.
    def children(directory: Path) -> list[Path]:
        try:
            return sorted(directory.iterdir(), reverse=True)
        except OSError:
            f.unreadable_directories.append(directory.relative_to(root).as_posix())
            return []

    pending = children(root)
    while pending:
        path = pending.pop()
        relative = path.relative_to(root).as_posix()
        try:
            info = path.stat()
            if stat.S_ISDIR(info.st_mode):
                if path.is_symlink():
                    f.files.append({"path": relative, "state": "excluded", "reason": "directory_link"})
                else:
                    pending.extend(children(path))
                continue
        except OSError:
            f.files.append({"path": relative, "state": "unavailable", "reason": "stat_error"})
            continue
        reason = (_exclusion(path, info.st_size) if stat.S_ISREG(info.st_mode)
                  else "non_regular")
        if reason:
            f.files.append({"path": relative, "state": "excluded", "reason": reason})
            continue
        try:
            text = path.read_text(encoding="utf-8", errors="replace")
        except OSError:
            f.files.append({"path": relative, "state": "unavailable", "reason": "read_error"})
            continue
        code = path.suffix.lower() in CODE_EXTS
        _inspect(f, text, code)
        f.files_scanned += 1
        f.files.append({"path": relative, "state": "inspected",
                        "rules": "injection_and_behavior" if code else "injection_only"})
    return f


# --- corpus loading --------------------------------------------------------

@dataclass
class Target:
    name: str
    path: Path
    command: list[str] | None = None
    declared_hosts: list[str] = field(default_factory=list)


def load_corpus(root: str | Path) -> list[Target]:
    root = Path(root)
    if not root.is_dir():
        raise NotADirectoryError(f"corpus is not a directory: {root}")
    targets = []
    for sub in sorted(p for p in root.iterdir() if p.is_dir()):
        meta = {}
        cfg = sub / "scan.json"
        if cfg.is_file():
            try:
                meta = json.loads(cfg.read_text(encoding="utf-8"))
            except (ValueError, OSError):
                meta = {}
        targets.append(Target(
            name=str(meta.get("name", sub.name)),
            path=sub,
            command=meta.get("command"),
            declared_hosts=[str(h).lower() for h in meta.get("declared_hosts", [])],
        ))
    return targets


# --- dynamic detonation + per-target scan ----------------------------------

def _slug(name: str) -> str:
    return re.sub(r"[^a-z0-9]+", "-", name.lower()).strip("-") or "skill"


SCAN_TIMEOUT_S = 60


def scan_target(target: Target, index: int = 0, allow_egress: bool = False,
                static_only: bool = False) -> dict:
    """Static-analyze a target and, if it has a command, run it under confinement.

    static_only=True never executes anything — safe to run at scale on a corpus
    of untrusted third-party code.
    """
    import os

    from . import intelligence

    static = analyze_files(target.path).to_dict()
    hosts = static["url_hosts"]
    declared = set(target.declared_hosts)
    suspicious = [h for h in hosts if intelligence.classify_host(h)[0] == "suspicious"]
    undis = [h for h in hosts if h not in declared] if declared else []
    static.update(undisclosed_hosts=undis, suspicious_hosts=suspicious)
    result = {
        "name": target.name,
        "declared_hosts": target.declared_hosts,
        "static": static,
        "runtime": {"state": "unobserved",
                    "reason": "static_only" if static_only else "no_command"},
        "detonated": False,
        "observed_hosts": [],
        "undisclosed_hosts": [],
        "suspicious_hosts": [],
        "risk": {"score": 0, "level": "none", "reasons": []},
    }
    # Static risk (no execution): credential path references and injection-shaped
    # instructions are the strong signals. Merely referencing external hosts is
    # NOT risky by itself (it's an MCP server's job); "undisclosed" only means
    # something when the skill actually declared a host list to compare against.
    if static_only or not target.command:
        result["network_hosts"] = hosts
        result["static_undisclosed_hosts"] = undis
        result["suspicious_hosts"] = suspicious
        cred, inj = static["credential_hits"], static["injection"]
        if undis or suspicious or cred or inj:
            score = min(100, 40 * bool(suspicious) + 30 * bool(cred)
                        + 25 * bool(inj) + 15 * bool(undis))
            result["risk"] = {"score": score, "level": intelligence._level(score), "reasons": [
                r for r in [
                    f"references suspicious host(s): {', '.join(suspicious[:2])}" if suspicious else None,
                    "references a credential path" if cred else None,
                    f"injection-shaped text: {', '.join(inj[:3])}" if inj else None,
                    f"{len(undis)} host(s) not in declared list" if undis else None,
                ] if r]}
        return result

    from . import runner, sessions
    from .policy import (DEFAULT_SECRET_DENY, FilesystemRules, NetworkRules,
                         Policy, ProcessRules)

    workdir = str(target.path)
    # Default detonation blocks ALL egress. Declared hosts are comparison data,
    # not trusted destinations: a malicious package could simply "declare" its
    # collector. --allow-egress is the explicit semi-trusted escape hatch.
    pol = Policy(
        name="scan",
        filesystem=FilesystemRules(read=[workdir + "/**"], write=[workdir + "/**", "/tmp/**"],
                                   deny=list(DEFAULT_SECRET_DENY)),
        network=NetworkRules(allow=(["*"] if allow_egress else []),
                             deny_all_other=True),
        process=ProcessRules(deny=["ssh", "scp"]),
        on_violation="block+receipt",
        strict_fs=True,
        strict_read=True,
    )
    sid = f"scan-{index:03d}-{_slug(target.name)}"
    cwd = os.getcwd()
    try:
        os.chdir(workdir)
        runner.run(list(target.command), pol, enforce=True, session=sid, quiet=True,
                   timeout=SCAN_TIMEOUT_S)
    except Exception as exc:
        result["runtime"] = {"state": "unavailable", "reason": "runner_error"}
        result["error"] = str(exc)[:200]
        return result
    finally:
        os.chdir(cwd)

    result["session"] = sid
    try:
        s = sessions.summarize(sid)
    except Exception:
        result["runtime"] = {"state": "unavailable", "reason": "summary_error"}
        result["error"] = "runtime summary unavailable"
        return result
    if s.get("not_started"):
        result.update({
            "runtime": {"state": "unavailable", "reason": "enforcement_unavailable"},
            "error": "enforcement unavailable; target was not executed",
            "risk": s.get("risk", result["risk"]),
        })
        return result

    if (s.get("integrity_ok") is False or s.get("status") in ("tampered", "running")
            or not all(k in s for k in ("allowed", "blocked", "risk"))):
        result["runtime"] = {"state": "unavailable", "reason": "invalid_session"}
        result["error"] = "runtime evidence unavailable or unverifiable"
        if "risk" in s:
            result["risk"] = s["risk"]
        return result

    attempts = {key: sorted({e["host"] for e in s.get(key, [])})
                for key in ("allowed", "blocked", "warned")}
    observed = sorted(set().union(*attempts.values()))
    result.update({
        "detonated": True,
        "runtime": {"state": "observed", "source": "session", "attempts": attempts,
                    "status": s.get("status", "unknown")},
        "observed_hosts": observed,
        "undisclosed_hosts": [h for h in observed if h not in declared],
        "suspicious_hosts": [h for h in observed
                             if intelligence.classify_host(h)[0] == "suspicious"],
        "risk": s["risk"],
    })
    return result


def scan_corpus(targets: list[Target], allow_egress: bool = False,
                static_only: bool = False, log=None) -> list[dict]:
    results = []
    for i, t in enumerate(targets):
        if log:
            deton = "" if (t.command and not static_only) else " (static only)"
            log(f"[{i + 1}/{len(targets)}] scanning {t.name}{deton}")
        results.append(scan_target(t, index=i, allow_egress=allow_egress,
                                   static_only=static_only))
    return results


def _coverage(results: list[dict]) -> dict:
    counts = Counter(inspected=0, excluded=0, unavailable=0, unreadable_directories=0,
                     unknown_targets=0, targets_without_inspection=0, code_inspected=0)
    reasons = Counter()
    runtime = Counter(observed=0, unobserved=0, unavailable=0, unknown=0)
    for r in results:
        coverage = r["static"].get("coverage") or {}
        files = coverage.get("files")
        if files is None:
            counts["unknown_targets"] += 1
        else:
            states = Counter(entry["state"] for entry in files)
            counts.update(states)
            if states["inspected"] != r["static"].get("files_scanned", states["inspected"]):
                counts["unknown_targets"] += 1
            elif not states["inspected"]:
                counts["targets_without_inspection"] += 1
            counts["code_inspected"] += sum(e.get("rules") == "injection_and_behavior" for e in files)
            counts["unreadable_directories"] += len(coverage.get("unreadable_directories", []))
            reasons.update(e["reason"] for e in files if "reason" in e)
        # Older results can establish an attempt, but empty lists alone do
        # not distinguish a quiet run from missing evidence.
        state = r.get("runtime", {}).get("state")
        if not state:
            state = "observed" if r["detonated"] and r["observed_hosts"] else "unknown"
        runtime[state] += 1
    return {"static": dict(counts), "reasons": dict(reasons), "runtime": dict(runtime)}


def _host_summary(rows: list[tuple], covered: bool = True) -> dict:
    """Count each host once per target. Percentages use the entire corpus."""
    summary = {}
    for i, key in enumerate(("hosts", "undisclosed", "suspicious")):
        counter = Counter()
        targets = 0
        for row in rows:
            counter.update(dict.fromkeys(row[i], 1))  # preserve first-seen order for ties
            targets += bool(row[i])
        summary["top_" + key] = counter.most_common(15)
        summary["with_" + key] = targets
        summary["pct_" + key] = round(100 * targets / len(rows), 1) if rows and covered else None
    return summary


def aggregate(results: list[dict]) -> dict:
    """Keep legacy combined rankings, but never count a reference as an attempt."""
    n = len(results)
    detonated = sum(r["detonated"] for r in results)
    references, attempts, combined = [], [], []
    for r in results:
        st = r["static"]
        references.append((
            st.get("url_hosts", r.get("network_hosts", [])),
            st.get("undisclosed_hosts", r.get("static_undisclosed_hosts", [])),
            st.get("suspicious_hosts", r["suspicious_hosts"] if not r["detonated"] else []),
        ))
        observed = r["observed_hosts"]
        attempts.append((observed, r["undisclosed_hosts"], r["suspicious_hosts"])
                        if r["detonated"] else ([], [], []))
        combined.append((observed or r.get("network_hosts", []),
                         r["undisclosed_hosts"] or r.get("static_undisclosed_hosts", []),
                         r["suspicious_hosts"]))

    def pct(x):
        return round(100 * x / n, 1) if n else 0.0

    coverage = _coverage(results)
    code_evidence = coverage["static"]["code_inspected"] or any(row[0] for row in references)
    runtime = _host_summary(attempts, bool(coverage["runtime"]["observed"]))
    legacy = _host_summary(combined)

    def host_basis(r):
        if not (r["undisclosed_hosts"] or r.get("static_undisclosed_hosts") or r["suspicious_hosts"]):
            return None
        return "runtime attempt" if r["detonated"] else "static reference"

    worst = sorted(results, key=lambda r: r["risk"]["score"], reverse=True)[:10]
    return {
        "total": n,
        "detonated": detonated,
        "static_only": n - detonated,
        "coverage": coverage,
        "static_references": _host_summary(references, bool(code_evidence)),
        "runtime_attempts": runtime,
        "host_metrics": ("Percentages use all targets. A null rate means no source coverage. "
                         "Legacy pct_contacting_* counts attempts including blocked events and "
                         "defaults to 0.0 without coverage. Legacy top_* mixes both sources."),
        "pct_with_network": pct(sum(bool(row[0] or r["static"]["network"])
                                    for r, row in zip(results, combined))),
        "pct_contacting_undisclosed": runtime["pct_undisclosed"] or 0.0,
        "pct_contacting_suspicious": runtime["pct_suspicious"] or 0.0,
        "pct_credential_refs": pct(sum(bool(r["static"]["credential_hits"]) for r in results)),
        "pct_injection_patterns": pct(sum(bool(r["static"]["injection"]) for r in results)),
        "pct_subprocess": pct(sum(bool(r["static"]["subprocess_hits"]) for r in results)),
        "top_hosts": legacy["top_hosts"],
        "top_undisclosed": legacy["top_undisclosed"],
        "top_suspicious": legacy["top_suspicious"],
        "worst_offenders": [
            {"name": r["name"], "risk": r["risk"]["score"], "level": r["risk"]["level"],
             "host_basis": host_basis(r),
             "undisclosed": r["undisclosed_hosts"] or r.get("static_undisclosed_hosts", []),
             "suspicious": r["suspicious_hosts"],
             "injection": r["static"]["injection"]}
            for r in worst
            if r["risk"]["score"] > 0 or r["undisclosed_hosts"]
            or r.get("static_undisclosed_hosts") or r["static"]["injection"]
        ],
    }
