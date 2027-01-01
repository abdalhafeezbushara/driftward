"""Newline-delimited JSON-RPC pump for MCP subjects: the trusted decision point.

A wrapped MCP server is launched by the trusted parent (`driftward mcp _serve`)
between the agent's shim socket and the server's pipes. Before this module the
parent relayed opaque bytes, so every tool call crossed the trust boundary
unseen. Now every line is parsed, recorded as a hash-chained event, offered to
one per-message callback (the `rpc_hook`, supplied by a library such as
Signetward) and only then written to the other side. The pump knows nothing
about delegation, tokens or policy: it owns the bytes and the process, the
hook owns the decision.

Invariants a reviewer can check against the code:

* Only bytes that parsed as exactly one JSON-RPC object or batch are ever
  forwarded, and a `forward` verdict writes them exactly as received. A line
  the pump cannot parse unambiguously (not UTF-8, not JSON, duplicate keys,
  NaN/Infinity, a number outside the range of a double such as 1e400, lone
  surrogates, a value that is not an object or non-empty batch, an object that
  is neither request, notification nor response, more than 16 MiB, or cut
  short by EOF) is dropped and recorded as `mcp.rpc.unparsed`; three such
  lines in one direction end the server (`child.killed {reason: "protocol"}`).
  Forwarding unparsed bytes would let a differently framed or differently
  parsed message pass the decision point unseen, which is why a drop is the
  only safe outcome.
* Argument values never reach the log. Requests are recorded by method, name
  and `params_sha256 = sha256(canonical_json(params))`; responses by id,
  paired method, `is_error` and `sha256(canonical_json(result))`. Both are
  recorded when the message is *observed*, before the hook runs, whether or
  not it is then forwarded: the log must show what reached the decision
  point even if the hook hangs or the write fails, and the hook's own
  `authz.decision` record says what became of it. Replies the pump itself
  writes (denials, the -32012 error) are never recorded as responses.
  (The digest covers the whole `params` object; a decision record may digest
  only `params.arguments`, which is a different field by design.) The `name`
  is a bounded coordinate, not the value: `safe_name` strips the userinfo,
  query and fragment of a resource URI (where tokens travel), replaces
  non-printable characters and cuts the result at NAME_LIMIT characters, so
  neither a credential nor an unbounded string reaches the sealed log, the
  hook's context or the records a hook builds from it. The frame itself is
  untouched: a forwarded line still carries the full name.
* The hook is called for every parsed message in both directions, and its
  record (if any) is written before the pump acts on the verdict, so the log
  shows the decision even if the write that follows fails.
* A hook that raises, or returns a malformed verdict, fails closed: the sender
  of a request receives JSON-RPC error -32012 "driftward: authorization
  unavailable", notifications and responses are dropped, and
  `authz.hook_error` is recorded. A hook whose `on_session` fails never sees
  a message: the server is terminated before the first line is read.
* Nothing is emitted into the recorder after `run()` returns, so the caller
  can seal the session immediately afterwards.
"""

from __future__ import annotations

import hashlib
import json
import math
import os
import subprocess
import sys
import threading
import time
from dataclasses import dataclass
from typing import Callable

from . import crypto

# Bumped when RpcContext/RpcVerdict or the session protocol change shape;
# carried in mcp.pump.installed so a log states which contract its hook was
# written against. 2 added RpcContext.tools_hash and the optional
# on_session/on_close callbacks (see McpStdioPump).
HOOK_VERSION = 2
MAX_LINE = 16 * 1024 * 1024
# Unparsed lines tolerated per direction before the server is terminated. A
# well-behaved MCP peer never writes a non-message line to the transport, so
# repeated garbage is a broken or hostile peer, not noise worth tolerating.
MAX_UNPARSED = 3
# Requests awaiting a response, per direction. Beyond this the oldest entry is
# forgotten (its response is then recorded with method null), so a peer that
# never answers cannot grow the pump's memory without bound.
MAX_PENDING = 4096

VERDICTS = ("forward", "rewrite", "reply", "drop", "terminate")

# R1: the wire shape when no decision could be made. -32001 stays the remote
# bridge's transport error and is never used here.
UNAVAILABLE_CODE = -32012
UNAVAILABLE_MESSAGE = "driftward: authorization unavailable"
UNAVAILABLE_REASON = "EVALUATION_ERROR"


@dataclass(frozen=True)
class RpcContext:
    """Everything the hook may decide on for one parsed JSON-RPC message.

    direction    "c2s" (client → server) or "s2c" (server → client).
    message      The parsed object: request, notification, result or error.
    method       The method of a request/notification; for a response, the
                 method of the request it answers (None if it was never paired).
    name         The bounded coordinate of params.name or params.uri when
                 present (tool, prompt, resource), as `safe_name` renders it:
                 a URI without userinfo, query or fragment, printable, at
                 most NAME_LIMIT characters. It is for records and
                 explanations; a hook that must match the exact name or URI
                 reads `message["params"]` itself.
    request_id   The message id (None for notifications).
    subject      {name, kind: "mcp", definition_sha256} of the server principal.
    binding      Opaque launch binding from the broker grant, or None.
    session      This mcp:<name> session stamp.
    policy_sha256  Digest of the effective policy, as in session.start.
    emit         Recorder.emit for this session; returns the record hash. It is
                 guarded so nothing can be written after the pump has returned.
    config       Opaque hook configuration carried by the grant (R3, an M0
                 addition to the published contract): the broker grant's
                 hooks.config, which `signetward run` fills from the project
                 policy's extensions["signetward"]. Always a dict, {} when absent.
    tools_hash   The pinned tools/list digest (sha256 of canonical_json of the
                 tools array) as of this message, or None before the first
                 tools/list result. For a tools/list response it is already the
                 hash of that response, so a hook can compare it with a signed
                 capability map before the catalogue reaches the client.

    `subject`, `binding` and `config` are the pump's own copies of the grant
    values, shared by every context of the session: a hook must not mutate
    them (they are not re-read) and must not rely on mutating them to carry
    state. Per-session state belongs in the hook object (see `on_session`).
    """

    direction: str
    message: dict
    method: str | None
    name: str | None
    request_id: str | int | None
    subject: dict
    binding: dict | None
    session: str
    policy_sha256: str
    emit: Callable[[str, dict], str]
    config: dict
    tools_hash: str | None = None


@dataclass(frozen=True)
class RpcSession:
    """What a hook learns once per server session, through `on_session`.

    The same `subject`, `binding`, `config`, `session`, `policy_sha256` and
    guarded `emit` every RpcContext of the session will carry, handed over
    before the first line is read so a hook can verify a chain, load a
    revocation list or pin a capability map exactly once, and fail the whole
    session (by raising) instead of answering every message with -32012.
    """

    subject: dict
    binding: dict | None
    config: dict
    session: str
    policy_sha256: str
    emit: Callable[[str, dict], str]


@dataclass(frozen=True)
class RpcVerdict:
    """What the pump does with the message the hook was shown.

    action   "forward"   write the original bytes, exactly as received
             "rewrite"   write `message` instead (must be a JSON-RPC object)
             "reply"     write `message` back toward the sender; forward nothing
             "drop"      write nothing anywhere
             "terminate" close the pipes and terminate the server
    message  The rewritten message, or the synthetic reply.
    record   If a dict, emitted as kind "authz.decision" before the action.
    """

    action: str
    message: dict | None = None
    record: dict | None = None


# A hook is any callable RpcContext -> RpcVerdict. It may additionally define
# `on_session(RpcSession) -> None` and `on_close() -> None`; the pump looks
# them up with getattr, so a plain function keeps working unchanged.
RpcHook = Callable[[RpcContext], RpcVerdict]


def canonical_json(obj) -> bytes:
    """Canonical bytes for hashing: sorted keys, compact separators, UTF-8.

    Uses `crypto.canonical_json` (PR-1, RFC 8785 for the no-float subset)
    whenever it accepts the value, so every digest Driftward and Signetward
    compute over a message agrees. Messages parsed off the wire may carry
    floats (a sampling temperature, a progress notification), which that
    helper refuses; those fall back to the same shape with Python's shortest
    round-trip float repr. Such a digest is deterministic and stable but not
    JCS-canonical across languages, which is acceptable for a log correlation
    key that is never signed as a standalone claim. The recorder's own `_canon`
    deliberately keeps ensure_ascii=True; changing it would break every signed
    baseline, so this is a separate helper.
    """
    helper = getattr(crypto, "canonical_json", None)
    if helper is not None:
        try:
            return helper(obj)
        except TypeError:
            pass
    return json.dumps(obj, sort_keys=True, separators=(",", ":"), ensure_ascii=False,
                      allow_nan=False).encode("utf-8")


def hook_label(hook) -> str:
    """'module:qualname' of a hook, for the mcp.pump.installed event."""
    target = hook if hasattr(hook, "__qualname__") else type(hook)
    module = getattr(target, "__module__", None) or "?"
    return f"{module}:{getattr(target, '__qualname__', type(hook).__name__)}"


def unavailable_error(request_id) -> dict:
    """The R1 fail-closed reply for a request whose hook did not decide."""
    return {"jsonrpc": "2.0", "id": request_id,
            "error": {"code": UNAVAILABLE_CODE, "message": UNAVAILABLE_MESSAGE,
                      "data": {"code": UNAVAILABLE_REASON, "decision_id": None}}}


# ---- framing and classification -----------------------------------------

def _no_duplicates(pairs):
    # Two parsers may keep different values for a duplicated key, so the hook
    # could decide on one method name while the server executes another.
    obj = {}
    for key, value in pairs:
        if key in obj:
            raise ValueError(f"duplicate key {key!r}")
        obj[key] = value
    return obj


def _no_constants(name):
    raise ValueError(f"non-finite number {name}")


def _finite_float(text: str) -> float:
    # `1e400` is grammatical JSON that Python reads as inf, a strict parser
    # rejects and another may clamp: there is no single reading, so the frame
    # is refused like the NaN/Infinity literals are. It also keeps every
    # parsed value hashable, so the recorder can never fail on a frame the
    # hook is about to decide on.
    value = float(text)
    if not math.isfinite(value):
        raise ValueError(f"number out of range {text[:32]!r}")
    return value


def _valid_id(value) -> bool:
    # bool is an int subclass in Python; true/false are not JSON-RPC ids.
    return value is None or isinstance(value, str) or (
        isinstance(value, int) and not isinstance(value, bool))


def message_kind(msg) -> str | None:
    """'request', 'notification' or 'response'; None if the object is none of them."""
    if not isinstance(msg, dict):
        return None
    if "id" in msg and not _valid_id(msg["id"]):
        return None
    has_method = "method" in msg
    has_outcome = "result" in msg or "error" in msg
    if has_method and not has_outcome:
        if not isinstance(msg["method"], str):
            return None
        return "request" if "id" in msg else "notification"
    if has_outcome and not has_method and "id" in msg:
        if "result" in msg and "error" in msg:
            return None
        return "response"
    return None


def parse_frame(payload: bytes):
    """Parse one line into a JSON-RPC object or non-empty batch.

    Returns None whenever the bytes do not have exactly one unambiguous
    reading, because only such bytes may be forwarded (see module docstring).
    """
    try:
        value = json.loads(payload.decode("utf-8"), object_pairs_hook=_no_duplicates,
                           parse_constant=_no_constants, parse_float=_finite_float)
        # Rejects lone surrogates smuggled in as \\uD800-style escapes: they are
        # not valid Unicode scalar values and parsers disagree about them.
        json.dumps(value, ensure_ascii=False).encode("utf-8")
    except (ValueError, TypeError, RecursionError):
        return None
    if isinstance(value, dict):
        return value if message_kind(value) else None
    if isinstance(value, list) and value and all(message_kind(item) for item in value):
        return value
    return None


@dataclass(frozen=True)
class _Line:
    data: bytes | None      # the line including its newline; None when oversize
    length: int             # payload bytes, excluding the newline
    sha256: str
    problem: str | None     # None | "oversize" | "partial"


def _read_line(stream) -> _Line | None:
    """Read one newline-delimited frame; None at a clean EOF."""
    chunk = stream.readline(MAX_LINE + 1)
    if not chunk:
        return None
    if chunk.endswith(b"\n"):
        payload = chunk[:-1]
        return _Line(chunk, len(payload), hashlib.sha256(payload).hexdigest(), None)
    if len(chunk) <= MAX_LINE:
        # EOF arrived mid-line: the message is incomplete and must not be guessed at.
        return _Line(chunk, len(chunk), hashlib.sha256(chunk).hexdigest(), "partial")
    # Oversize: discard the rest of the line, hashing as we go, so the record
    # still identifies the bytes without holding them.
    digest = hashlib.sha256(chunk)
    length = len(chunk)
    while not chunk.endswith(b"\n"):
        chunk = stream.readline(1024 * 1024)
        if not chunk:
            break
        payload = chunk[:-1] if chunk.endswith(b"\n") else chunk
        digest.update(payload)
        length += len(payload)
    return _Line(None, length, digest.hexdigest(), "oversize")


class _FdLineReader:
    """`readline()` straight from a descriptor, for the streams the pump owns.

    The c2s thread is usually still blocked on the client's stream when the
    server exits: the agent's shim holds the broker socket open until the
    agent is done with it. If that thread were blocked inside
    `sys.stdin.buffer.readline()`, it would hold the BufferedReader's lock at
    interpreter shutdown, and CPython cannot take it to flush the stream, so
    the parent dies with "Fatal Python error: _enter_buffered_busy" instead of
    exiting cleanly. A thread blocked in os.read() holds no lock and simply
    dies with the process. The same applies to the server's stdout when a
    grandchild keeps it open after the server is gone.

    Semantics match BufferedReader.readline(limit): at most `limit` bytes,
    ending after the first newline; b"" at EOF.
    """

    def __init__(self, fd: int):
        self._fd = fd
        self._buf = bytearray()
        self._scan = 0           # no newline in _buf[:_scan]; keeps long lines linear
        self._eof = False

    def readline(self, limit: int = -1) -> bytes:
        while True:
            newline = self._buf.find(b"\n", self._scan)
            if newline != -1:
                cut = newline + 1
            elif self._eof:
                cut = len(self._buf)
            else:
                self._scan = len(self._buf)
                cut = None
            if cut is None and limit >= 0 and len(self._buf) >= limit:
                cut = limit
            if cut is not None:
                if limit >= 0 and limit < cut:
                    cut = limit
                line = bytes(self._buf[:cut])
                del self._buf[:cut]
                self._scan = 0
                return line
            chunk = os.read(self._fd, 64 * 1024)
            if chunk:
                self._buf += chunk
            else:
                self._eof = True


def _serialise(obj) -> bytes:
    # ensure_ascii keeps the output single-line and valid UTF-8 for any input;
    # allow_nan=False makes a hook message carrying inf/NaN a malformed verdict
    # (ValueError -> fail closed) instead of writing `Infinity` to the wire.
    return json.dumps(obj, separators=(",", ":"), allow_nan=False).encode("utf-8") + b"\n"


def _sha256_json(obj) -> str:
    return hashlib.sha256(canonical_json(obj)).hexdigest()


# The longest tool, prompt or resource name the pump records or hands a hook
# as `name`. The exact value stays in the frame and under `params_sha256`;
# the coordinate exists to be read and copied into records, so it is bounded
# and a hostile peer cannot grow the sealed log by the length of a name.
NAME_LIMIT = 256
NAME_MARKER = "…"


def safe_name(value: str, *, uri: bool = False) -> str:
    """The log-safe coordinate of a tool, prompt or resource name.

    With `uri=True` the value is a resource URI and loses its userinfo
    (`https://user:token@host/...`), query (`?token=...`) and fragment, the
    three places a credential routinely travels. In either case every
    non-printable character (controls, line and paragraph separators,
    unassigned code points) becomes U+FFFD and a value longer than NAME_LIMIT
    is cut there with a trailing NAME_MARKER. Nothing is normalised or
    decoded: the server, not the pump, resolves names and paths, and a hook
    that needs the exact value reads `message["params"]`.
    """
    if uri:
        value = _strip_uri(value)
    if not value.isprintable():
        value = "".join(ch if ch.isprintable() else "�" for ch in value)
    if len(value) > NAME_LIMIT:
        value = value[:NAME_LIMIT] + NAME_MARKER
    return value


def _strip_uri(uri: str) -> str:
    # RFC 3986: the query starts at the first `?` and the fragment at the
    # first `#`, whatever the scheme; userinfo ends at the last `@` of the
    # authority of a `scheme://authority/...` form only, so `mailto:a@b` and
    # an `@` inside a path are left alone.
    for separator in ("?", "#"):
        cut = uri.find(separator)
        if cut != -1:
            uri = uri[:cut]
    scheme_end = uri.find("://")
    if scheme_end != -1:
        start = scheme_end + 3
        end = uri.find("/", start)
        if end == -1:
            end = len(uri)
        at = uri.rfind("@", start, end)
        if at != -1:
            uri = uri[:start] + uri[at + 1:]
    return uri


def _name_of(params) -> str | None:
    if isinstance(params, dict):
        for key in ("name", "uri"):
            value = params.get(key)
            if isinstance(value, str):
                return safe_name(value, uri=(key == "uri"))
    return None


def _id_key(request_id):
    # JSON-RPC ids 1 and "1" are distinct requests.
    return (isinstance(request_id, str), request_id)


def _describe(exc: BaseException) -> str:
    # Type and message only; a traceback could carry argument values.
    return f"{type(exc).__name__}: {exc}"[:512]


@dataclass(frozen=True)
class _Outcome:
    action: str
    message: dict | None
    payload: bytes | None   # serialised message for rewrite/reply
    record: dict | None


# ---- the pump ----------------------------------------------------------

class McpStdioPump:
    """Two threads: c2s (our stdin → proc.stdin) and s2c (proc.stdout → our stdout).

    `stdin`/`stdout` default to this process's binary stdio, which in
    `driftward mcp _serve` is the broker socket to the agent's shim. Writes
    toward the client and toward the server are each serialised by their own
    lock; the hook is called from one thread at a time, so it need not be
    re-entrant. Messages keep their order within a direction only.

    Session protocol (HOOK_VERSION 2): if the hook has an `on_session`
    attribute it is called once with an RpcSession before the first line is
    read; if it raises, `authz.hook_error` is recorded and the server is
    terminated (`child.killed {reason: "hook"}`) without a single message
    crossing. If the hook has `on_close`, it is called once after the last
    message, while `emit` still works, so per-session state can be flushed.
    An `on_close` failure is recorded and otherwise ignored: by then nothing
    is left to protect.
    """

    def __init__(self, proc, hook: RpcHook, *, subject: dict, binding: dict | None,
                 config: dict | None, session: str, policy_sha256: str,
                 emit: Callable[[str, dict], str], stdin=None, stdout=None):
        self.proc = proc
        self.hook = hook
        self.subject = dict(subject or {})
        self.binding = dict(binding) if isinstance(binding, dict) else None
        self.config = dict(config) if isinstance(config, dict) else {}
        self.session = session
        self.policy_sha256 = policy_sha256
        self._recorder_emit = emit
        # Streams handed in explicitly (tests, embedders) are read as given;
        # the defaults and the server's pipe are read at descriptor level so
        # no blocked reader can hold a buffer lock at interpreter exit.
        self._stdin = stdin if stdin is not None else _FdLineReader(sys.stdin.fileno())
        self._stdout = stdout if stdout is not None else sys.stdout.buffer
        self._server_out = _FdLineReader(proc.stdout.fileno())
        self._client_lock = threading.Lock()   # writes toward the client
        self._server_lock = threading.Lock()   # writes toward the server
        self._hook_lock = threading.Lock()
        self._emit_lock = threading.Lock()
        self._state = threading.Lock()
        self._pending = {"c2s": {}, "s2c": {}}  # direction sent → {id key: method}
        self._unparsed = {"c2s": 0, "s2c": 0}
        self._tools_hash: str | None = None
        self._server_stdin_closed = False
        self._killed = False
        self._kill_time: float | None = None
        self._closed = False

    # -- lifecycle --------------------------------------------------------

    def run(self) -> int:
        """Pump until the server exits; return its exit code.

        Never raises for an internal error (a pump bug terminates the server,
        fail closed). KeyboardInterrupt propagates so the runner can seal the
        session exactly as it does for any other child.
        """
        threads = [threading.Thread(target=self._pump, args=(direction,),
                                    name=f"driftward-mcp-{direction}", daemon=True)
                   for direction in ("c2s", "s2c")]
        # The session callback runs before any reader exists, so a failure
        # terminates a server that has not yet received a byte from the client.
        if self._open_session():
            for thread in threads:
                thread.start()
        try:
            return self._wait()
        finally:
            self._close_server_stdin()
            # The s2c thread ends at the server's EOF; the c2s thread may stay
            # blocked on the client's stream and dies with the process, so it
            # only gets a short grace to finish a message in flight. Either way
            # nothing may reach the recorder after this point.
            for thread in threads:
                if thread.ident is not None:
                    thread.join(timeout=0.5 if thread is threads[0] else 2.0)
            self._close_session()
            with self._emit_lock:
                self._closed = True
            if not threads[1].is_alive():
                # Safe only once the reader is gone: closing a stream another
                # thread is blocked in is not.
                try:
                    self.proc.stdout.close()
                except (OSError, ValueError):
                    pass

    def _open_session(self) -> bool:
        """Call the hook's on_session, if any; False means the server was terminated."""
        callback = getattr(self.hook, "on_session", None)
        if callback is None:
            return True
        info = RpcSession(subject=self.subject, binding=self.binding, config=self.config,
                          session=self.session, policy_sha256=self.policy_sha256, emit=self._emit)
        try:
            with self._hook_lock:
                callback(info)
        except Exception as exc:
            self._emit("authz.hook_error", {"direction": None, "method": None,
                                            "error": _describe(exc)})
            self._terminate("hook", None)
            return False
        return True

    def _close_session(self) -> None:
        callback = getattr(self.hook, "on_close", None)
        if callback is None:
            return
        try:
            with self._hook_lock:
                callback()
        except Exception as exc:
            self._emit("authz.hook_error", {"direction": None, "method": None,
                                            "error": _describe(exc)})

    def _wait(self) -> int:
        while True:
            try:
                return self.proc.wait(timeout=0.5)
            except subprocess.TimeoutExpired:
                with self._state:
                    killed_at = self._kill_time
                if killed_at is not None and time.monotonic() - killed_at > 5:
                    try:
                        self.proc.kill()
                    except OSError:
                        pass
                    return self.proc.wait()

    def _pump(self, direction: str) -> None:
        stream = self._stdin if direction == "c2s" else self._server_out
        try:
            while True:
                with self._state:
                    if self._killed:
                        break
                with self._emit_lock:
                    if self._closed:
                        break
                line = _read_line(stream)
                if line is None:
                    break
                self._handle_line(direction, line)
        except Exception as exc:  # a pump bug must fail closed, never open
            self._internal_failure(direction, exc)
        finally:
            if direction == "c2s":
                # Client EOF: the server must see EOF too, so it can exit.
                self._close_server_stdin()

    def _internal_failure(self, direction: str, exc: Exception) -> None:
        with self._emit_lock:
            if self._closed:
                return
        print(f"driftward: mcp pump failure ({direction}): {_describe(exc)}", file=sys.stderr)
        self._terminate("pump_error", None)

    def _emit(self, kind: str, data: dict) -> str:
        with self._emit_lock:
            if self._closed:
                return ""
            return self._recorder_emit(kind, data)

    # -- per-line handling -----------------------------------------------

    def _handle_line(self, direction: str, line: _Line) -> None:
        if line.problem is not None:
            self._record_unparsed(direction, line.length, line.sha256)
            return
        payload = line.data[:-1]
        if not payload.strip():
            # Whitespace carries no message and nothing can hide in it; it is
            # neither forwarded nor counted as a protocol strike.
            return
        parsed = parse_frame(payload)
        if parsed is None:
            self._record_unparsed(direction, line.length, line.sha256)
            return
        if isinstance(parsed, list):
            self._handle_batch(direction, line.data, parsed)
        else:
            self._handle_single(direction, line.data, parsed)

    def _record_unparsed(self, direction: str, length: int, digest: str) -> None:
        self._emit("mcp.rpc.unparsed", {"direction": direction, "length": length,
                                        "bytes_sha256": digest})
        with self._state:
            self._unparsed[direction] += 1
            strikes = self._unparsed[direction]
        if strikes >= MAX_UNPARSED:
            self._terminate("protocol", None)

    def _handle_single(self, direction: str, raw: bytes, msg: dict) -> None:
        kind, method, name, request_id = self._observe(direction, msg)
        outcome = self._decide(direction, msg, kind, method, name, request_id)
        if outcome.action == "forward":
            if kind == "request":
                self._track(direction, msg)
            self._write(_forward_target(direction), raw)
        elif outcome.action == "rewrite":
            if message_kind(outcome.message) == "request":
                self._track(direction, outcome.message)
            self._write(_forward_target(direction), outcome.payload)
        elif outcome.action == "reply":
            self._write(_reply_target(direction), outcome.payload)
        elif outcome.action == "terminate":
            self._terminate(_kill_reason(outcome.record), _decision_id(outcome.record))
        # "drop": nothing is written anywhere.

    def _handle_batch(self, direction: str, raw: bytes, items: list) -> None:
        """A batch is decided element by element.

        If every verdict is "forward" the original line is written unchanged.
        Otherwise the batch cannot be forwarded byte-exactly: replies (and R1
        errors) go back toward the sender as one batch, the forwarded and
        rewritten elements go on as one re-serialised batch (identical content;
        formatting is not preserved), dropped elements vanish, and a single
        "terminate" wins over everything after all records are written.
        """
        decided = []
        for msg in items:
            kind, method, name, request_id = self._observe(direction, msg)
            decided.append((msg, kind, self._decide(direction, msg, kind, method, name, request_id)))
        for _msg, _kind, outcome in decided:
            if outcome.action == "terminate":
                self._terminate(_kill_reason(outcome.record), _decision_id(outcome.record))
                return
        if all(outcome.action == "forward" for _m, _k, outcome in decided):
            for msg, kind, _outcome in decided:
                if kind == "request":
                    self._track(direction, msg)
            self._write(_forward_target(direction), raw)
            return
        onward, replies = [], []
        for msg, kind, outcome in decided:
            if outcome.action == "forward":
                if kind == "request":
                    self._track(direction, msg)
                onward.append(msg)
            elif outcome.action == "rewrite":
                if message_kind(outcome.message) == "request":
                    self._track(direction, outcome.message)
                onward.append(outcome.message)
            elif outcome.action == "reply":
                replies.append(outcome.message)
        if onward:
            self._write(_forward_target(direction), _serialise(onward))
        if replies:
            self._write(_reply_target(direction), _serialise(replies))

    def _observe(self, direction: str, msg: dict):
        """Record the message (never its argument values) and return its facts."""
        kind = message_kind(msg)
        request_id = msg.get("id")
        if kind == "response":
            method = self._pair(direction, request_id)
            result = msg.get("result")
            is_error = "error" in msg or (isinstance(result, dict) and result.get("isError") is True)
            self._emit("mcp.rpc.response", {
                "id": request_id, "method": method, "is_error": is_error,
                "result_sha256": _sha256_json(result) if "result" in msg else None,
            })
            if method == "tools/list" and isinstance(result, dict):
                self._pin_tools(result)
            return kind, method, None, request_id
        method = msg["method"]
        params = msg.get("params")
        name = _name_of(params)
        self._emit("mcp.rpc.request", {
            "direction": direction, "method": method, "name": name, "id": request_id,
            "params_sha256": _sha256_json(params) if "params" in msg else None,
        })
        return kind, method, name, request_id

    def _decide(self, direction: str, msg: dict, kind: str, method: str | None,
                name: str | None, request_id) -> _Outcome:
        """Ask the hook; fail closed on any exception or malformed verdict (R1)."""
        with self._state:
            tools_hash = self._tools_hash
        ctx = RpcContext(direction=direction, message=msg, method=method, name=name,
                         request_id=request_id, subject=self.subject, binding=self.binding,
                         session=self.session, policy_sha256=self.policy_sha256,
                         emit=self._emit, config=self.config, tools_hash=tools_hash)
        try:
            with self._hook_lock:
                verdict = self.hook(ctx)
            outcome = _check_verdict(verdict)
        except Exception as exc:
            self._emit("authz.hook_error", {"direction": direction, "method": method,
                                            "error": _describe(exc)})
            if kind == "request":
                reply = unavailable_error(request_id)
                return _Outcome("reply", reply, _serialise(reply), None)
            return _Outcome("drop", None, None, None)
        if outcome.record is not None:
            # R2: log-then-act, under the Driftward-neutral kind.
            self._emit("authz.decision", outcome.record)
        return outcome

    # -- bookkeeping -------------------------------------------------------

    def _track(self, direction: str, msg: dict) -> None:
        pending = self._pending[direction]
        with self._state:
            pending[_id_key(msg.get("id"))] = msg["method"]
            while len(pending) > MAX_PENDING:
                pending.pop(next(iter(pending)))

    def _pair(self, direction: str, request_id) -> str | None:
        # A response travelling c2s answers a request that travelled s2c.
        sent = "s2c" if direction == "c2s" else "c2s"
        with self._state:
            return self._pending[sent].pop(_id_key(request_id), None)

    def _pin_tools(self, result: dict) -> None:
        tools = result.get("tools")
        if not isinstance(tools, list):
            return
        digest = _sha256_json(tools)
        with self._state:
            previous = self._tools_hash
            self._tools_hash = digest
        if previous is None:
            self._emit("mcp.tools.pinned", {"hash": digest, "count": len(tools)})
        elif previous != digest:
            # The pin follows the latest catalogue so each change is one event;
            # the first-seen hash stays in mcp.tools.pinned.
            self._emit("mcp.tools.changed", {"old": previous, "new": digest})

    # -- output ------------------------------------------------------------

    def _write(self, target: str, data: bytes) -> None:
        with self._state:
            if self._killed:
                return
        if target == "server":
            stream, lock = self.proc.stdin, self._server_lock
        else:
            stream, lock = self._stdout, self._client_lock
        with lock:
            if target == "server" and self._server_stdin_closed:
                return
            try:
                stream.write(data)
                stream.flush()
            except (OSError, ValueError):
                if target == "client":
                    # The client is gone, so nothing further can be decided
                    # for it: give the server EOF and let it exit.
                    self._close_server_stdin()
                # Toward the server: it is exiting; run() reports its code.

    def _close_server_stdin(self) -> None:
        with self._server_lock:
            if self._server_stdin_closed:
                return
            self._server_stdin_closed = True
            try:
                self.proc.stdin.close()
            except (OSError, ValueError):
                pass

    def _terminate(self, reason: str, decision_id) -> None:
        with self._state:
            if self._killed:
                return
            self._killed = True
            self._kill_time = time.monotonic()
        self._emit("child.killed", {"reason": reason, "decision_id": decision_id})
        self._close_server_stdin()
        try:
            self.proc.terminate()
        except OSError:
            pass


def _forward_target(direction: str) -> str:
    return "server" if direction == "c2s" else "client"


def _reply_target(direction: str) -> str:
    return "client" if direction == "c2s" else "server"


def _check_verdict(verdict) -> _Outcome:
    """Normalise a verdict; raise ValueError for anything the pump cannot act on."""
    action = getattr(verdict, "action", None)
    if action not in VERDICTS:
        raise ValueError(f"invalid verdict action {action!r}")
    message = getattr(verdict, "message", None)
    record = getattr(verdict, "record", None)
    if record is not None and not isinstance(record, dict):
        raise ValueError("verdict record must be an object")
    payload = None
    if action in ("rewrite", "reply"):
        if not isinstance(message, dict):
            raise ValueError(f"verdict {action!r} needs a message object")
        if action == "rewrite" and message_kind(message) is None:
            raise ValueError("rewritten message is not a JSON-RPC object")
        payload = _serialise(message)
    return _Outcome(action, message, payload, record)


def _kill_reason(record) -> str:
    code = record.get("code") if isinstance(record, dict) else None
    return code[:64] if isinstance(code, str) and code else "hook"


def _decision_id(record):
    value = record.get("decision_id") if isinstance(record, dict) else None
    return value if isinstance(value, str) else None
