"""Ed25519 signing for tamper-*proof* receipts, pure standard library.

Driftward's hash chain makes a log tamper-*evident* (you can tell it was altered).
Signing the final seal with Ed25519 makes a receipt tamper-*proof and portable*:
anyone with the public key can verify the log is authentic and unmodified,
without trusting the machine that produced it — which is what turns a session
log into compliance and incident-response evidence.

This is a compact implementation of Ed25519 (RFC 8032) using only Python's
integer arithmetic and hashlib. It is validated against the RFC 8032 test
vectors in the test suite. It is not constant-time; that is acceptable here
because Driftward signs its own local logs with a local key — there is no remote
attacker measuring signing time.
"""

from __future__ import annotations

import hashlib
import json
import os
from pathlib import Path

# ---- Ed25519 core (RFC 8032, ref-style) --------------------------------

_b = 256
_q = 2 ** 255 - 19
_L = 2 ** 252 + 27742317777372353535851937790883648493


def _H(m: bytes) -> bytes:
    return hashlib.sha512(m).digest()


def _inv(x: int) -> int:
    return pow(x, _q - 2, _q)


_d = (-121665 * _inv(121666)) % _q
_I = pow(2, (_q - 1) // 4, _q)


def _xrecover(y: int) -> int:
    xx = (y * y - 1) * _inv(_d * y * y + 1)
    x = pow(xx, (_q + 3) // 8, _q)
    if (x * x - xx) % _q != 0:
        x = (x * _I) % _q
    if x % 2 != 0:
        x = _q - x
    return x


_By = (4 * _inv(5)) % _q
_Bx = _xrecover(_By)
_B = (_Bx % _q, _By % _q, 1, (_Bx * _By) % _q)


def _edwards_add(P, Q):
    x1, y1, z1, t1 = P
    x2, y2, z2, t2 = Q
    a = (y1 - x1) * (y2 - x2) % _q
    b = (y1 + x1) * (y2 + x2) % _q
    c = t1 * 2 * _d * t2 % _q
    dd = z1 * 2 * z2 % _q
    e = b - a
    f = dd - c
    g = dd + c
    h = b + a
    x3 = e * f
    y3 = g * h
    t3 = e * h
    z3 = f * g
    return (x3 % _q, y3 % _q, z3 % _q, t3 % _q)


def _scalarmult(P, e: int):
    if e == 0:
        return (0, 1, 1, 0)
    Q = _scalarmult(P, e // 2)
    Q = _edwards_add(Q, Q)
    if e & 1:
        Q = _edwards_add(Q, P)
    return Q


def _encodeint(y: int) -> bytes:
    return y.to_bytes(32, "little")


def _encodepoint(P) -> bytes:
    x, y, z, t = P
    zi = _inv(z)
    x = (x * zi) % _q
    y = (y * zi) % _q
    bits = y | ((x & 1) << 255)
    return bits.to_bytes(32, "little")


def _bit(h: bytes, i: int) -> int:
    return (h[i // 8] >> (i % 8)) & 1


def publickey(sk: bytes) -> bytes:
    h = _H(sk)
    a = 2 ** (_b - 2) + sum(2 ** i * _bit(h, i) for i in range(3, _b - 2))
    A = _scalarmult(_B, a)
    return _encodepoint(A)


def _Hint(m: bytes) -> int:
    h = _H(m)
    return int.from_bytes(h, "little")


def sign(message: bytes, sk: bytes, pk: bytes) -> bytes:
    h = _H(sk)
    a = 2 ** (_b - 2) + sum(2 ** i * _bit(h, i) for i in range(3, _b - 2))
    r = _Hint(h[_b // 8:_b // 4] + message)
    R = _scalarmult(_B, r)
    S = (r + _Hint(_encodepoint(R) + pk + message) * a) % _L
    return _encodepoint(R) + _encodeint(S)


def _decodepoint(s: bytes):
    """Decode a 32-byte point, strictly (RFC 8032 section 5.1.3).

    Every point must have exactly one accepted encoding. Anything keyed on the
    bytes of a key or a signature (trust-store lookups, chain digests, revocation
    lists) would otherwise see two distinct byte strings for one point, so:

    * y must be canonical: `y >= p` is rejected rather than reduced mod p. For
      `y < 2^255 - p` the field also admits the alias `y + p`.
    * x = 0 with the sign bit set is rejected: there is no "negative zero", and
      accepting it would give the points with x = 0 (the identity among them)
      a second encoding.
    """
    y = int.from_bytes(s, "little") & ((1 << 255) - 1)
    if y >= _q:
        raise ValueError("non-canonical point encoding")
    sign = _bit(s, _b - 1)
    x = _xrecover(y)
    if x == 0 and sign:
        raise ValueError("non-canonical point encoding")
    if x & 1 != sign:
        x = _q - x
    P = (x, y, 1, (x * y) % _q)
    if not _isoncurve(P):
        raise ValueError("decoding point that is not on curve")
    return P


def _isoncurve(P) -> bool:
    x, y, z, t = P
    return (
        z % _q != 0
        and x * y % _q == z * t % _q
        and (y * y - x * x - z * z - _d * t * t) % _q == 0
    )


def _is_identity(P) -> bool:
    x, y, z, t = P
    return x % _q == 0 and (y - z) % _q == 0


def _is_small_order(P) -> bool:
    """True when P lies in the torsion subgroup (order divides the cofactor 8).

    The check is algebraic — clear the cofactor and test for the identity — so
    it covers all eight small-order points without a list of encodings that
    could drift from the decoder. The test suite cross-checks it against the
    known encodings.
    """
    return _is_identity(_scalarmult(P, 8))


def is_small_order(pk: bytes) -> bool:
    """True when `pk` encodes a small-order public key, which must never be trusted.

    For such a key `h * A` is the identity for a large fraction of hashes h
    (always, for the identity point), so the verification equation collapses to
    `S * B == R` and anyone can produce a "signature" for any message. A key
    that does not decode at all is not small-order — it is not a key, and
    `verify` rejects it — so this returns False for it.
    """
    try:
        return _is_small_order(_decodepoint(pk))
    except (ValueError, IndexError, OverflowError):
        return False


def verify(signature: bytes, message: bytes, pk: bytes) -> bool:
    """Verify an Ed25519 signature, strictly.

    Beyond the group equation, three rejections make every accepted
    (signature, key) pair unique for its message, which is what lets digests
    and revocation lists be keyed on the bytes:

    * `S >= L` is rejected (RFC 8032 section 5.1.7) so `S + L` is not a second
      valid signature;
    * non-canonical encodings of R and A are rejected by `_decodepoint`;
    * a small-order A is rejected, because it verifies attacker-chosen
      signatures for any message.
    """
    if len(signature) != 64 or len(pk) != 32:
        return False
    try:
        R = _decodepoint(signature[:32])
        A = _decodepoint(pk)
        if _is_small_order(A):
            return False
        S = int.from_bytes(signature[32:], "little")
        if S >= _L:
            return False
        h = _Hint(signature[:32] + pk + message)
        x1, y1, z1, t1 = _scalarmult(_B, S)
        x2, y2, z2, t2 = _edwards_add(R, _scalarmult(A, h))
        return (x1 * z2 - x2 * z1) % _q == 0 and (y1 * z2 - y2 * z1) % _q == 0
    except (ValueError, IndexError, OverflowError):
        return False


# ---- canonical JSON ----------------------------------------------------

def canonical_json(obj) -> bytes:
    """Serialize `obj` to the one byte string RFC 8785 (JCS) assigns to it.

    This is for values that are *hashed or signed by others* (chain digests,
    tool-list pins, decision records): two implementations must agree on the
    bytes, so the output is compact, keys are sorted, and non-ASCII text is
    emitted as UTF-8 rather than `\\uXXXX` escapes.

    JCS-compatible for the subset: dict, list, str, int, bool, None. Floats are
    refused with TypeError (including NaN and infinity) because their canonical
    rendering is the one place implementations disagree; non-str keys are
    refused rather than coerced; ints are emitted as-is, so a caller that needs
    cross-language agreement keeps them within +-(2**53 - 1) as JCS requires.
    Keys sort by UTF-16 code units as JCS specifies, which equals Python's
    default code-point order unless a key contains a supplementary-plane
    character. Lone surrogates are refused with ValueError.

    The `_canon` helpers in recorder.py, behavior.py and registry.py keep
    their `ensure_ascii=True` bytes on purpose: they are what every signed
    baseline and sealed log in the wild was signed over.
    """
    parts: list[str] = []
    _canonical_write(obj, parts)
    try:
        return "".join(parts).encode("utf-8")
    except UnicodeEncodeError as exc:
        raise ValueError(f"canonical_json: string is not valid Unicode: {exc.reason}") from None


def _canonical_write(obj, out: list[str]) -> None:
    if obj is None or obj is True or obj is False:
        out.append(json.dumps(obj))
    elif isinstance(obj, float):
        raise TypeError("canonical_json: floats are not canonicalizable; use int or str")
    elif isinstance(obj, int):
        out.append(int.__repr__(obj))  # not str(): an IntEnum would print its name
    elif isinstance(obj, str):
        out.append(json.dumps(obj, ensure_ascii=False))
    elif isinstance(obj, (list, tuple)):
        out.append("[")
        for i, item in enumerate(obj):
            if i:
                out.append(",")
            _canonical_write(item, out)
        out.append("]")
    elif isinstance(obj, dict):
        for key in obj:
            if not isinstance(key, str):
                raise TypeError(f"canonical_json: object keys must be str, not {type(key).__name__}")
        out.append("{")
        for i, key in enumerate(sorted(obj, key=lambda k: k.encode("utf-16-be", "surrogatepass"))):
            if i:
                out.append(",")
            out.append(json.dumps(key, ensure_ascii=False))
            out.append(":")
            _canonical_write(obj[key], out)
        out.append("}")
    else:
        raise TypeError(f"canonical_json: unsupported type {type(obj).__name__}")


# ---- key management ----------------------------------------------------

def _key_dir() -> Path:
    base = Path(os.environ.get("DRIFTWARD_HOME", Path.home() / ".driftward"))
    base.mkdir(parents=True, exist_ok=True)
    return base


def ensure_key() -> tuple[bytes, bytes]:
    """Return (seed, public_key), generating a per-machine key on first use."""
    kd = _key_dir()
    seed_path = kd / "signing.key"
    if seed_path.exists():
        seed = seed_path.read_bytes()
        if len(seed) != 32:
            raise ValueError("corrupt signing key")
    else:
        seed = os.urandom(32)
        # 0600 permissions; never leaves the machine.
        fd = os.open(str(seed_path), os.O_WRONLY | os.O_CREAT | os.O_TRUNC, 0o600)
        try:
            os.write(fd, seed)
        finally:
            os.close(fd)
    pk = publickey(seed)
    (kd / "signing.pub").write_text(pk.hex() + "\n", encoding="utf-8")
    return seed, pk


def public_key_hex() -> str:
    _, pk = ensure_key()
    return pk.hex()


def sign_hex(message: bytes) -> tuple[str, str]:
    """Sign `message`, returning (signature_hex, public_key_hex)."""
    seed, pk = ensure_key()
    sig = sign(message, seed, pk)
    return sig.hex(), pk.hex()


def verify_hex(message: bytes, signature_hex: str, pk_hex: str) -> bool:
    try:
        return verify(bytes.fromhex(signature_hex), message, bytes.fromhex(pk_hex))
    except ValueError:
        return False
