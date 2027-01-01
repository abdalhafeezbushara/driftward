"""Tests for Ed25519 signing, signed receipts, policy serialization, profiler."""

from __future__ import annotations

import os
import shutil
import sys
import tempfile
import unittest
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent.parent))
sys.path.insert(0, str(Path(__file__).resolve().parent))
import _support  # noqa: E402,F401  (private suite home; shared liveness bound)

from driftward import crypto, policy as P, profiler, registry

_Q = crypto._q
_L = crypto._L

# The eight points of order dividing 8, in their canonical encodings. The
# identity is the third one. Derived by clearing the prime-order component of
# random points (L * P) and kept here as a fixed cross-check of the algebraic
# small-order test in crypto.
SMALL_ORDER_ENCODINGS = [
    "0000000000000000000000000000000000000000000000000000000000000000",
    "0000000000000000000000000000000000000000000000000000000000000080",
    "0100000000000000000000000000000000000000000000000000000000000000",
    "26e8958fc2b227b045c3f489f2ef98f0d5dfac05d3c63339b13802886d53fc05",
    "26e8958fc2b227b045c3f489f2ef98f0d5dfac05d3c63339b13802886d53fc85",
    "c7176a703d4dd84fba3c0b760d10670f2a2053fa2c39ccc64ec7fd7792ac037a",
    "c7176a703d4dd84fba3c0b760d10670f2a2053fa2c39ccc64ec7fd7792ac03fa",
    "ecffffffffffffffffffffffffffffffffffffffffffffffffffffffffffff7f",
]
IDENTITY_PK = bytes.fromhex(SMALL_ORDER_ENCODINGS[2])

VEC2_SK = bytes.fromhex("4ccd089b28ff96da9db6c346ec114e0f5b8a319f35aba624da8cf6ed4fb8a6fb")
VEC2_MSG = bytes.fromhex("72")


def _encode_y(y: int, sign: int = 0) -> bytes:
    """Encode a raw (y, sign-bit) pair without any canonicality check, so tests
    can build the aliases the decoder must refuse."""
    return (y | (sign << 255)).to_bytes(32, "little")


def _sign_with_nonce(message: bytes, sk: bytes, pk: bytes, r: int) -> bytes:
    """Sign with a caller-chosen nonce r instead of the RFC's derived one.

    The verification equation does not care how r was chosen, so this yields
    signatures that are valid by construction yet have an R the tests control
    (r = 0 gives R = identity, the one point whose y + p still fits in 255 bits).
    """
    h = crypto._H(sk)
    a = 2 ** (crypto._b - 2) + sum(2 ** i * crypto._bit(h, i) for i in range(3, crypto._b - 2))
    R = crypto._encodepoint(crypto._scalarmult(crypto._B, r))
    S = (r + crypto._Hint(R + pk + message) * a) % _L
    return R + crypto._encodeint(S)


class Ed25519Vectors(unittest.TestCase):
    """RFC 8032 Section 7.1 test vectors — exact match proves correctness."""

    def test_vector_2(self):
        sk = bytes.fromhex("4ccd089b28ff96da9db6c346ec114e0f5b8a319f35aba624da8cf6ed4fb8a6fb")
        pk = crypto.publickey(sk)
        self.assertEqual(pk.hex(), "3d4017c3e843895a92b70aa74d1b7ebc9c982ccf2ec4968cc0cd55f12af4660c")
        sig = crypto.sign(bytes.fromhex("72"), sk, pk)
        self.assertEqual(sig.hex(), "92a009a9f0d4cab8720e820b5f642540a2b27b5416503f8fb37"
                                    "62223ebdb69da085ac1e43e15996e458f3613d0f11d8c387b2"
                                    "eaeb4302aeeb00d291612bb0c00")

    def test_vector_3(self):
        sk = bytes.fromhex("c5aa8df43f9f837bedb7442f31dcb7b166d38535076f094b85ce3a2e0b4458f7")
        pk = crypto.publickey(sk)
        self.assertEqual(pk.hex(), "fc51cd8e6218a1a38da47ed00230f0580816ed13ba3303ac5deb911548908025")
        sig = crypto.sign(bytes.fromhex("af82"), sk, pk)
        self.assertEqual(sig.hex(), "6291d657deec24024827e69c3abe01a30ce548a284743a445e36"
                                    "80d7db5ac3ac18ff9b538d16f290ae67f760984dc6594a7c15e"
                                    "9716ed28dc027beceea1ec40a")

    def test_verify_rejects_tamper(self):
        sk = bytes.fromhex("4ccd089b28ff96da9db6c346ec114e0f5b8a319f35aba624da8cf6ed4fb8a6fb")
        pk = crypto.publickey(sk)
        sig = crypto.sign(bytes.fromhex("72"), sk, pk)
        self.assertTrue(crypto.verify(sig, bytes.fromhex("72"), pk))
        self.assertFalse(crypto.verify(sig, bytes.fromhex("73"), pk))
        bad = bytearray(sig); bad[0] ^= 1
        self.assertFalse(crypto.verify(bytes(bad), bytes.fromhex("72"), pk))


class StrictVerification(unittest.TestCase):
    """RFC 8032 strictness: one accepted encoding per signature and per key.

    Each test first shows the honest form still verifies, then that the alias
    an attacker could substitute does not. Without these rejections anything
    keyed on signature or key bytes (digests, revocation lists, trust stores)
    sees two byte strings for one value.
    """

    def setUp(self):
        self.sk = VEC2_SK
        self.pk = crypto.publickey(self.sk)
        self.sig = crypto.sign(VEC2_MSG, self.sk, self.pk)
        self.assertTrue(crypto.verify(self.sig, VEC2_MSG, self.pk))

    # (a) S >= L -------------------------------------------------------------

    def test_malleated_signature_with_s_plus_l_is_rejected(self):
        R, S = self.sig[:32], int.from_bytes(self.sig[32:], "little")
        self.assertLess(S, _L)
        # S + L is the same group element (L * B is the identity), so the
        # group equation alone would accept it as a second valid signature.
        malleated = R + (S + _L).to_bytes(32, "little")
        self.assertFalse(crypto.verify(malleated, VEC2_MSG, self.pk))

    def test_s_equal_to_l_is_rejected(self):
        # S = L is the boundary; the RFC range is 0 <= S < L.
        forged = self.sig[:32] + _L.to_bytes(32, "little")
        self.assertFalse(crypto.verify(forged, VEC2_MSG, self.pk))

    # (b) non-canonical point encodings ------------------------------------

    def test_decodepoint_rejects_y_plus_p_aliases(self):
        # Only y < 2^255 - p (= 19) has an alias that fits; the identity (y = 1)
        # and the order-4 points (y = 0) are exactly the dangerous ones.
        for y in range(0, 2 ** 255 - _Q):
            for sign in (0, 1):
                try:
                    crypto._decodepoint(_encode_y(y, sign))
                except ValueError:
                    continue  # not on the curve in canonical form either
                with self.assertRaises(ValueError, msg=f"y={y} sign={sign}") as cm:
                    crypto._decodepoint(_encode_y(y + _Q, sign))
                self.assertIn("non-canonical", str(cm.exception))

    def test_decodepoint_rejects_negative_zero_x(self):
        # x = 0 with the sign bit set is a second encoding of the x = 0 points.
        crypto._decodepoint(_encode_y(1, 0))  # identity, canonical
        with self.assertRaises(ValueError):
            crypto._decodepoint(_encode_y(1, 1))

    def test_signature_with_r_reencoded_as_y_plus_p_is_rejected(self):
        # A signature valid by construction (nonce 0 gives R = identity), whose
        # R has a y + p alias. The canonical form verifies; the alias must not.
        sig = _sign_with_nonce(VEC2_MSG, self.sk, self.pk, 0)
        self.assertEqual(sig[:32], IDENTITY_PK)
        self.assertTrue(crypto.verify(sig, VEC2_MSG, self.pk))
        aliased = _encode_y(1 + _Q) + sig[32:]
        self.assertFalse(crypto.verify(aliased, VEC2_MSG, self.pk))
        # The alias is refused by decoding, not merely by the hash mismatch:
        with self.assertRaises(ValueError):
            crypto._decodepoint(aliased[:32])

    def test_public_key_reencoded_as_y_plus_p_is_rejected(self):
        # Under the identity key, h * A vanishes and S * B == R holds for the
        # attacker's own (R = r * B, S = r). Both encodings must be refused.
        r = 12345
        forged = crypto._encodepoint(crypto._scalarmult(crypto._B, r)) + crypto._encodeint(r)
        self.assertFalse(crypto.verify(forged, b"any message", IDENTITY_PK))
        self.assertFalse(crypto.verify(forged, b"any message", _encode_y(1 + _Q)))
        with self.assertRaises(ValueError):
            crypto._decodepoint(_encode_y(1 + _Q))

    # (c) small-order public keys ------------------------------------------

    def test_small_order_keys_match_known_encodings(self):
        # The algebraic check (8 * A == identity) and the fixed list agree, and
        # real keys are not flagged.
        for hx in SMALL_ORDER_ENCODINGS:
            self.assertTrue(crypto.is_small_order(bytes.fromhex(hx)), hx)
        self.assertFalse(crypto.is_small_order(self.pk))
        self.assertFalse(crypto.is_small_order(bytes.fromhex("a" * 64)))
        self.assertFalse(crypto.is_small_order(b"\xff" * 32))  # does not decode

    def test_identity_public_key_is_rejected_by_verify(self):
        r = 7
        forged = crypto._encodepoint(crypto._scalarmult(crypto._B, r)) + crypto._encodeint(r)
        for hx in SMALL_ORDER_ENCODINGS:
            self.assertFalse(crypto.verify(forged, b"any message", bytes.fromhex(hx)), hx)

    def test_round_trip_still_passes(self):
        sig = crypto.sign(b"driftward", self.sk, self.pk)
        self.assertTrue(crypto.verify(sig, b"driftward", self.pk))
        self.assertFalse(crypto.verify(sig, b"driftwarD", self.pk))


class TrustStoreRejectsWeakKeys(unittest.TestCase):
    def setUp(self):
        self.home = Path(tempfile.mkdtemp(prefix="driftward-trust-"))
        self._previous_home = _support.use_home(self.home)

    def tearDown(self):
        # Restored, never just removed: removing it sends every later test to
        # the real ~/.driftward, whatever home the invoker exported.
        _support.restore_home(self._previous_home)
        shutil.rmtree(self.home, ignore_errors=True)

    def test_identity_and_small_order_keys_cannot_be_trusted(self):
        for hx in SMALL_ORDER_ENCODINGS:
            with self.assertRaises(registry.RegistryError, msg=hx):
                registry.trust_key(hx, "attacker")
            self.assertFalse(registry.is_trusted(hx))
        self.assertEqual(registry.trusted_keys(), [])

    def test_real_key_is_still_trusted(self):
        pk = crypto.publickey(VEC2_SK).hex()
        registry.trust_key(pk, "self")
        self.assertTrue(registry.is_trusted(pk))


class CanonicalJson(unittest.TestCase):
    def test_sorts_keys_and_is_compact(self):
        out = crypto.canonical_json({"b": [1, True, None], "a": {"z": "x", "y": ""}})
        self.assertEqual(out, b'{"a":{"y":"","z":"x"},"b":[1,true,null]}')

    def test_preserves_non_ascii_as_utf8(self):
        out = crypto.canonical_json({"name": "Abdalhafeez بشارة", "e": "€"})
        self.assertEqual(out, '{"e":"€","name":"Abdalhafeez بشارة"}'.encode("utf-8"))
        self.assertNotIn(b"\\u", out)

    def test_matches_json_dumps_for_bmp_input(self):
        import json
        obj = {"kéy": {"nested": [1, "two", {"ü": None}]}, "a\x01\"\\/\n": "\x7f"}
        expected = json.dumps(obj, sort_keys=True, separators=(",", ":"), ensure_ascii=False).encode("utf-8")
        self.assertEqual(crypto.canonical_json(obj), expected)

    def test_sorts_keys_by_utf16_code_units(self):
        # RFC 8785 section 3.2.3 example: the emoji (surrogate pair, 0xD83D...)
        # sorts before U+FB33, which plain code-point order would put first.
        obj = {"€": "Euro Sign", "\r": "Carriage Return",
               "דּ": "Hebrew Letter Dalet With Dagesh", "1": "One",
               "\U0001f602": "Smiling Face with Tears of Joy", "\x80": "Control",
               "ö": "Latin Small Letter O With Diaeresis"}
        expected = ('{"\\r":"Carriage Return","1":"One","\x80":"Control",'
                    '"ö":"Latin Small Letter O With Diaeresis","€":"Euro Sign",'
                    '"\U0001f602":"Smiling Face with Tears of Joy",'
                    '"דּ":"Hebrew Letter Dalet With Dagesh"}').encode("utf-8")
        self.assertEqual(crypto.canonical_json(obj), expected)

    def test_rejects_floats_nan_inf_and_non_str_keys(self):
        for bad in (1.5, float("nan"), float("inf"), {"a": 0.0}, [[2.0]],
                    {1: "int key"}, {None: "none key"}, {("t",): 1}):
            with self.assertRaises(TypeError, msg=repr(bad)):
                crypto.canonical_json(bad)
        with self.assertRaises(TypeError):
            crypto.canonical_json({"a": object()})
        with self.assertRaises(ValueError):
            crypto.canonical_json({"a": "\udc80"})  # lone surrogate

    def test_ints_and_bools_are_distinct(self):
        self.assertEqual(crypto.canonical_json([0, False, 1, True, -2 ** 70]),
                         b"[0,false,1,true,-1180591620717411303424]")


class KeyManagement(unittest.TestCase):
    def setUp(self):
        self.home = Path(tempfile.mkdtemp(prefix="driftward-key-"))
        self._previous_home = _support.use_home(self.home)

    def tearDown(self):
        # Restored, never just removed: removing it sends every later test to
        # the real ~/.driftward, whatever home the invoker exported.
        _support.restore_home(self._previous_home)
        shutil.rmtree(self.home, ignore_errors=True)

    def test_key_is_stable_and_private(self):
        seed1, pk1 = crypto.ensure_key()
        seed2, pk2 = crypto.ensure_key()
        self.assertEqual(pk1, pk2)  # stable across calls
        mode = (self.home / "signing.key").stat().st_mode & 0o777
        self.assertEqual(mode, 0o600)  # private

    def test_sign_verify_hex(self):
        sig, pk = crypto.sign_hex(b"hello")
        self.assertTrue(crypto.verify_hex(b"hello", sig, pk))
        self.assertFalse(crypto.verify_hex(b"world", sig, pk))


class PolicySerialization(unittest.TestCase):
    def test_yaml_roundtrip(self):
        pol = P.default_policy("/tmp/proj")
        pol.strict_fs = True
        pol.strict_read = True
        pol.env_allow = ["MY_PROJECT_TOKEN"]
        pol.network.allow_private = True
        pol.protect_trusted_code = False
        text = P.to_yaml(pol)
        back = P.loads(text)
        self.assertIs(back.protect_trusted_code, False)
        self.assertEqual(back.network.allow, pol.network.allow)
        self.assertEqual(back.filesystem.deny, pol.filesystem.deny)
        self.assertEqual(back.process.deny, pol.process.deny)
        self.assertEqual(back.network.deny_all_other, pol.network.deny_all_other)
        self.assertEqual(back.network.allow_private, pol.network.allow_private)
        self.assertEqual(back.strict_fs, pol.strict_fs)
        self.assertEqual(back.strict_read, pol.strict_read)
        self.assertEqual(back.env_allow, pol.env_allow)


class ProfilerClassification(unittest.TestCase):
    def test_known_vs_unknown(self):
        recognized, review = profiler.classify_hosts(
            ["api.anthropic.com", "raw.githubusercontent.com", "evil.attacker.example"])
        self.assertIn("api.anthropic.com", recognized)
        self.assertIn("raw.githubusercontent.com", recognized)
        self.assertIn("evil.attacker.example", review)

    def test_subdomain_of_known_is_recognized(self):
        recognized, review = profiler.classify_hosts(["objects.githubusercontent.com"])
        self.assertIn("objects.githubusercontent.com", recognized)


if __name__ == "__main__":
    unittest.main(verbosity=2)
