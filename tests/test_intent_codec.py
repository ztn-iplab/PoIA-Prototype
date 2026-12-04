"""Canonical encoding: PoIA normalization followed by RFC 8785 (JCS)."""
import hashlib
import json
import math
from pathlib import Path
import unittest

import rfc8785

from app.core import build_proof_payload, intent_hash
from app.intent_codec import CanonicalizationError, canonical_json, loads_strict, normalize_money
from app.model import intent_mismatch_reason

VECTORS = Path(__file__).parent / "data" / "rfc8785"
ROOT = Path(__file__).parents[1]


def _nfc(value):
    import unicodedata
    if isinstance(value, str):
        return unicodedata.normalize("NFC", value)
    if isinstance(value, list):
        return [_nfc(v) for v in value]
    if isinstance(value, dict):
        return {unicodedata.normalize("NFC", k): _nfc(v) for k, v in value.items()}
    return value


def usd(amount):
    return {"amount": amount, "currency": "USD"}


class SerializationLayerTests(unittest.TestCase):
    """The serialization layer is RFC 8785 itself."""

    def test_rfc8785_reference_vectors(self) -> None:
        names = sorted(p.name for p in (VECTORS / "input").glob("*.json"))
        self.assertEqual(len(names), 6)
        for name in names:
            with self.subTest(vector=name):
                value = json.loads((VECTORS / "input" / name).read_text(encoding="utf-8"))
                expected = (VECTORS / "output" / name).read_bytes().rstrip(b"\n")
                self.assertEqual(rfc8785.dumps(value), expected)

    def test_full_pipeline_is_jcs_of_the_nfc_form(self) -> None:
        # PoIA applies NFC before JCS. On vectors whose text is already NFC the output is
        # the RFC's own; on the two that are not (an unnormalized "A" + ring, and U+FB33,
        # which NFC decomposes) it is JCS applied to the NFC form, never anything else.
        changed = []
        for path in sorted((VECTORS / "input").glob("*.json")):
            value = json.loads(path.read_text(encoding="utf-8"))
            expected = (VECTORS / "output" / path.name).read_bytes().rstrip(b"\n")
            with self.subTest(vector=path.name):
                self.assertEqual(canonical_json(value), rfc8785.dumps(_nfc(value)))
                if canonical_json(value) != expected:
                    changed.append(path.name)
        self.assertEqual(changed, ["unicode.json", "weird.json"])

    def test_non_ascii_is_utf8_not_escaped(self) -> None:
        self.assertEqual(canonical_json({"name": "Mutabazi \u00e9"}), '{"name":"Mutabazi \u00e9"}'.encode())

    def test_members_sorted_by_utf16_code_units(self) -> None:
        # U+1F602 is the surrogate pair D83D DE02, so in UTF-16 it sorts before U+E000,
        # although its code point is larger. NFC leaves both unchanged.
        out = canonical_json({"\ue000": 1, "\U0001F602": 2}).decode()
        self.assertLess(out.index("\U0001F602"), out.index("\ue000"))


class NormalizationLayerTests(unittest.TestCase):
    def test_field_order_does_not_change_bytes(self) -> None:
        self.assertEqual(canonical_json({"b": 2, "a": 1}), canonical_json({"a": 1, "b": 2}))

    def test_nfc_and_nfd_have_one_encoding(self) -> None:
        self.assertEqual(canonical_json({"value": "caf\u00e9"}), canonical_json({"value": "cafe\u0301"}))

    def test_confusables_stay_distinct(self) -> None:
        latin, cyrillic = "Alice", "\u0410lice"  # U+0410 CYRILLIC CAPITAL A
        self.assertNotEqual(canonical_json({"name": latin}), canonical_json({"name": cyrillic}))

    def test_null_and_absent_stay_distinct(self) -> None:
        self.assertNotEqual(canonical_json({"a": 1, "b": None}), canonical_json({"a": 1}))

    def test_unassigned_code_points_are_rejected(self) -> None:
        # U+105C9 decomposes under Unicode 16+ but is unassigned in older tables; accepting
        # it would let implementations on different Unicode versions sign different bytes.
        for ch in ("\U000105C9", "\u0378", "\uFDD0"):
            with self.subTest(code_point=hex(ord(ch))), self.assertRaises(CanonicalizationError):
                canonical_json({"name": "a" + ch})

    def test_unicode_key_collision_is_rejected(self) -> None:
        with self.assertRaises(CanonicalizationError):
            canonical_json({"caf\u00e9": 1, "cafe\u0301": 2})

    def test_non_finite_numbers_are_rejected(self) -> None:
        for value in (math.nan, math.inf, -math.inf):
            with self.subTest(value=value), self.assertRaises(CanonicalizationError):
                canonical_json({"count": value})

    def test_integers_outside_ijson_range_are_rejected(self) -> None:
        with self.assertRaises(CanonicalizationError):
            canonical_json({"count": 2**53})

    def test_canonical_bytes_always_reencode_to_themselves(self) -> None:
        # Found by the fuzzer: 2.0**53 serializes as plain digits that parse back as an
        # out-of-range integer. Such values are rejected; 1e21 and above use exponent form.
        with self.assertRaises(CanonicalizationError):
            canonical_json({"x": 2.0**53})
        for value in (2.0**53 - 1, 1e21, 1e30, 0.5):
            with self.subTest(value=value):
                once = canonical_json({"x": value})
                self.assertEqual(canonical_json(loads_strict(once)), once)


class MoneyTests(unittest.TestCase):
    def test_one_encoding_per_amount(self) -> None:
        for value in (100, 100.0, "100", "100.0", "100.00"):
            with self.subTest(value=value):
                self.assertEqual(canonical_json(usd(value)), b'{"amount":"100.00","currency":"USD"}')

    def test_minor_units_follow_the_currency(self) -> None:
        self.assertEqual(normalize_money(1000, "JPY"), "1000")
        self.assertEqual(normalize_money("12.5", "USD"), "12.50")

    def test_negative_zero_is_zero(self) -> None:
        self.assertEqual(normalize_money(-0.0, "USD"), "0.00")

    def test_more_precision_than_the_currency_is_rejected_not_rounded(self) -> None:
        for value, currency in (("10.005", "USD"), (10.5, "JPY"), (0.1 + 0.2, "USD")):
            with self.subTest(value=value, currency=currency), self.assertRaises(CanonicalizationError):
                normalize_money(value, currency)

    def test_missing_or_unknown_currency_is_rejected(self) -> None:
        with self.assertRaises(CanonicalizationError):
            canonical_json({"amount": 10})
        with self.assertRaises(CanonicalizationError):
            canonical_json({"amount": 10, "currency": "XYZ"})

    def test_non_decimal_strings_are_rejected(self) -> None:
        for text in ("1e3", "1,000", " 10", "+10", "0x10", "NaN", "Infinity", "", "01.00"):
            with self.subTest(text=text), self.assertRaises(CanonicalizationError):
                normalize_money(text, "USD")

    def test_booleans_are_not_money(self) -> None:
        with self.assertRaises(CanonicalizationError):
            normalize_money(True, "USD")


class StrictParsingTests(unittest.TestCase):
    def test_duplicate_keys_are_rejected(self) -> None:
        with self.assertRaises(CanonicalizationError):
            loads_strict('{"amount":"1.00","amount":"9.00"}')

    def test_duplicates_after_nfc_are_rejected(self) -> None:
        with self.assertRaises(CanonicalizationError):
            loads_strict('{"caf\\u00e9":1,"cafe\\u0301":2}')

    def test_non_finite_literals_are_rejected(self) -> None:
        for text in ('{"a":NaN}', '{"a":Infinity}', '{"a":-Infinity}'):
            with self.subTest(text=text), self.assertRaises(CanonicalizationError):
                loads_strict(text)


class MatcherTests(unittest.TestCase):
    APPROVED = {
        "action": "transfer",
        "scope": {"label": "caf\u00e9", "amount": 100, "currency": "USD"},
        "context": {"user_id": 1, "rp_id": "poia.local"},
        "constraints": {"expires_in_seconds": 60},
    }

    def test_equivalent_encodings_match(self) -> None:
        requested = {
            "constraints": {"expires_in_seconds": 60.0},
            "context": {"rp_id": "poia.local", "user_id": 1},
            "scope": {"currency": "USD", "amount": "100.00", "label": "cafe\u0301"},
            "action": "transfer",
        }
        self.assertIsNone(intent_mismatch_reason(self.APPROVED, requested))

    def test_request_without_canonical_form_fails_closed(self) -> None:
        requested = json.loads(json.dumps(self.APPROVED))
        requested["scope"]["amount"] = "100.001"
        self.assertEqual(intent_mismatch_reason(self.APPROVED, requested), "noncanonical_request")


class CrossClientVectorTests(unittest.TestCase):
    def test_zt_cross_client_hash_vector(self) -> None:
        vector = json.loads(
            (ROOT / "experiments" / "protocol_vectors" / "zt_intent_hash_v2.json").read_text(encoding="utf-8")
        )
        intent = vector["intent_as_transmitted"]
        payload = build_proof_payload(intent, vector["nonce"], vector["expires_at"])
        self.assertEqual(canonical_json(intent).decode(), vector["canonical_intent_utf8"])
        self.assertEqual(intent_hash(intent), vector["intent_body_hash_base64url"])
        self.assertEqual(payload.decode(), vector["canonical_proof_payload_utf8"])
        self.assertEqual(hashlib.sha256(payload).hexdigest(), vector["proof_hash_sha256_hex"])


if __name__ == "__main__":
    unittest.main()
