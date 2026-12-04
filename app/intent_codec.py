"""Canonical encoding of PoIA intents.

The canonical form has two layers.

1. Normalization (PoIA-specific). Every string and object key is put in Unicode
   Normalization Form C. Keys that collide after normalization are rejected.
   A monetary field is a decimal string fixed to its currency's minor unit
   ("250.00" USD, "1000" JPY); it must sit beside a ``currency`` field, and an
   amount more precise than that unit is rejected rather than rounded. Other
   numbers keep their JSON value (JCS already writes 100.0 as 100), and non-finite
   values are rejected. ``null`` and an absent field are different values
   and are never merged. Arrays keep their order. Confusable characters are not
   folded: distinct code points stay distinct. A lone surrogate, or a code point
   unassigned in the implementation's Unicode version, is rejected.

2. Serialization: the JSON Canonicalization Scheme, RFC 8785 (JCS). Object members
   are sorted by UTF-16 code units, strings are written as UTF-8 with the minimal
   escapes JCS defines, and numbers use the ECMAScript shortest form.

The rule behind every choice: two different meanings must never produce the same
bytes, since that would let a substituted operation verify. Two encodings of one
meaning producing different bytes only causes a refusal, which fails safe.
"""

from __future__ import annotations

import json
import math
import re
import unicodedata
from decimal import Decimal, InvalidOperation
from typing import Any, Dict, List, Mapping, Tuple

import rfc8785

# Fields whose value is an amount of money in the sibling ``currency`` field.
MONETARY_FIELDS = frozenset({"amount", "new_daily_limit", "daily_transfer_limit", "current_daily_limit"})

# ISO 4217 minor-unit exponents for the currencies the prototype accepts.
# An unknown currency is rejected, not guessed.
CURRENCY_MINOR_UNITS = {
    "USD": 2, "EUR": 2, "GBP": 2, "CHF": 2, "CNY": 2, "INR": 2,
    "KES": 2, "TZS": 2, "JPY": 0, "KRW": 0, "RWF": 0,
}

_SAFE_INT = 2**53 - 1  # RFC 7493 (I-JSON) interoperable integer range
_DECIMAL_TEXT = re.compile(r"-?(0|[1-9][0-9]*)(\.[0-9]+)?")


class CanonicalizationError(ValueError):
    """The value has no canonical form under the PoIA schema."""


def normalize_money(value: Any, currency: Any) -> str:
    """Return ``value`` as a decimal string with exactly the currency's minor-unit digits."""
    if not isinstance(currency, str):
        raise CanonicalizationError("a monetary field needs a currency code")
    currency = unicodedata.normalize("NFC", currency)
    if currency not in CURRENCY_MINOR_UNITS:
        raise CanonicalizationError(f"unsupported currency: {currency!r}")
    if isinstance(value, bool):
        raise CanonicalizationError("a monetary value cannot be a boolean")
    if isinstance(value, int):
        amount = Decimal(value)
    elif isinstance(value, float):
        if not math.isfinite(value):
            raise CanonicalizationError("a monetary value must be finite")
        amount = Decimal(repr(value))
    elif isinstance(value, str):
        text = unicodedata.normalize("NFC", value)
        if not _DECIMAL_TEXT.fullmatch(text):
            raise CanonicalizationError("a monetary string must be a plain decimal number")
        amount = Decimal(text)
    else:
        raise CanonicalizationError(f"unsupported monetary type: {type(value).__name__}")
    exponent = Decimal(1).scaleb(-CURRENCY_MINOR_UNITS[currency])
    try:
        fixed = amount.quantize(exponent)
    except InvalidOperation as exc:
        raise CanonicalizationError("monetary value out of range") from exc
    if fixed != amount:
        raise CanonicalizationError(f"amount is more precise than {currency} allows")
    if fixed.is_zero():
        fixed = abs(fixed)
    return format(fixed, "f")


_SURROGATE = re.compile("[\ud800-\udfff]")


def _nfc(text: str) -> str:
    # A lone surrogate is not a Unicode character; I-JSON (RFC 7493) forbids it and
    # serializers disagree on how to write one, so it has no canonical form.
    if _SURROGATE.search(text):
        raise CanonicalizationError("string contains a lone surrogate")
    # A code point unassigned in this implementation's Unicode version is rejected, as
    # PRECIS (RFC 8264) does. Unicode's normalization stability policy guarantees that a
    # string of assigned characters normalizes identically in every later version, so
    # two implementations on different Unicode versions can never produce different
    # bytes for a string both accept.
    for ch in text:
        if unicodedata.category(ch) == "Cn":
            raise CanonicalizationError(f"unassigned code point U+{ord(ch):04X}")
    return unicodedata.normalize("NFC", text)


UNICODE_VERSION = unicodedata.unidata_version


def _normalize(value: Any, currency: Any = None, field: str = "") -> Any:
    if field in MONETARY_FIELDS:
        return normalize_money(value, currency)
    if isinstance(value, str):
        return _nfc(value)
    if isinstance(value, bool) or value is None:
        return value
    if isinstance(value, int):
        return value
    if isinstance(value, float):
        if not math.isfinite(value):
            raise CanonicalizationError("numbers must be finite")
        # JCS writes an integral double below 1e21 as plain digits. Read back, those
        # digits are an integer, so they must lie in the I-JSON safe range, or the
        # canonical bytes could not be re-encoded as themselves.
        if value.is_integer() and _SAFE_INT < abs(value) < 1e21:
            raise CanonicalizationError("integral number outside the I-JSON safe range")
        return value  # JCS writes 100.0 as 100 and -0.0 as 0
    if isinstance(value, (list, tuple)):
        return [_normalize(item) for item in value]
    if isinstance(value, Mapping):
        sibling_currency = value.get("currency")
        normalized: Dict[str, Any] = {}
        for raw_key, child in value.items():
            if not isinstance(raw_key, str):
                raise CanonicalizationError("object keys must be strings")
            key = _nfc(raw_key)
            if key in normalized:
                raise CanonicalizationError("keys collide after Unicode normalization")
            normalized[key] = _normalize(child, sibling_currency, key)
        return normalized
    raise CanonicalizationError(f"unsupported value type: {type(value).__name__}")


def normalize_intent_value(value: Any) -> Any:
    """Apply the PoIA normalization layer only (no serialization)."""
    return _normalize(value)


def canonical_json(data: Any) -> bytes:
    """Normalize, then serialize with RFC 8785 (JCS). Raises CanonicalizationError."""
    normalized = _normalize(data)
    try:
        return rfc8785.dumps(normalized)
    except rfc8785.CanonicalizationError as exc:
        raise CanonicalizationError(str(exc)) from exc


def _reject_duplicates(pairs: List[Tuple[str, Any]]) -> Dict[str, Any]:
    seen: Dict[str, Any] = {}
    for key, value in pairs:
        norm = unicodedata.normalize("NFC", key)
        if norm in seen:
            raise CanonicalizationError(f"duplicate object key: {norm!r}")
        seen[norm] = value
    return dict(pairs)


def loads_strict(raw: Any) -> Any:
    """Parse JSON text, rejecting duplicate keys (also after NFC) and non-finite numbers.

    Python's json module silently keeps the last of two duplicate keys; another parser
    may keep the first. Refusing duplicates removes that disagreement."""
    def _no_constants(token: str) -> Any:
        raise CanonicalizationError(f"non-finite number: {token}")
    return json.loads(raw, object_pairs_hook=_reject_duplicates, parse_constant=_no_constants)


def build_intent(
    action: str,
    scope: Dict[str, Any],
    context: Dict[str, Any],
    ttl_seconds: int = 60,
) -> Dict[str, Any]:
    return {
        "action": action,
        "scope": scope,
        "context": context,
        "constraints": {"expires_in_seconds": ttl_seconds},
    }
