# PoIA canonical intent encoding

This document specifies the bytes a PoIA intent is hashed and signed over, precisely
enough for an independent implementation to produce the same bytes. The reference
implementation is `app/intent_codec.py`.

**Design rule.** Two different meanings must never produce the same bytes, since that
would let a substituted operation verify. Two encodings of one meaning producing
different bytes only causes a refusal, which fails safe. Every rule below follows from it.

## 1. Input

An intent is a JSON value. If it arrives as JSON text, the text is parsed with these
additional rules:

- **Duplicate object keys are rejected**, including keys that are equal only after
  Unicode NFC (Section 2.1). Parsers disagree on which duplicate wins; refusing removes
  the disagreement.
- `NaN`, `Infinity` and `-Infinity` are rejected.

## 2. Normalization

### 2.1 Strings and object keys

1. A string must consist of Unicode scalar values. A lone surrogate is rejected.
2. A code point that is unassigned (general category `Cn`) in the implementation's
   Unicode version is rejected. The reference implementation uses Python 3.10's tables,
   Unicode 13.0.0.
3. Every string and every key is converted to Normalization Form C (UAX #15).
4. Two keys of one object that are equal after NFC are rejected.
5. No other folding is applied. Confusable characters (Latin `a`, Cyrillic `а`) stay
   distinct, as do letter case and whitespace.

Rule 2 makes NFC independent of the Unicode version. The Unicode Character Encoding
Stability Policy guarantees that for any string containing only characters assigned in
both versions V and U, NFC under V equals NFC under U, and it warns that a string with
characters unassigned in an implementation's version "might not be in normalized form
according to a future version". Rejecting unassigned code points therefore means two
implementations on different Unicode versions can never produce different bytes for a
string both accept; the newer one may accept more. Without rule 2 they can disagree:
20 code points decompose under Unicode 17.0 but are unassigned in 13.0 (listed in
`scripts/run_canonicalization_fuzz.py`). PRECIS likewise treats unassigned code points
as disallowed (RFC 8264, Section 4.2.4).

### 2.2 Money

1. The fields `amount` and `new_daily_limit` are monetary. Each must have a sibling
   field `currency` in the same object.
2. `currency` must be one of the ISO 4217 codes the implementation lists, each with its
   minor-unit exponent *e*: USD, EUR, GBP, CHF, CNY, INR, KES, TZS with *e* = 2; JPY,
   KRW, RWF with *e* = 0. An unknown code is rejected.
3. A monetary value may be given as a JSON integer, a JSON number, or a string matching
   `-?(0|[1-9][0-9]*)(\.[0-9]+)?`. Booleans, exponent notation in strings, signs other
   than a leading minus, separators, leading zeros and whitespace are rejected.
4. The value is written as a **string** with exactly *e* digits after a decimal point,
   and no point when *e* = 0: `"250.00"` for USD, `"1000"` for JPY. Negative zero is
   written as zero.
5. A value more precise than *e* digits is **rejected, never rounded**: `10.005` USD and
   `10.5` JPY are errors.

Amounts therefore never pass through binary floating point in the signed bytes, which
removes the class of fault behind an earlier `50.0` versus `50` client/server mismatch.

### 2.3 Other numbers

1. Numbers must be finite.
2. An integer must lie in the I-JSON range ±(2⁵³ − 1) (RFC 7493).
3. An integral double with magnitude above 2⁵³ − 1 and below 10²¹ is rejected. JCS
   writes such a value as plain digits, which parse back as an out-of-range integer, so
   its canonical bytes could not be re-encoded as themselves. At or above 10²¹ JCS uses
   exponent notation and the value is accepted.
4. Otherwise a number keeps its value; Section 3 fixes how it is written (for example,
   `100.0` is written `100`).

### 2.4 Structure

1. `null` and an absent field are different values and are never merged.
2. Arrays keep their order.
3. Objects and arrays may nest to any depth.

## 3. Serialization

The normalized value is serialized with the **JSON Canonicalization Scheme, RFC 8785**:
object members sorted by their names' UTF-16 code units, strings as UTF-8 with the
minimal escapes JCS defines, numbers in the ECMAScript shortest round-trip form, and no
insignificant whitespace.

The result differs from plain JCS only by the normalization of Section 2. On the six
RFC 8785 reference vectors it equals the RFC's expected output except on the two whose
text NFC changes (`unicode.json`, `weird.json`), where it equals JCS applied to the NFC
form.

## 4. Hashing

The intent hash is SHA-256 over the canonical UTF-8 bytes, written in base64url. The
proof payload binding the intent hash, nonce and expiry is itself encoded by Sections 2
and 3. Hashes are computed by the relying party only: ZT-Authenticator hashes the exact
bytes it receives and never re-encodes, so it does not depend on this specification.

## 5. Verification

- `tests/test_intent_codec.py`: unit tests for every rule above, the RFC 8785 reference
  vectors (`tests/data/rfc8785/`, from the RFC co-author's repository), and the
  cross-client vector `experiments/protocol_vectors/zt_intent_hash_v2.json`.
- `scripts/run_canonicalization_fuzz.py`: property-based and differential tests against
  three independent JCS implementations, two of them by RFC 8785's authors, and an
  independent NFC (ICU). Results: `experiments/canonicalization_fuzz/`.

## References

- RFC 8785, JSON Canonicalization Scheme (JCS).
- RFC 7493, The I-JSON Message Format.
- RFC 8264, PRECIS Framework.
- Unicode Standard Annex #15, Unicode Normalization Forms, and the Unicode Character
  Encoding Stability Policy (normalization stability).
- ISO 4217, currency codes and minor units.
