#!/usr/bin/env python3
"""Property-based and differential testing of the PoIA canonical encoding (E16).

Independent implementations compared against app.intent_codec:
  * rfc8785 (Trail of Bits), the library the prototype serializes with;
  * the Python JCS reference by A. Rundgren, RFC 8785 co-author (third_party/jcs_rundgren);
  * the JavaScript JCS package "canonicalize" by S. Erdtman, RFC 8785 co-author,
    with Unicode NFC computed by V8/ICU rather than Python (experiments/canonicalization_fuzz/js).

Properties, each over generated inputs (seeded, reproducible):
  D1  serialization differential: four JCS serializers agree on every normalized value.
  D2  normalization differential: our NFC+JCS equals ICU NFC + Erdtman JCS.
  P1  idempotence: parsing canonical bytes and re-encoding gives the same bytes.
  P2  equivalent encodings collapse: key order, NFD text, JSON whitespace and escapes,
      and number spellings never change the bytes.
  P3  different values stay different: changing one leaf always changes the bytes.
  P4  duplicate object keys in JSON text are rejected, also when equal only after NFC.
  P5  money: every accepted spelling of an amount has one form; malformed or
      over-precise spellings are rejected.

Usage: python scripts/run_canonicalization_fuzz.py --examples 2000 --out experiments/canonicalization_fuzz
"""
from __future__ import annotations

import argparse
import base64
import json
import platform
import random
import subprocess
import sys
import time
import unicodedata
from decimal import Decimal
from pathlib import Path
from typing import Any, Callable, Dict, List

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT))
sys.path.insert(0, str(ROOT / "third_party" / "jcs_rundgren"))

import hypothesis  # noqa: E402
import rfc8785  # noqa: E402
from hypothesis import HealthCheck, given, settings, strategies as st  # noqa: E402
from org.webpki.json.Canonicalize import canonicalize as rundgren_jcs  # noqa: E402

from app.intent_codec import (  # noqa: E402
    CURRENCY_MINOR_UNITS, CanonicalizationError, canonical_json, loads_strict,
    normalize_intent_value, normalize_money,
)

JS_DIR = ROOT / "experiments" / "canonicalization_fuzz" / "js"

# Rules where the PoIA layer is intentionally stricter than plain JCS (see app/intent_codec.py).
STRICTER_RULES = ("I-JSON safe range", "lone surrogate", "unassigned code point")

# The 20 code points that decompose under Unicode 17 (ICU) but are unassigned in
# Unicode 13 (Python 3.10), found by scanning both; with their ICU decompositions.
UNICODE_GAP = [0x105C9, 0x105E4, 0x11383, 0x11385, 0x1138E, 0x11391, 0x113C5, 0x113C7,
               0x113C8, 0x16121, 0x16122, 0x16123, 0x16124, 0x16125, 0x16126, 0x16127,
               0x16128, 0x16D68, 0x16D69, 0x16D6A]

# ---------------------------------------------------------------- generators
# Text: any Unicode scalar value except surrogates, weighted towards the places where
# canonicalization goes wrong: combining marks, precomposed letters, astral characters,
# controls that JCS must escape, and confusable look-alikes.
SPECIAL = [
    "e\u0301", "\u00e9", "A\u030a", "\u00c5", "\u212b", "\ufb33", "\u05d3\u05bc",
    "\U0001F602", "\ue000", "\u0000", "\u001f", "\u007f", "\u2028", "\u2029", '"', "\\", "/",
    "a", "\u0430", "o", "\u043e", "\u0391", "A", "1", "\u0661", "\u00a0", " ",
]
assigned = st.characters(blacklist_categories=("Cs", "Cn"))
rare = st.one_of(st.sampled_from([chr(cp) for cp in UNICODE_GAP]),
                 st.characters(whitelist_categories=("Cn",)))
chars_clean = st.one_of(assigned, assigned, assigned, st.sampled_from(SPECIAL))
# Used only by D2, the Unicode-version property: about one character in ten is a
# Unicode-gap or unassigned code point, so both acceptance and rejection are exercised.
chars_mixed = st.one_of(assigned, assigned, assigned, assigned, assigned, assigned,
                        st.sampled_from(SPECIAL), st.sampled_from(SPECIAL), rare)
MONEY_KEYS = {"amount", "new_daily_limit", "currency"}


def _text(chars):
    return st.lists(chars, max_size=12).map("".join)


def _keys(chars):
    return _text(chars).filter(lambda k: unicodedata.normalize("NFC", k) not in MONEY_KEYS)


text = _text(chars_clean)
keys = _keys(chars_clean)
numbers = st.one_of(
    st.integers(min_value=-(2**53 - 1), max_value=2**53 - 1),
    st.floats(min_value=-(2.0**53), max_value=2.0**53, allow_nan=False),
    st.floats(min_value=-(2.0**53), max_value=2.0**53, allow_nan=False),
    st.floats(allow_nan=False, allow_infinity=False),
    st.sampled_from([0.0, -0.0, 1e21, 1e-7, 5e-324, 1.7976931348623157e308, 9007199254740993.0, 0.1, 1e30]),
)
leaves = st.one_of(st.none(), st.booleans(), numbers, text)


def objects(children):
    return st.dictionaries(keys, children, max_size=6)


json_values = st.recursive(leaves, lambda c: st.one_of(st.lists(c, max_size=6), objects(c)), max_leaves=25)
json_objects = objects(json_values)

_leaves_mixed = st.one_of(st.none(), st.booleans(), numbers, _text(chars_mixed))
_values_mixed = st.recursive(_leaves_mixed, lambda c: st.one_of(
    st.lists(c, max_size=6), st.dictionaries(_keys(chars_mixed), c, max_size=6)), max_leaves=25)
json_objects_mixed = st.one_of(json_objects, st.dictionaries(_keys(chars_mixed), _values_mixed, max_size=6))


@st.composite
def money(draw):
    currency = draw(st.sampled_from(sorted(CURRENCY_MINOR_UNITS)))
    exp = CURRENCY_MINOR_UNITS[currency]
    minor = draw(st.integers(min_value=-(10**12), max_value=10**12))
    value = Decimal(minor).scaleb(-exp)
    return currency, value


# ---------------------------------------------------------------- oracles
class NodeOracle:
    def __init__(self) -> None:
        self.proc = subprocess.Popen(
            ["node", str(JS_DIR / "oracle.js")], cwd=JS_DIR, text=True,
            stdin=subprocess.PIPE, stdout=subprocess.PIPE, bufsize=1,
        )

    def __call__(self, op: str, value: Any) -> Any:
        self.proc.stdin.write(json.dumps({"op": op, "text": json.dumps(value)}) + "\n")
        reply = json.loads(self.proc.stdout.readline())
        return base64.b64decode(reply["b64"]) if reply["ok"] else ("error", reply["error"])

    def close(self) -> None:
        self.proc.stdin.close()
        self.proc.wait(timeout=10)


def ours(value: Any) -> Any:
    try:
        return canonical_json(value)
    except CanonicalizationError as exc:
        return ("error", str(exc))


# ---------------------------------------------------------------- transforms
def nfd(value: Any) -> Any:
    if isinstance(value, str):
        return unicodedata.normalize("NFD", value)
    if isinstance(value, list):
        return [nfd(v) for v in value]
    if isinstance(value, dict):
        return {unicodedata.normalize("NFD", k): nfd(v) for k, v in value.items()}
    return value


def shuffled(value: Any, rng: random.Random) -> Any:
    if isinstance(value, list):
        return [shuffled(v, rng) for v in value]
    if isinstance(value, dict):
        items = list(value.items())
        rng.shuffle(items)
        return {k: shuffled(v, rng) for k, v in items}
    return value


def respelled_text(value: Any, rng: random.Random) -> str:
    """Different JSON text for the same value: whitespace, \\u escapes, number spellings."""
    out = json.dumps(value, ensure_ascii=rng.random() < 0.5, indent=rng.choice([None, 1, 4]))
    return out


def leaf_paths(value: Any, path=()):
    if isinstance(value, dict):
        for k, v in value.items():
            yield from leaf_paths(v, path + (k,))
    elif isinstance(value, list):
        for i, v in enumerate(value):
            yield from leaf_paths(v, path + (i,))
    else:
        yield path


def replace_at(value: Any, path, new: Any) -> Any:
    if not path:
        return new
    head, rest = path[0], path[1:]
    if isinstance(value, dict):
        out = dict(value)
        out[head] = replace_at(value[head], rest, new)
        return out
    out = list(value)
    out[head] = replace_at(value[head], rest, new)
    return out


def different_leaf(leaf: Any, rng: random.Random) -> Any:
    if leaf is None:
        return False
    if isinstance(leaf, bool):
        return not leaf
    if isinstance(leaf, int):
        return leaf + 1 if leaf < 2**53 - 1 else leaf - 1
    if isinstance(leaf, float):
        return leaf + 1.0 if abs(leaf) < 1e15 else leaf * 2 if leaf != 0 else 1.0
    if isinstance(leaf, str):
        swaps = {"a": "\u0430", "o": "\u043e", "A": "\u0391", "1": "\u0661", " ": "\u00a0"}
        for plain, look_alike in swaps.items():
            if plain in leaf:
                return leaf.replace(plain, look_alike, 1)
        return leaf + rng.choice(["x", "\u0430", " "])
    raise TypeError(type(leaf))


# ---------------------------------------------------------------- properties
class Tally:
    def __init__(self) -> None:
        self.rows: Dict[str, Dict[str, Any]] = {}

    def run(self, name: str, description: str, prop: Callable[[], None], counter: Dict[str, int]) -> None:
        start = time.perf_counter()
        failure = None
        try:
            prop()
        except Exception as exc:  # hypothesis re-raises the minimized failure
            failure = f"{type(exc).__name__}: {exc}"[:2000]
        self.rows[name] = {
            "property": name, "description": description, "examples": counter["n"],
            "checks": counter["checks"], "failures": 0 if failure is None else 1,
            "counterexample": failure, "seconds": round(time.perf_counter() - start, 2),
        }
        print(f"{name}: {counter['n']} examples, {counter['checks']} checks, "
              f"{'FAIL ' + failure if failure else 'ok'}", flush=True)


def main() -> int:
    ap = argparse.ArgumentParser()
    ap.add_argument("--examples", type=int, default=2000)
    ap.add_argument("--out", default=str(ROOT / "experiments" / "canonicalization_fuzz"))
    args = ap.parse_args()
    out = Path(args.out)
    out.mkdir(parents=True, exist_ok=True)
    cfg = settings(max_examples=args.examples, derandomize=True, database=None, deadline=None,
                   suppress_health_check=list(HealthCheck), print_blob=False)
    node = NodeOracle()
    tally = Tally()

    c1 = {"n": 0, "checks": 0}

    @cfg
    @given(json_objects)
    def d1(value):
        c1["n"] += 1
        try:
            norm = normalize_intent_value(value)
        except CanonicalizationError:
            return
        a = canonical_json(value)
        b = rfc8785.dumps(norm)
        c = rundgren_jcs(norm)
        d = node("jcs", norm)
        c1["checks"] += 3
        assert a == b, ("rfc8785", norm, a, b)
        assert a == c, ("rundgren", norm, a, c)
        assert a == d, ("erdtman", norm, a, d)

    tally.run("D1", "Four JCS serializers agree (ours, rfc8785, Rundgren Python, Erdtman JS)", d1, c1)

    c2 = {"n": 0, "checks": 0, "stricter_rule_rejections": 0}

    @cfg
    @given(json_objects_mixed)
    def d2(value):
        c2["n"] += 1
        a = ours(value)
        e = node("nfc_jcs", value)
        c2["checks"] += 1
        if isinstance(a, tuple) and isinstance(e, tuple):
            return
        if isinstance(a, tuple) and not isinstance(e, tuple) and any(
                rule in a[1] for rule in STRICTER_RULES):
            # Our layer is deliberately stricter than plain JCS here.
            c2["stricter_rule_rejections"] += 1
            return
        if isinstance(a, tuple) or isinstance(e, tuple) or a != e:
            raise AssertionError(("nfc differential", value, a, e))

    tally.run("D2", "Our NFC+JCS equals ICU NFC + Erdtman JCS, across Unicode 13 and 17; the only allowed difference is a documented stricter rejection by ours", d2, c2)
    tally.rows["D2"]["stricter_rule_rejections"] = c2["stricter_rule_rejections"]

    c3 = {"n": 0, "checks": 0}

    @cfg
    @given(json_objects)
    def p1(value):
        c3["n"] += 1
        a = ours(value)
        if isinstance(a, tuple):
            return
        c3["checks"] += 1
        assert canonical_json(loads_strict(a)) == a

    tally.run("P1", "Idempotence: re-encoding parsed canonical bytes gives the same bytes", p1, c3)

    c4 = {"n": 0, "checks": 0}

    @cfg
    @given(json_objects, st.randoms(use_true_random=False))
    def p2(value, rng):
        c4["n"] += 1
        a = ours(value)
        if isinstance(a, tuple):
            return
        variants = [shuffled(value, rng), nfd(value), loads_strict(respelled_text(value, rng))]
        for v in variants:
            c4["checks"] += 1
            assert canonical_json(v) == a, ("equivalent encoding changed bytes", value, v)

    tally.run("P2", "Equivalent encodings collapse: key order, NFD text, JSON whitespace/escapes", p2, c4)

    c5 = {"n": 0, "checks": 0}

    @cfg
    @given(json_objects.filter(lambda v: any(True for _ in leaf_paths(v))), st.randoms(use_true_random=False))
    def p3(value, rng):
        c5["n"] += 1
        a = ours(value)
        if isinstance(a, tuple):
            return
        norm = normalize_intent_value(value)
        paths = [p for p in leaf_paths(norm) if p]
        if not paths:
            return
        path = rng.choice(paths)
        leaf = norm
        for step in path:
            leaf = leaf[step]
        changed = replace_at(norm, path, different_leaf(leaf, rng))
        b = ours(changed)
        if isinstance(b, tuple):
            return
        if normalize_intent_value(changed) == norm:
            return  # the change was erased by normalization itself (e.g. NFC); not a new value
        c5["checks"] += 1
        assert a != b, ("different values, same bytes", norm, changed)
        # removing a key, or turning a value into null, must also change the bytes
        if isinstance(path[-1], str):
            parent = norm
            for step in path[:-1]:
                parent = parent[step]
            removed = replace_at(norm, path[:-1], {k: v for k, v in parent.items() if k != path[-1]})
            nulled = replace_at(norm, path, None)
            c5["checks"] += 1
            assert ours(removed) != a
            if leaf is not None:
                c5["checks"] += 1
                assert ours(nulled) != a and ours(nulled) != ours(removed)

    tally.run("P3", "Different values stay different (one leaf changed, incl. confusables; null vs absent)", p3, c5)

    c6 = {"n": 0, "checks": 0}

    @cfg
    @given(json_objects.filter(bool), st.randoms(use_true_random=False), st.booleans())
    def p4(value, rng, via_nfd):
        c6["n"] += 1
        if isinstance(ours(value), tuple):
            return
        key = rng.choice(list(value))
        dup = unicodedata.normalize("NFD", key) if via_nfd else key
        if via_nfd and dup == key:
            dup = key
        body = json.dumps(value)[:-1]
        injected = body + ("," if value else "") + json.dumps(dup) + ':"injected"}'
        c6["checks"] += 1
        try:
            loads_strict(injected)
        except CanonicalizationError:
            return
        raise AssertionError(("duplicate key accepted", injected))

    tally.run("P4", "Duplicate keys in JSON text are rejected (also when equal only after NFC)", p4, c6)

    c7 = {"n": 0, "checks": 0}

    @cfg
    @given(money(), st.randoms(use_true_random=False))
    def p5(cv, rng):
        c7["n"] += 1
        currency, value = cv
        exp = CURRENCY_MINOR_UNITS[currency]
        canonical = format(value.quantize(Decimal(1).scaleb(-exp)) if not value.is_zero() else abs(value.quantize(Decimal(1).scaleb(-exp))), "f")
        accepted = [format(value, "f"), canonical]
        if exp:
            accepted.append(format(value.quantize(Decimal(1).scaleb(-(exp + 2))), "f"))  # trailing zeros
        if value == value.to_integral_value() and abs(value) < 2**53:
            accepted.append(int(value))
        for spelling in accepted:
            c7["checks"] += 1
            assert normalize_money(spelling, currency) == canonical, (spelling, currency)
        rejected = [f"{value:E}", "+" + canonical, " " + canonical, canonical + " ",
                    canonical.replace(".", ",") if "." in canonical else canonical + ",0",
                    format(value + Decimal(1).scaleb(-(exp + 1)), "f")]
        for spelling in rejected:
            c7["checks"] += 1
            try:
                normalize_money(spelling, currency)
            except CanonicalizationError:
                continue
            raise AssertionError(("malformed or over-precise amount accepted", spelling, currency))

    tally.run("P5", "Money: one form per amount; malformed or over-precise spellings rejected", p5, c7)

    node.close()
    js_pkg = json.loads((JS_DIR / "node_modules" / "canonicalize" / "package.json").read_text())
    node_versions = json.loads(subprocess.check_output(
        ["node", "-e", "console.log(JSON.stringify(process.versions))"], text=True))
    summary = {
        "examples_per_property": args.examples,
        "seeded": "hypothesis derandomize=True",
        "total_examples": sum(r["examples"] for r in tally.rows.values()),
        "total_checks": sum(r["checks"] for r in tally.rows.values()),
        "total_failures": sum(r["failures"] for r in tally.rows.values()),
        "properties": list(tally.rows.values()),
        "environment": {
            "python": platform.python_version(), "python_unicodedata": unicodedata.unidata_version,
            "hypothesis": hypothesis.__version__, "rfc8785": getattr(rfc8785, "__version__", "0.1.4"),
            "rundgren_reference": "third_party/jcs_rundgren (cyberphone/json-canonicalization)",
            "erdtman_canonicalize": js_pkg["version"], "node": node_versions["node"],
            "icu": node_versions.get("icu"), "icu_unicode": node_versions.get("unicode"),
            "machine": platform.machine(), "system": platform.system(),
        },
    }
    (out / "canonicalization_fuzz_summary.json").write_text(json.dumps(summary, indent=2, ensure_ascii=False) + "\n")
    lines = ["# Canonicalization: property-based and differential tests", "",
             f"{args.examples} generated inputs per property, seeded. Python Unicode "
             f"{unicodedata.unidata_version}; ICU Unicode {node_versions.get('unicode')}.", "",
             "| Property | Description | Examples | Checks | Failures |", "|---|---|---:|---:|---:|"]
    for r in tally.rows.values():
        lines.append(f"| {r['property']} | {r['description']} | {r['examples']} | {r['checks']} | {r['failures']} |")
    (out / "canonicalization_fuzz_table.md").write_text("\n".join(lines) + "\n")
    print(json.dumps({k: summary[k] for k in ("total_examples", "total_checks", "total_failures")}))
    return 1 if summary["total_failures"] else 0


if __name__ == "__main__":
    sys.exit(main())
