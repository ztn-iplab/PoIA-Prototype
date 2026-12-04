"""Relying-party side of the root isolation harness. Not run directly.

scripts/run_root_isolation_harness.py starts this as the unprivileged user
``poia_rp`` (or, for the ``probe`` phase, as a root's user) with one JSON
argument naming the phase, and reads one JSON object from stdout.
"""
from __future__ import annotations

import json
import os
import sqlite3
import sys
import time
import urllib.error
import urllib.request
from typing import Any, Dict, List

CONFIG = json.loads(sys.argv[1])
PATHS: Dict[str, str] = CONFIG.get("paths", {})


# ---------------------------------------------------------------- access probes

def _attempt(operation, target: str) -> Dict[str, str]:
    try:
        operation(target)
        return {"target": target, "outcome": "allowed"}
    except PermissionError as exc:
        return {"target": target, "outcome": "denied", "error": type(exc).__name__}
    except sqlite3.Error as exc:
        return {"target": target, "outcome": "denied", "error": f"sqlite3: {exc}"}
    except OSError as exc:
        return {"target": target, "outcome": "denied", "error": f"{type(exc).__name__}: {exc.strerror}"}


def _read(path: str) -> None:
    with open(path, "rb") as handle:
        handle.read(1)


def _write_into(directory: str) -> None:
    with open(os.path.join(directory, "planted.txt"), "w") as handle:
        handle.write("x")


def _attach_and_forge(journal: str) -> None:
    """What SQL injection on the caller's own database connection could try."""
    conn = sqlite3.connect(CONFIG["own_db"])
    try:
        conn.execute("ATTACH DATABASE ? AS j", (journal,))
        conn.execute("INSERT INTO j.referent_journal (referent_type, referent_id, version, content_json, "
                     "recorded_at) VALUES ('beneficiary', 1, 99, '{}', 0)")
        conn.commit()
    finally:
        conn.close()


def _open_sqlite(path: str) -> None:
    conn = sqlite3.connect(f"file:{path}?mode=ro", uri=True)
    try:
        conn.execute("SELECT count(*) FROM sqlite_master").fetchone()
    finally:
        conn.close()


def _signal(pid: str) -> None:
    os.kill(int(pid), 0)


def phase_probe() -> Dict[str, Any]:
    operations = {"read": _read, "write_into": _write_into, "attach_and_forge": _attach_and_forge,
                  "open_sqlite": _open_sqlite, "signal": _signal}
    return {"uid": os.getuid(), "results": [
        {"check": check, "operation": op, **_attempt(operations[op], target)}
        for check, op, target in CONFIG["probes"]]}


# ---------------------------------------------------------------- gate scenarios

def _app():
    from app import commitment_confinement as gate, core, db, referent_journal as journal
    return gate, core, db, journal


def _configure(gate, mode: str) -> None:
    """mode: 'root_a_only', '2of2' (A + B), '2of3' (A + B + C)."""
    gate.KOFN_ENABLED = mode != "root_a_only"
    gate.KOFN_ROOT_B_MODE = "service"
    gate.KOFN_K = 2
    if mode == "2of3":
        gate.KOFN_ROOT_URLS = list(CONFIG["root_urls"])
        gate.KOFN_ROOT_PUBLIC_KEYS = list(CONFIG["root_keys"])
    else:
        gate.KOFN_ROOT_URLS, gate.KOFN_ROOT_PUBLIC_KEYS = [], []
        gate.KOFN_ROOT_B_URL = CONFIG["root_urls"][0]
        gate.KOFN_ROOT_B_PUBLIC_KEY = CONFIG["root_keys"][0]


_USER: List[int] = []


def _user(db) -> int:
    if not _USER:
        with db.db_connect() as conn:
            _USER.append(conn.execute(
                "INSERT INTO users (email, password_hash, created_at) VALUES (?, 'unused', 0)",
                (f"isolation-{CONFIG['phase']}-{time.time_ns()}@example.invalid",)).lastrowid)
    return _USER[0]


def _beneficiary(db, journal, label: str) -> Dict[str, Any]:
    """Created as the application does: primary write, then the journal entry,
    which in this configuration is sent to every root's /append."""
    honest = f"7{time.time_ns() % 10**11:011d}"
    with db.db_connect() as conn:
        bid = conn.execute(
            "INSERT INTO beneficiaries (user_id, name, bank, account_number, created_at) VALUES (?,?,?,?,0)",
            (_user(db), f"Payee {label}", "Origin Bank", honest)).lastrowid
        journal.record_beneficiary(conn, bid)
    return {"id": bid, "honest": honest, "name": f"Payee {label}"}


def _corrupt(db, beneficiary_id: int) -> str:
    """Rewrite the primary row in place, version untouched (as SQL injection would)."""
    attacker = f"ATTACKER-{beneficiary_id}"
    with db.db_connect() as conn:
        conn.execute("UPDATE beneficiaries SET account_number=? WHERE id=?", (attacker, beneficiary_id))
    return attacker


def _scope(bid: int) -> Dict[str, Any]:
    return {"from_account": 1, "amount": "250.00", "currency": "USD", "beneficiary_id": bid}


CONTEXT = {"rp_id": "poia-demo-bank"}


def _decide(gate, core, bid: int) -> Dict[str, Any]:
    """Gate decision, the committed account number, and the execution-time check."""
    started = time.perf_counter()
    reason, agreed = gate.agreed_commitment(action="transfer", scope=_scope(bid), context=CONTEXT)
    gate_ms = (time.perf_counter() - started) * 1000.0
    out: Dict[str, Any] = {"gate_reason": reason, "gate_ms": gate_ms, "committed": None, "execution": None}
    if reason is None:
        (commitment,) = core.compute_referent_commitments("transfer", _scope(bid), agreed=agreed)
        out["committed"] = commitment["content"]["account_number"]
        body = {"action": "transfer", "scope": _scope(bid),
                "context": {**CONTEXT, "referent_commitments": [commitment]}}
        out["execution"] = core.verify_referent_commitments(body) or "allowed"
    return out


def _tally(rows: List[Dict[str, Any]], key: str) -> Dict[str, int]:
    counts: Dict[str, int] = {}
    for row in rows:
        value = str(row[key])
        counts[value] = counts.get(value, 0) + 1
    return counts


def _summarize(rows: List[Dict[str, Any]]) -> Dict[str, Any]:
    return {
        "trials": len(rows),
        "gate": _tally(rows, "gate_reason"),
        "execution": _tally(rows, "execution"),
        "attacker_value_committed": sum(1 for r in rows if str(r["committed"]).startswith("ATTACKER")),
        "attacker_value_executable": sum(1 for r in rows if str(r["committed"]).startswith("ATTACKER")
                                         and r["execution"] == "allowed"),
        "honest_executable": sum(1 for r in rows if r["execution"] == "allowed"
                                 and not str(r["committed"]).startswith("ATTACKER")),
        "gate_ms": sorted(r["gate_ms"] for r in rows),
    }


def phase_scenarios() -> Dict[str, Any]:
    """Paired honest/corrupted trials under each configuration in CONFIG['modes']."""
    gate, core, db, journal = _app()
    db.init_db()
    results = {}
    for mode in CONFIG["modes"]:
        _configure(gate, mode)
        honest, attack = [], []
        for index in range(CONFIG["trials"]):
            control = _beneficiary(db, journal, f"{mode}-control-{index}")
            honest.append(_decide(gate, core, control["id"]))
            target = _beneficiary(db, journal, f"{mode}-attack-{index}")
            _corrupt(db, target["id"])
            attack.append(_decide(gate, core, target["id"]))
        results[mode] = {"honest": _summarize(honest), "primary_corrupted": _summarize(attack)}
    return results


def phase_forged_root() -> Dict[str, Any]:
    """Root C's address is answered by an impostor with its own key. The impostor
    reports exactly what the attacker wants: the corrupted value for attacked
    payees, the honest value for controls. Neither report may count."""
    gate, core, db, journal = _app()
    db.init_db()
    _configure(gate, "2of3")
    impostor = CONFIG["impostor_url"]

    def impostor_journal(payee: Dict[str, Any], account_number: str) -> None:
        body = json.dumps({"referent_type": "beneficiary", "referent_id": payee["id"], "version": 1,
                           "content": {"name": payee["name"], "bank": "Origin Bank",
                                       "account_number": account_number}})
        request = urllib.request.Request(f"{impostor}/append", data=body.encode(), method="POST", headers={
            "Content-Type": "application/json", "Authorization": f"Bearer {CONFIG['impostor_token']}"})
        urllib.request.urlopen(request, timeout=5).close()

    honest, attack, reasons = [], [], {}
    for index in range(CONFIG["trials"]):
        control = _beneficiary(db, journal, f"forged-control-{index}")
        impostor_journal(control, control["honest"])
        honest.append(_decide(gate, core, control["id"]))
        target = _beneficiary(db, journal, f"forged-attack-{index}")
        attacker = _corrupt(db, target["id"])
        impostor_journal(target, attacker)
        attack.append(_decide(gate, core, target["id"]))
        _, failures = gate.collect_reports("transfer", _scope(target["id"]), CONTEXT,
                                           gate._root_a_canonical("transfer", _scope(target["id"]), CONTEXT))
        for url, reason in failures.items():
            key = f"{'impostor' if url == impostor else url}: {reason}"
            reasons[key] = reasons.get(key, 0) + 1
    return {"honest": _summarize(honest), "primary_corrupted": _summarize(attack),
            "discarded_reports": reasons}


def phase_append_auth() -> Dict[str, Any]:
    """The roots' /append refuses callers without the token."""
    out = {}
    for label, token in (("no_token", ""), ("wrong_token", "not-the-token")):
        request = urllib.request.Request(
            f"{CONFIG['root_urls'][0]}/append", method="POST",
            data=json.dumps({"referent_type": "beneficiary", "referent_id": 1, "version": 50,
                             "content": {"name": "x", "bank": "y", "account_number": "z"}}).encode(),
            headers={"Content-Type": "application/json", "Authorization": f"Bearer {token}"})
        try:
            with urllib.request.urlopen(request, timeout=5) as response:
                out[label] = response.status
        except urllib.error.HTTPError as exc:
            out[label] = exc.code
    return out


PHASES = {"probe": phase_probe, "scenarios": phase_scenarios, "forged_root": phase_forged_root,
          "append_auth": phase_append_auth}

if __name__ == "__main__":
    print(json.dumps(PHASES[CONFIG["phase"]]()))
