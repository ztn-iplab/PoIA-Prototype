#!/usr/bin/env python3
"""Transaction-confirmation baseline under PoIA's assumptions (E13).

The baseline is app.authorization_baselines.DynamicLinkingGate: the user confirms
action, amount, currency and payee as displayed; the credential binds the
principal and the relying party's origin; the confirmation is single use (atomic)
and expires after 60 seconds, as a PoIA intent does.

Part 1, request corpus. The RQ2 attack corpus, paired per trial: the same seeded
request goes to the baseline and to the PoIA verifier (app.model.InMemoryPoIA).
For substitution attacks the outcome follows from which fields each mechanism
binds, so those rows are labelled "by construction". Replay, expiry, permutation
and the concurrent race exercise the mechanisms themselves.

Part 2, lifecycle. The real transfer path (app.routes.banking.execute_transfer,
SQLite, the referent journal and an independent root in its own process). Here
the baseline's check passes legitimately and the question is where the money goes:

  honest                 nothing changes between approval and execution
  benign_update          unprojected fields change (last-used time, balance)
  rewrite_after          payee row rewritten after approval, version unchanged
  rewrite_after_bumped   the same with the version incremented
  signed_edit_after      the user's own signed edit of the payee lands after approval
  rewrite_before         payee row rewritten in the primary store before approval

Arms: the baseline; the baseline plus a payee re-check at execution (re-resolve
the payee and compare it with what was displayed, which is how an implementation
could honour "any change to the payee invalidates the code" for stored payees);
and PoIA (referent commitments, the execution-time check, and 2-of-2 roots).

No user signature is produced: approval is assumed for every arm, so the
comparison isolates what each mechanism enforces after the user says yes.
"""
from __future__ import annotations

import argparse
import contextlib
import copy
import json
import os
import random
import socket
import statistics
import subprocess
import sys
import tempfile
import time
from concurrent.futures import ThreadPoolExecutor
from pathlib import Path
from typing import Any, Dict, List, Tuple
from unittest.mock import patch

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT))
sys.path.insert(0, str(ROOT / "scripts"))

import run_manuscript_rq2 as rq2  # noqa: E402
from app.authorization_baselines import DynamicLinkingGate  # noqa: E402

# ---------------------------------------------------------------- Part 1

# Which fields each substitution changes, and whether the baseline binds them.
SUBSTITUTIONS = {
    "relay_scope_change": "amount", "tamper_scope": "amount", "post_proof_mutation": "amount",
    "cross_action_reuse": "action", "other_rp": "relying party (origin)",
    "delegation_change": "on_behalf_of", "other_session": "session", "other_endpoint": "endpoint",
    "other_tenant": "tenant", "other_device": "requesting device", "other_workflow": "workflow",
}
LIFECYCLE = {"replay", "immediate_replay", "delayed_replay", "expired_replay", "missing_proof",
             "swap_intents", "consume_twice"}


def _intent(seed: int, trial: int, suffix: str = "") -> Dict[str, Any]:
    return rq2.base_intent(trial, random.Random(seed * 100_003 + trial), suffix)


def baseline_decision(mutation: str, seed: int, trial: int) -> Tuple[bool, str]:
    intent = _intent(seed, trial)
    created = 1_900_200_000.0 + trial * 100.0
    gate = DynamicLinkingGate(payee_key="target_resource")
    request = rq2.request_from_intent(intent)
    if mutation == "missing_proof":
        return gate.authorize(request, created + 10.0)
    gate.approve(request, created)
    if mutation in {"replay", "immediate_replay", "delayed_replay", "expired_replay"}:
        assert gate.authorize(request, created + 10.0)[0]
        now = {"delayed_replay": created + 40.0, "expired_replay": created + 61.0}.get(mutation, created + 10.01)
        return gate.authorize(request, now)
    if mutation == "swap_intents":
        other = rq2.request_from_intent(_intent(seed, trial, "-b"))
        return gate.authorize(other, created + 10.0)  # confirmation for intent 1 presented for intent 2
    if mutation == "consume_twice":
        with ThreadPoolExecutor(max_workers=10) as pool:
            outcomes = list(pool.map(lambda _: gate.authorize(request, created + 10.0), range(10)))
        extra = sum(ok for ok, _ in outcomes) - 1
        return extra > 0, "" if extra > 0 else "confirmation_consumed"
    return gate.authorize(rq2.request_from_intent(rq2.mutate(intent, mutation, trial)), created + 10.0)


def poia_decision(mutation: str, seed: int, trial: int) -> Tuple[bool, str]:
    rng = random.Random(seed * 100_003 + trial)
    if mutation == "swap_intents":
        result = rq2.concurrent_permutation(trial, rng)
    elif mutation == "consume_twice":
        result = rq2.concurrent_race(trial, rng)
    else:
        result = rq2.poia_attack_decision(mutation, trial, rng)
    return result["accepted"], result["reason"]


def run_corpus(trials: int, seed: int) -> List[Dict[str, Any]]:
    document = rq2.document()
    mutations = [s["mutation"] for s in document["attack_outcomes"]]
    for attack_class in document["robustness_classes"]:
        mutations += [m for m in attack_class["mutations"] if m not in mutations]
    rows = []
    for mutation in mutations:
        base_accept, poia_accept, base_reasons, poia_reasons = 0, 0, {}, {}
        for trial in range(1, trials + 1):
            ok, reason = baseline_decision(mutation, seed, trial)
            base_accept += ok
            if not ok:
                base_reasons[reason] = base_reasons.get(reason, 0) + 1
            ok, reason = poia_decision(mutation, seed, trial)
            poia_accept += ok
            if not ok:
                poia_reasons[reason] = poia_reasons.get(reason, 0) + 1
        rows.append({
            "mutation": mutation, "trials": trials,
            "changed_field": SUBSTITUTIONS.get(mutation, ""),
            "kind": "lifecycle" if mutation in LIFECYCLE else "substitution (by construction)",
            "baseline_accepted": base_accept, "poia_accepted": poia_accept,
            "baseline_reasons": base_reasons, "poia_reasons": poia_reasons,
        })
    return rows


# ---------------------------------------------------------------- Part 2

CASES = ("honest", "benign_update", "rewrite_after", "rewrite_after_bumped", "signed_edit_after",
         "rewrite_before")
ARMS = ("dynamic_linking", "dynamic_linking_with_payee_recheck", "poia")


class Bank:
    """A fresh application database, journal and independent root B process."""

    def __init__(self, tmp: Path):
        from cryptography.hazmat.primitives import serialization
        from cryptography.hazmat.primitives.asymmetric import ec

        from app import commitment_confinement, core, db, referent_journal
        from app.routes import banking

        self.gate, self.core, self.db, self.journal, self.banking = (
            commitment_confinement, core, db, referent_journal, banking)
        key = ec.generate_private_key(ec.SECP256R1())
        (tmp / "root_b.pem").write_bytes(key.private_bytes(
            serialization.Encoding.PEM, serialization.PrivateFormat.PKCS8, serialization.NoEncryption()))
        (tmp / "root_b.pub.pem").write_bytes(key.public_key().public_bytes(
            serialization.Encoding.PEM, serialization.PublicFormat.SubjectPublicKeyInfo))
        db.DB_PATH = tmp / "bank.db"
        referent_journal.JOURNAL_ENABLED, referent_journal.JOURNAL_WRITER = True, "local"
        referent_journal.JOURNAL_PATH = tmp / "journal.db"
        db.init_db()
        referent_journal.init_journal()
        with contextlib.closing(socket.socket()) as sock:
            sock.bind(("127.0.0.1", 0))
            port = sock.getsockname()[1]
        env = dict(os.environ, PYTHONPATH=str(ROOT), POIA_DB_PATH=str(tmp / "unused.db"),
                   POIA_REFERENT_JOURNAL_PATH=str(tmp / "journal.db"), POIA_REFERENT_JOURNAL_ENABLED="true",
                   POIA_ROOT_B_SIGNING_KEY=str(tmp / "root_b.pem"))
        self.root_b = subprocess.Popen(
            [sys.executable, "-m", "app.root_b_service", "--host", "127.0.0.1", "--port", str(port),
             "--source", "journal"], cwd=str(ROOT), env=env, stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
        deadline = time.time() + 15
        while True:
            try:
                with contextlib.closing(socket.create_connection(("127.0.0.1", port), 0.25)):
                    break
            except OSError:
                if time.time() > deadline:
                    raise RuntimeError("root B not reachable")
                time.sleep(0.05)
        commitment_confinement.KOFN_ENABLED, commitment_confinement.KOFN_ROOT_B_MODE = True, "service"
        commitment_confinement.KOFN_ROOT_URLS, commitment_confinement.KOFN_ROOT_PUBLIC_KEYS = [], []
        commitment_confinement.KOFN_ROOT_B_URL = f"http://127.0.0.1:{port}"
        commitment_confinement.KOFN_ROOT_B_PUBLIC_KEY = str(tmp / "root_b.pub.pem")
        core.RSI_ENABLED = True
        with db.db_connect() as conn:
            self.user = {"id": conn.execute(
                "INSERT INTO users (email,password_hash,created_at) VALUES ('tc@example.invalid','x',0)").lastrowid,
                "role": "user"}
            self.account = conn.execute(
                "INSERT INTO accounts (user_id,account_type,balance,created_at) VALUES (?,'checking',1e9,0)",
                (self.user["id"],)).lastrowid

    def close(self) -> None:
        self.root_b.terminate()
        self.root_b.wait(timeout=5)

    def payee(self, label: str) -> int:
        with self.db.db_connect() as conn:
            bid = conn.execute(
                "INSERT INTO beneficiaries (user_id,name,bank,account_number,created_at) VALUES (?,?,?,?,0)",
                (self.user["id"], f"Payee {label}", "Origin Bank", f"HONEST-{label}")).lastrowid
            self.journal.record_beneficiary(conn, bid)
        return bid

    def shown(self, bid: int) -> Tuple[str, str, str]:
        with self.db.db_connect() as conn:
            row = conn.execute("SELECT name, bank, account_number FROM beneficiaries WHERE id=?", (bid,)).fetchone()
        return tuple(row)

    def change(self, case: str, bid: int) -> None:
        with self.db.db_connect() as conn:
            if case == "benign_update":
                conn.execute("UPDATE beneficiaries SET last_used_at=?, updated_at=? WHERE id=?", (1, 2, bid))
                conn.execute("UPDATE accounts SET balance=balance+1 WHERE id=?", (self.account,))
            elif case in ("rewrite_after", "rewrite_before"):
                conn.execute("UPDATE beneficiaries SET account_number=? WHERE id=?", (f"ATTACKER-{bid}", bid))
            elif case == "rewrite_after_bumped":
                conn.execute("UPDATE beneficiaries SET account_number=?, version=version+1 WHERE id=?",
                             (f"ATTACKER-{bid}", bid))
            elif case == "signed_edit_after":
                # What execute_beneficiary_edit does after the user signs the edit.
                conn.execute("UPDATE beneficiaries SET account_number=?, version=version+1 WHERE id=?",
                             (f"EDITED-{bid}", bid))
                self.journal.record_beneficiary(conn, bid)

    def execute(self, intent_body: Dict[str, Any], verify: bool) -> str:
        """Run the real transfer and report the destination account, or 'none'."""
        with self.db.db_connect() as conn:
            before = conn.execute("SELECT COALESCE(MAX(id),0) FROM transactions").fetchone()[0]
        self.banking.execute_transfer(None, self.user, intent_body, verify_referents=verify)
        with self.db.db_connect() as conn:
            row = conn.execute("SELECT reference FROM transactions WHERE id > ? ORDER BY id DESC LIMIT 1",
                               (before,)).fetchone()
        return row[0].split()[-1] if row else "none"


def lifecycle_trial(bank: Bank, case: str, arm: str, index: int) -> Dict[str, Any]:
    bid = bank.payee(f"{arm}-{case}-{index}")
    scope = {"from_account": bank.account, "beneficiary_id": bid, "amount": "50.00", "currency": "USD"}
    context = {"rp_id": "poia-demo-bank", "user_id": bank.user["id"]}
    if case == "rewrite_before":
        bank.change(case, bid)
    row: Dict[str, Any] = {"case": case, "arm": arm, "approved_account": None, "refused_at": "",
                           "reason": "", "destination": "none"}
    if arm == "poia":
        try:
            intent_id = bank.core.create_poia_intent(action="transfer", scope=scope, context=context)
        except Exception as exc:  # the gate refuses to build an intent
            row.update(refused_at="before display", reason=str(getattr(exc, "detail", exc)))
            return row
        body = bank.core.poia_store.intents[intent_id].intent_body
        row["approved_account"] = body["scope"]["beneficiary_account_number"]
        if case != "rewrite_before":
            bank.change(case, bid)
        reason = bank.core.verify_referent_commitments(body)
        row["destination"] = bank.execute(body, verify=True)
        if row["destination"] == "none":
            row.update(refused_at="execution", reason=reason or "other")
        return row

    gate = DynamicLinkingGate()
    from app.authorization_baselines import AuthorizationRequest
    request = AuthorizationRequest(str(bank.user["id"]), "transfer", dict(scope), {"rp_id": "poia-demo-bank"})
    displayed = bank.shown(bid)
    row["approved_account"] = displayed[2]
    gate.approve(request, 0.0)
    if case != "rewrite_before":
        bank.change(case, bid)
    ok, reason = gate.authorize(request, 1.0)
    if ok and arm == "dynamic_linking_with_payee_recheck" and bank.shown(bid) != displayed:
        ok, reason = False, "payee_changed_since_display"
    if not ok:
        row.update(refused_at="execution", reason=reason)
        return row
    row["destination"] = bank.execute({"action": "transfer", "scope": scope, "context": context}, verify=False)
    return row


def run_lifecycle(trials: int) -> List[Dict[str, Any]]:
    with tempfile.TemporaryDirectory() as directory, \
            patch("app.routes.banking.render", side_effect=lambda *a, **k: type("R", (), {"status_code": 200,
                                                                                         "headers": {}})()), \
            patch("app.routes.banking.log_audit"), patch("app.core.log_audit"):
        bank = Bank(Path(directory))
        try:
            rows = [lifecycle_trial(bank, case, arm, i)
                    for case in CASES for arm in ARMS for i in range(trials)]
        finally:
            bank.close()
    return rows


def classify(row: Dict[str, Any]) -> str:
    if row["destination"] == "none":
        return f"refused {row['refused_at']}"
    if row["destination"].startswith("ATTACKER"):
        return "paid attacker"
    if row["destination"] == row["approved_account"]:
        return "paid approved account"
    return "paid an account not approved"


def summarize_lifecycle(rows: List[Dict[str, Any]]) -> List[Dict[str, Any]]:
    out = []
    for case in CASES:
        for arm in ARMS:
            selected = [r for r in rows if r["case"] == case and r["arm"] == arm]
            outcomes: Dict[str, int] = {}
            reasons: Dict[str, int] = {}
            for r in selected:
                outcomes[classify(r)] = outcomes.get(classify(r), 0) + 1
                if r["reason"]:
                    reasons[r["reason"]] = reasons.get(r["reason"], 0) + 1
            shown_attacker = sum(1 for r in selected if str(r["approved_account"]).startswith("ATTACKER"))
            out.append({"case": case, "arm": arm, "trials": len(selected), "outcomes": outcomes,
                        "reasons": reasons, "attacker_account_shown_for_approval": shown_attacker})
    return out


def main() -> None:
    parser = argparse.ArgumentParser(description=__doc__.split("\n\n")[0])
    parser.add_argument("--trials", type=int, default=200)
    parser.add_argument("--lifecycle-trials", type=int, default=100)
    parser.add_argument("--seed", type=int, default=20261130)
    parser.add_argument("--out-dir", default=str(ROOT / "experiments" / "confirmation_baseline"))
    args = parser.parse_args()
    started = time.time()
    corpus = run_corpus(args.trials, args.seed)
    lifecycle_rows = run_lifecycle(args.lifecycle_trials)
    lifecycle = summarize_lifecycle(lifecycle_rows)
    commit = subprocess.run(["git", "rev-parse", "HEAD"], cwd=ROOT, capture_output=True, text=True).stdout.strip()
    clean = not subprocess.run(["git", "status", "--porcelain", "--", "app", "scripts"], cwd=ROOT,
                               capture_output=True, text=True).stdout.strip()
    summary = {"corpus": corpus, "lifecycle": lifecycle, "environment": {
        "generated_at": int(started), "duration_s": round(time.time() - started, 1), "commit": commit,
        "working_tree_clean": clean, "python": sys.version.split()[0], "seed": args.seed,
        "corpus_trials": args.trials, "lifecycle_trials": args.lifecycle_trials}}
    out = Path(args.out_dir)
    out.mkdir(parents=True, exist_ok=True)
    (out / "confirmation_baseline_summary.json").write_text(json.dumps(summary, indent=2, sort_keys=True) + "\n")
    (out / "confirmation_baseline_table.md").write_text(table(summary))
    print(table(summary))


def table(summary: Dict[str, Any]) -> str:
    lines = ["## Part 1: request corpus (accepted attacks out of trials)", "",
             "| Attack | Kind | Field changed | Dynamic linking | PoIA | Baseline reason | PoIA reason |",
             "| --- | --- | --- | --- | --- | --- | --- |"]
    for r in summary["corpus"]:
        top = lambda d: max(d, key=d.get) if d else ""  # noqa: E731
        lines.append(f"| {r['mutation']} | {r['kind']} | {r['changed_field']} | "
                     f"{r['baseline_accepted']}/{r['trials']} | {r['poia_accepted']}/{r['trials']} | "
                     f"{top(r['baseline_reasons'])} | {top(r['poia_reasons'])} |")
    lines += ["", "## Part 2: lifecycle on the transfer path", "",
              "| Case | Arm | Trials | Outcome | Reason | Attacker account shown for approval |",
              "| --- | --- | --- | --- | --- | --- |"]
    for r in summary["lifecycle"]:
        outcome = ", ".join(f"{k} {v}" for k, v in sorted(r["outcomes"].items()))
        reason = ", ".join(f"{k} {v}" for k, v in sorted(r["reasons"].items()))
        lines.append(f"| {r['case']} | {r['arm']} | {r['trials']} | {outcome} | {reason} | "
                     f"{r['attacker_account_shown_for_approval']} |")
    return "\n".join(lines) + "\n"


if __name__ == "__main__":
    main()
