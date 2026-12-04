"""k-of-n with n = 3 and journal appends through the roots.

Two independent roots run as separate processes, each with its own journal and its
own signing key. Root A reads the primary store in this process.
"""
import contextlib
import os
import socket
import subprocess
import sys
import tempfile
import time
import unittest
import urllib.error
import urllib.request
import json
from pathlib import Path

from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric import ec

REPO_ROOT = Path(__file__).resolve().parents[1]
HOST = "127.0.0.1"
TOKEN = "test-append-token"


def free_port() -> int:
    with contextlib.closing(socket.socket()) as sock:
        sock.bind((HOST, 0))
        return sock.getsockname()[1]


def _keypair(directory: Path, name: str):
    key = ec.generate_private_key(ec.SECP256R1())
    private, public = directory / f"{name}.pem", directory / f"{name}.pub.pem"
    private.write_bytes(key.private_bytes(serialization.Encoding.PEM, serialization.PrivateFormat.PKCS8,
                                          serialization.NoEncryption()))
    public.write_bytes(key.public_key().public_bytes(serialization.Encoding.PEM,
                                                     serialization.PublicFormat.SubjectPublicKeyInfo))
    return private, public


class QuorumTest(unittest.TestCase):
    def setUp(self) -> None:
        self._tmp = tempfile.TemporaryDirectory()
        self.tmp = Path(self._tmp.name)
        from app import commitment_confinement, db, referent_journal
        self.gate, self.db, self.journal = commitment_confinement, db, referent_journal
        self._saved = {(m, n): getattr(m, n) for m, n in [
            (db, "DB_PATH"), (referent_journal, "JOURNAL_ENABLED"), (referent_journal, "JOURNAL_WRITER"),
            (referent_journal, "JOURNAL_ROOT_URLS"), (referent_journal, "APPEND_TOKEN"),
            (commitment_confinement, "KOFN_ENABLED"), (commitment_confinement, "KOFN_ROOT_B_MODE"),
            (commitment_confinement, "KOFN_ROOT_URLS"), (commitment_confinement, "KOFN_ROOT_PUBLIC_KEYS"),
            (commitment_confinement, "KOFN_K")]}
        db.DB_PATH = self.tmp / "bank.db"
        db.init_db()
        self.roots = {}
        for name in ("b", "c"):
            private, public = _keypair(self.tmp, f"root_{name}")
            self.roots[name] = {"journal": self.tmp / f"journal_{name}.db", "key": private, "pub": public,
                                "port": free_port(), "proc": None}
        with db.db_connect() as conn:
            self.user = conn.execute(
                "INSERT INTO users (email,password_hash,created_at) VALUES ('q@example.invalid','x',0)").lastrowid
            self.payee = conn.execute(
                "INSERT INTO beneficiaries (user_id,name,bank,account_number,created_at) "
                "VALUES (?,'Payee','Bank','700001',0)", (self.user,)).lastrowid
        self.scope = {"from_account": 1, "amount": "250.00", "currency": "USD", "beneficiary_id": self.payee}
        self.context = {"rp_id": "poia-demo-bank"}

    def tearDown(self) -> None:
        for root in self.roots.values():
            self._stop(root)
        for (module, name), value in self._saved.items():
            setattr(module, name, value)
        self._tmp.cleanup()

    # -------------------------------------------------------------- process control
    def _start(self, root) -> None:
        env = dict(os.environ, PYTHONPATH=str(REPO_ROOT), POIA_DB_PATH=str(self.tmp / "unused.db"),
                   POIA_REFERENT_JOURNAL_PATH=str(root["journal"]), POIA_REFERENT_JOURNAL_ENABLED="true",
                   POIA_ROOT_B_SIGNING_KEY=str(root["key"]), POIA_ROOT_APPEND_TOKEN=TOKEN)
        root["proc"] = subprocess.Popen(
            [sys.executable, "-m", "app.root_b_service", "--host", HOST, "--port", str(root["port"]),
             "--source", "journal"], cwd=str(REPO_ROOT), env=env,
            stdout=subprocess.DEVNULL, stderr=subprocess.PIPE)
        deadline = time.time() + 15
        while time.time() < deadline:
            if root["proc"].poll() is not None:
                self.fail(root["proc"].stderr.read().decode(errors="replace")[:400])
            try:
                with contextlib.closing(socket.create_connection((HOST, root["port"]), 0.25)):
                    return
            except OSError:
                time.sleep(0.05)
        self.fail("root never became reachable")

    def _stop(self, root) -> None:
        proc = root.get("proc")
        if proc is not None and proc.poll() is None:
            proc.terminate()
            with contextlib.suppress(subprocess.TimeoutExpired):
                proc.wait(timeout=5)
        root["proc"] = None

    def _url(self, root) -> str:
        return f"http://{HOST}:{root['port']}"

    def _configure(self, k: int = 2) -> None:
        urls = [self._url(r) for r in self.roots.values()]
        self.gate.KOFN_ENABLED, self.gate.KOFN_ROOT_B_MODE, self.gate.KOFN_K = True, "service", k
        self.gate.KOFN_ROOT_URLS = urls
        self.gate.KOFN_ROOT_PUBLIC_KEYS = [str(r["pub"]) for r in self.roots.values()]
        self.journal.JOURNAL_ENABLED, self.journal.JOURNAL_WRITER = True, "roots"
        self.journal.JOURNAL_ROOT_URLS, self.journal.APPEND_TOKEN = urls, TOKEN

    def _journal_payee(self) -> None:
        with self.db.db_connect() as conn:
            self.journal.record_beneficiary(conn, self.payee)

    def _gate(self):
        return self.gate.agreed_commitment(action="transfer", scope=self.scope, context=self.context)

    def _corrupt_primary(self) -> None:
        with self.db.db_connect() as conn:
            conn.execute("UPDATE beneficiaries SET account_number='ATTACKER-1' WHERE id=?", (self.payee,))

    # -------------------------------------------------------------- tests
    def test_appends_go_to_every_root(self) -> None:
        for root in self.roots.values():
            self._start(root)
        self._configure()
        self._journal_payee()
        reason, agreed = self._gate()
        self.assertIsNone(reason)
        self.assertEqual(agreed["to"]["account_number"], "700001")

    def test_corrupted_primary_is_outvoted_and_execution_would_refuse(self) -> None:
        for root in self.roots.values():
            self._start(root)
        self._configure()
        self._journal_payee()
        self._corrupt_primary()
        reason, agreed = self._gate()
        self.assertIsNone(reason, "two honest roots agree")
        self.assertEqual(agreed["to"]["account_number"], "700001", "the attacker's value is never committed")
        from app import core
        (commitment,) = core.compute_referent_commitments("transfer", self.scope, agreed=agreed)
        body = {"action": "transfer", "scope": self.scope,
                "context": {**self.context, "referent_commitments": [commitment]}}
        self.assertEqual(core.verify_referent_commitments(body), "referent_state_mismatch",
                         "the rewritten primary record does not match the committed value")

    def test_one_root_down_is_tolerated_by_two_of_three(self) -> None:
        for root in self.roots.values():
            self._start(root)
        self._configure()
        self._journal_payee()
        self._stop(self.roots["c"])
        self.assertIsNone(self._gate()[0])

    def test_one_root_down_plus_corruption_is_refused(self) -> None:
        for root in self.roots.values():
            self._start(root)
        self._configure()
        self._journal_payee()
        self._stop(self.roots["c"])
        self._corrupt_primary()
        self.assertEqual(self._gate(), ("commitment_root_disagreement", None))

    def test_two_roots_down_is_unavailable(self) -> None:
        self._configure()
        self.assertEqual(self._gate(), ("commitment_quorum_unavailable", None))

    def test_append_needs_token_projected_content_and_forward_version(self) -> None:
        root = self.roots["b"]
        self._start(root)

        def post(body, token=TOKEN):
            request = urllib.request.Request(
                f"{self._url(root)}/append", data=json.dumps(body).encode(), method="POST",
                headers={"Content-Type": "application/json", "Authorization": f"Bearer {token}"})
            try:
                with urllib.request.urlopen(request, timeout=5) as response:
                    return response.status
            except urllib.error.HTTPError as exc:
                return exc.code

        entry = {"referent_type": "beneficiary", "referent_id": 7, "version": 1,
                 "content": {"name": "P", "bank": "B", "account_number": "1"}}
        self.assertEqual(post(entry, token="wrong"), 403)
        self.assertEqual(post({**entry, "content": {"name": "P"}}), 400)
        self.assertEqual(post(entry), 200)
        self.assertEqual(post(entry), 409, "the same version cannot be written twice")
        self.assertEqual(post({**entry, "version": 2}), 200)


def test_concurrent_appends_of_one_version_admit_exactly_one(tmp_path, monkeypatch):
    import threading
    from app import referent_journal as journal
    monkeypatch.setattr(journal, "JOURNAL_PATH", tmp_path / "journal.db")
    journal.init_journal()
    outcomes = []

    def append():
        try:
            journal.append_local("beneficiary", 1, 1, {"name": "a", "bank": "b", "account_number": "1"},
                                 monotonic=True)
            outcomes.append("ok")
        except journal.JournalConflict:
            outcomes.append("conflict")

    threads = [threading.Thread(target=append) for _ in range(8)]
    for thread in threads:
        thread.start()
    for thread in threads:
        thread.join()
    assert sorted(outcomes) == ["conflict"] * 7 + ["ok"]


def test_quorum_ignores_a_report_without_canonical_form(monkeypatch):
    from app import commitment_confinement as gate
    honest = {"to": {"name": "P", "bank": "B", "account_number": "1", "version": 1}}
    monkeypatch.setattr(gate, "KOFN_K", 2)
    monkeypatch.setattr(gate, "collect_reports", lambda *a: (
        [("root_a", honest), ("b", {"amount": 1.0}), ("c", honest)], {}))
    assert gate._quorum("transfer", {}, {}, honest) == (None, honest)
    monkeypatch.setattr(gate, "collect_reports", lambda *a: ([("root_a", honest), ("b", {"amount": 1.0})], {}))
    assert gate._quorum("transfer", {}, {}, honest) == ("commitment_root_disagreement", None)
