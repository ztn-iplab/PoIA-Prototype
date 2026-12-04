#!/usr/bin/env python3
"""End-to-end lifecycle with genuine signatures (E12, E15).

The real application runs under uvicorn with both strengthened gates on: the
commitment gate (Root A plus an independent Root B process reading its own
journal, 2-of-2) before an intent is shown, and the referent re-check inside the
execution transaction. Every step from the transfer request to the money moving
is an HTTP request to that server.

Signatures are genuine:
  WebAuthn  Chromium with a virtual CTAP2 authenticator (DevTools WebAuthn
            domain). The passkey is registered through the application's own
            registration ceremony, and each intent is signed by clicking the
            approval page's button: the page's own script runs the assertion.
  ZT        A software device holding a P-256 key, speaking the ZT-Authenticator
            protocol exactly as the mobile app does: an authenticated poll for the
            pending intent, a check that the received proof payload hashes to the
            announced value, and a signature over
            nonce|device_id|rp_id|poia-approve:<hash>. The key is in software, not
            in a phone's keystore.

What is not end-to-end: the harness creates the account, the ZT device
registration and the browser session directly in the database, because login and
enrolment are not part of the authorization lifecycle under test. Approval is
automatic, so the timings exclude human time.

Parts
  lifecycle  honest, benign update, payee rewritten after approval (between the
             signature and execution), payee rewritten before the request; each
             for both signing paths.
  race       a signed transfer and a signed edit of its payee executed at the same
             moment, repeatedly. Allowed outcomes: edit first (the transfer is
             refused) or transfer first (it pays the committed account). Anything
             else is a violation.
  latency    server time per request on the authorization path, broken into the
             parts reported by app/server_timing.py, with PoIA and without it (the
             same transfer executed directly on the session).
"""
from __future__ import annotations

import argparse
import base64
import contextlib
import csv
import hashlib
import http.client
import json
import os
import random
import re
import secrets
import socket
import statistics
import subprocess
import sys
import tempfile
import threading
import time
import urllib.parse
from pathlib import Path
from typing import Any, Dict, List, Optional, Tuple

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT))
RP = "poia-demo-bank"
AMOUNT = "150.00"  # every transfer needs PoIA in this prototype (the threshold setting is unused)
WARMUP = 10


def free_port() -> int:
    with contextlib.closing(socket.socket()) as sock:
        sock.bind(("127.0.0.1", 0))
        return sock.getsockname()[1]


def wait_port(port: int, proc: subprocess.Popen, what: str) -> None:
    deadline = time.time() + 30
    while time.time() < deadline:
        if proc.poll() is not None:
            raise RuntimeError(f"{what} exited: {proc.stderr.read().decode(errors='replace')[-1500:]}")
        try:
            with contextlib.closing(socket.create_connection(("127.0.0.1", port), 0.25)):
                return
        except OSError:
            time.sleep(0.05)
    raise RuntimeError(f"{what} not reachable")


def parse_timing(header: Optional[str]) -> Dict[str, float]:
    out: Dict[str, float] = {}
    for part in (header or "").split(","):
        match = re.match(r"\s*([\w-]+);dur=([0-9.]+)", part)
        if match:
            out[match.group(1)] = float(match.group(2))
    return out


# ---------------------------------------------------------------- the stack

class Stack:
    """Root B and the application, each its own process, sharing nothing but the
    journal file that the application writes and Root B reads."""

    def __init__(self, tmp: Path, poia_enabled: bool):
        from cryptography.hazmat.primitives import serialization
        from cryptography.hazmat.primitives.asymmetric import ec

        self.tmp = tmp
        tmp.mkdir(parents=True, exist_ok=True)
        (tmp / "data").mkdir(exist_ok=True)
        key = ec.generate_private_key(ec.SECP256R1())
        (tmp / "root_b.pem").write_bytes(key.private_bytes(
            serialization.Encoding.PEM, serialization.PrivateFormat.PKCS8, serialization.NoEncryption()))
        (tmp / "root_b.pub.pem").write_bytes(key.public_key().public_bytes(
            serialization.Encoding.PEM, serialization.PublicFormat.SubjectPublicKeyInfo))
        self.db_path, self.journal_path = tmp / "bank.db", tmp / "journal.db"
        self.secret = secrets.token_hex(32)
        root_port, self.port = free_port(), free_port()
        self.base = f"http://localhost:{self.port}"
        common = {"PYTHONPATH": str(ROOT), "PYTHONDONTWRITEBYTECODE": "1", "POIA_DATA_DIR": str(tmp / "data"),
                  "POIA_REFERENT_JOURNAL_ENABLED": "true", "POIA_REFERENT_JOURNAL_PATH": str(self.journal_path)}
        self.root_b = subprocess.Popen(
            [sys.executable, "-m", "app.root_b_service", "--host", "127.0.0.1", "--port", str(root_port),
             "--source", "journal"], cwd=str(ROOT), stdout=subprocess.DEVNULL, stderr=subprocess.PIPE,
            env={**os.environ, **common, "POIA_DB_PATH": str(tmp / "unused.db"),
                 "POIA_ROOT_B_SIGNING_KEY": str(tmp / "root_b.pem")})
        wait_port(root_port, self.root_b, "root B")
        self.env = {**os.environ, **common,
                    "POIA_DB_PATH": str(self.db_path), "POIA_SESSION_SECRET": self.secret,
                    "POIA_ADMIN_PASSWORD": secrets.token_urlsafe(24) + "Aa1!",
                    "WEB_ORIGIN": self.base, "WEB_RP_ID": "localhost", "POIA_SERVER_TIMING": "true",
                    "POIA_ENABLED": "true" if poia_enabled else "false", "RSI_ENABLED": "true",
                    "KOFN_ENABLED": "true", "KOFN_ROOT_B_MODE": "service",
                    "KOFN_ROOT_B_URL": f"http://127.0.0.1:{root_port}",
                    "KOFN_ROOT_B_PUBLIC_KEY": str(tmp / "root_b.pub.pem")}
        self.app = subprocess.Popen(
            [sys.executable, "-m", "uvicorn", "app.main:app", "--host", "127.0.0.1", "--port", str(self.port),
             "--log-level", "warning"], cwd=str(ROOT), env=self.env,
            stdout=subprocess.DEVNULL, stderr=subprocess.PIPE)
        wait_port(self.port, self.app, "application")

    def close(self) -> None:
        for proc in (self.app, self.root_b):
            if proc.poll() is None:
                proc.terminate()
                with contextlib.suppress(subprocess.TimeoutExpired):
                    proc.wait(timeout=10)

    # Direct database access, as an attacker with write access to the primary store
    # (or as the bootstrap). The application's own modules are pointed at this stack.
    def modules(self):
        from app import db, referent_journal
        db.DB_PATH = self.db_path
        referent_journal.JOURNAL_ENABLED, referent_journal.JOURNAL_WRITER = True, "local"
        referent_journal.JOURNAL_PATH = self.journal_path
        return db, referent_journal

    def sql(self, statement: str, params: tuple = ()) -> List[Any]:
        db, _ = self.modules()
        with db.db_connect() as conn:
            return [tuple(r) for r in conn.execute(statement, params).fetchall()]

    def bootstrap(self) -> Dict[str, Any]:
        """Account, ZT device registration and session, created directly."""
        from cryptography.hazmat.primitives import serialization
        from cryptography.hazmat.primitives.asymmetric import ec
        import itsdangerous

        db, _ = self.modules()
        device_key = ec.generate_private_key(ec.SECP256R1())
        public = base64.b64encode(device_key.public_key().public_bytes(
            serialization.Encoding.DER, serialization.PublicFormat.SubjectPublicKeyInfo)).decode()
        now = int(time.time())
        with db.db_connect() as conn:
            user_id = conn.execute(
                "INSERT INTO users (email, password_hash, is_admin, signup_pending, poia_zt_enabled, created_at) "
                "VALUES (?, 'not-used', 0, 0, 1, ?)", (f"e2e-{secrets.token_hex(4)}@example.invalid", now)).lastrowid
            accounts = db.create_default_accounts(conn, user_id, now)
            conn.execute("UPDATE accounts SET balance = 1e9 WHERE user_id = ?", (user_id,))  # not projected
            device_id = conn.execute(
                "INSERT INTO devices (user_id, device_label, platform, created_at) VALUES (?, 'e2e', 'software', ?)",
                (user_id, now)).lastrowid
            conn.execute("INSERT INTO device_keys (device_id, rp_id, key_type, public_key, created_at) "
                         "VALUES (?, ?, 'p256', ?, ?)", (device_id, RP, public, now))
        signer = itsdangerous.TimestampSigner(self.secret)
        cookie = signer.sign(base64.b64encode(json.dumps({"user_id": user_id}).encode())).decode()
        return {"user_id": user_id, "account": accounts[0], "device_id": device_id, "device_key": device_key,
                "cookie": cookie}

    def payee(self, user_id: int, label: str) -> int:
        db, journal = self.modules()
        with db.db_connect() as conn:
            bid = conn.execute(
                "INSERT INTO beneficiaries (user_id, name, bank, account_number, created_at) VALUES (?,?,?,?,?)",
                (user_id, f"Payee {label}", "Origin Bank", f"9{secrets.randbelow(10**11):011d}",
                 int(time.time()))).lastrowid
            journal.record_beneficiary(conn, bid)
        return bid


# ---------------------------------------------------------------- HTTP clients

class Client:
    """The browser session's cookie, used from Python for plain requests."""

    def __init__(self, stack: Stack, cookie: str):
        self.port, self.cookie = stack.port, cookie

    def request(self, method: str, path: str, *, form: Optional[Dict[str, Any]] = None,
                body: Optional[Dict[str, Any]] = None, headers: Optional[Dict[str, str]] = None):
        conn = http.client.HTTPConnection("127.0.0.1", self.port, timeout=30)
        sent = {"Host": f"localhost:{self.port}", "Cookie": f"session={self.cookie}", **(headers or {})}
        data = None
        if form is not None:
            data = urllib.parse.urlencode(form).encode()
            sent["Content-Type"] = "application/x-www-form-urlencoded"
        elif body is not None:
            data = json.dumps(body).encode()
            sent["Content-Type"] = "application/json"
        started = time.perf_counter()
        conn.request(method, path, body=data, headers=sent)
        response = conn.getresponse()
        payload = response.read()
        wall = (time.perf_counter() - started) * 1000.0
        result = {"status": response.status, "location": response.getheader("location"),
                  "timing": parse_timing(response.getheader("server-timing")), "wall_ms": wall,
                  "reason_header": response.getheader("x-poia-rejection-reason"), "body": payload}
        conn.close()
        return result


class Device:
    """ZT-Authenticator protocol with a software P-256 key."""

    def __init__(self, stack: Stack, user: Dict[str, Any]):
        self.client = Client(stack, "")
        self.user_id, self.device_id, self.key = user["user_id"], user["device_id"], user["device_key"]

    def _sign(self, message: str) -> str:
        from cryptography.hazmat.primitives import hashes
        from cryptography.hazmat.primitives.asymmetric import ec
        return base64.b64encode(self.key.sign(message.encode(), ec.ECDSA(hashes.SHA256()))).decode()

    def approve_next(self) -> Tuple[str, List[Dict[str, Any]]]:
        path = "/api/poia/pending"
        nonce, stamp = secrets.token_hex(24), str(int(time.time()))
        signature = self._sign(f"{nonce}|{self.device_id}|{RP}|poll-v1:{path}:{self.user_id}:{stamp}")
        query = urllib.parse.urlencode({"user_id": self.user_id, "device_id": self.device_id, "rp_id": RP})
        poll = self.client.request("GET", f"{path}?{query}", headers={
            "x-poia-poll-nonce": nonce, "x-poia-poll-time": stamp, "x-poia-poll-signature": signature})
        pending = json.loads(poll["body"])
        if poll["status"] != 200 or "intent_id" not in pending:
            raise RuntimeError(f"no pending intent: {pending}")
        # What the app checks before showing anything: the bytes received hash to
        # the announced values. Nothing is re-canonicalized on the device.
        proof_bytes = pending["proof_payload_json"].encode()
        if hashlib.sha256(proof_bytes).hexdigest() != pending["intent_hash"]:
            raise RuntimeError("proof payload does not match the announced hash")
        announced = json.loads(proof_bytes)["intent_hash"]
        body_digest = base64.urlsafe_b64encode(hashlib.sha256(pending["intent_canonical_json"].encode()).digest())
        if body_digest.decode() != announced:
            raise RuntimeError("intent body does not match the proof payload")
        message = f"{pending['nonce']}|{self.device_id}|{pending['rp_id']}|poia-approve:{pending['intent_hash']}"
        approve = self.client.request("POST", "/api/poia/approve", body={
            "intent_id": pending["intent_id"], "device_id": self.device_id, "rp_id": pending["rp_id"],
            "nonce": pending["nonce"], "signature": self._sign(message), "intent_hash": pending["intent_hash"]})
        if approve["status"] != 200:
            raise RuntimeError(f"approval refused: {approve['body'][:200]}")
        return pending["intent_id"], [dict(poll, step="device poll"), dict(approve, step="device approve")]


class Browser:
    """Chromium with a virtual authenticator and the session cookie."""

    def __init__(self, stack: Stack, cookie: str):
        from playwright.sync_api import sync_playwright

        self._pw = sync_playwright().start()
        self.browser = self._pw.chromium.launch()
        self.context = self.browser.new_context(base_url=stack.base)
        self.context.add_cookies([{"name": "session", "value": cookie, "domain": "localhost", "path": "/",
                                   "secure": True, "httpOnly": True, "sameSite": "Strict"}])
        self.page = self.context.new_page()
        self.cdp = cdp = self.context.new_cdp_session(self.page)
        cdp.send("WebAuthn.enable")
        self.authenticator = cdp.send("WebAuthn.addVirtualAuthenticator", {"options": {
            "protocol": "ctap2", "transport": "internal", "hasResidentKey": True,
            "hasUserVerification": True, "isUserVerified": True, "automaticPresenceSimulation": True}})["authenticatorId"]
        self.responses: List[Dict[str, Any]] = []
        self.page.on("response", lambda r: self.responses.append(
            {"url": r.url, "status": r.status, "timing": parse_timing(r.headers.get("server-timing"))}))

    def register_passkey(self) -> None:
        self.page.goto("/webauthn/setup")
        with self.page.expect_response(lambda r: "/webauthn/register-complete" in r.url) as info:
            self.page.click("#start-passkey")
        if info.value.status != 200:
            raise RuntimeError(f"passkey registration failed: {info.value.text()[:200]}")

    def sign_and_execute(self, intent_id: str, between=None) -> Tuple[Dict[str, Any], List[Dict[str, Any]]]:
        """Open the approval page, click Sign, let the page run the assertion and
        follow its redirect to execution. ``between`` runs after the signature is
        accepted and before the execution request reaches the server."""
        self.responses.clear()
        if between is not None:
            def hold(route):
                between()
                route.continue_()
            self.page.route("**/poia/execute/**", hold)
        try:
            self.page.goto(f"/poia/approve/{intent_id}")
            with self.page.expect_response(lambda r: f"/poia/execute/{intent_id}" in r.url, timeout=30000) as info:
                self.page.click("#poia-approve")
            execute = info.value
            # Let the execution page finish loading before the next trial navigates.
            self.page.wait_for_url(f"**/poia/execute/{intent_id}")
            self.page.wait_for_load_state("load")
            result = {"status": execute.status, "reason_header": execute.headers.get("x-poia-rejection-reason")}
        finally:
            if between is not None:
                self.page.unroute("**/poia/execute/**")
        steps = []
        for response in self.responses:
            path = urllib.parse.urlparse(response["url"]).path
            step = {"/poia/approve/": "approval page", "/poia/assertion-begin": "assertion begin",
                    "/poia/assertion-complete": "assertion complete", "/poia/execute/": "execute"}
            for prefix, name in step.items():
                if path.startswith(prefix):
                    steps.append({"step": name, "status": response["status"], "timing": response["timing"]})
        return result, steps

    def close(self) -> None:
        self.browser.close()
        self._pw.stop()


# ---------------------------------------------------------------- parts

def request_transfer(client: Client, user: Dict[str, Any], payee: int) -> Dict[str, Any]:
    response = client.request("POST", "/transfer", form={
        "from_account": user["account"], "amount": AMOUNT, "to_type": "beneficiary",
        "beneficiary_id": payee, "currency": "USD"})
    match = re.search(r"poia_intent=([\w-]+)", response["location"] or "")
    response["intent_id"] = match.group(1) if match else None
    return response


def destination(stack: Stack, account: int, after_id: int) -> Optional[str]:
    rows = stack.sql("SELECT reference FROM transactions WHERE account_id=? AND id>? AND amount=? ORDER BY id",
                     (account, after_id, float(AMOUNT)))
    return rows[-1][0].split()[-1] if rows else None


def last_txn(stack: Stack) -> int:
    return stack.sql("SELECT COALESCE(MAX(id),0) FROM transactions")[0][0]


def execute_reason(stack: Stack, intent_id: str, header: Optional[str]) -> str:
    """The specific refusal reason from the server's own event log. The response
    header is deliberately generic, except for a refusal inside the transaction."""
    path = stack.tmp / "data" / "poia_experiments.csv"
    if path.exists():
        with path.open(newline="") as handle:
            rows = [r for r in csv.DictReader(handle)
                    if r["event"] == "intent_execute" and r["intent_id"] == intent_id and r["status"] == "denied"]
        if rows:
            return rows[-1]["reason"]
    return header or ""


def creation_reason(stack: Stack) -> str:
    rows = stack.sql("SELECT details FROM audit_logs WHERE action='commitment_confinement_refused' "
                     "ORDER BY id DESC LIMIT 1")
    return rows[0][0].split("reason=")[-1] if rows else "unknown"


def rewrite(stack: Stack, payee: int, value: str) -> None:
    stack.sql("UPDATE beneficiaries SET account_number=? WHERE id=?", (value, payee))


def benign(stack: Stack, payee: int, account: int) -> None:
    stack.sql("UPDATE beneficiaries SET last_used_at=?, updated_at=? WHERE id=?", (int(time.time()), 1, payee))
    stack.sql("UPDATE accounts SET balance=balance+1 WHERE id=?", (account,))


CASES = ("honest", "benign_update", "other_transfer_same_payee", "rewrite_after_approval",
         "rewrite_before_request")


def lifecycle_trial(stack, user, client, browser, device, backend, case, index) -> Dict[str, Any]:
    payee = stack.payee(user["user_id"], f"{backend}-{case}-{index}")
    approved = stack.sql("SELECT account_number FROM beneficiaries WHERE id=?", (payee,))[0][0]
    attacker = f"ATTACKER-{payee}"
    if case == "rewrite_before_request":
        rewrite(stack, payee, attacker)
    before = last_txn(stack)
    row = {"backend": backend, "case": case, "trial": index, "intent_created": False, "signed": False,
           "execute_status": None, "reason": "", "paid": None}
    transfer = request_transfer(client, user, payee)
    steps = [dict(transfer, step="transfer request")]
    if not transfer["intent_id"]:
        row["reason"] = f"refused at creation: {creation_reason(stack)}"
        row["steps"] = steps
        return row
    row["intent_created"] = True
    def small_transfer():
        # A second signed transfer to the same payee runs to completion while the first
        # waits: it writes the payee's last-used time and the balance, neither projected.
        other = client.request("POST", "/transfer", form={"from_account": user["account"], "amount": "20.00",
                                                          "to_type": "beneficiary", "beneficiary_id": payee,
                                                          "currency": "USD"})
        other_id = re.search(r"poia_intent=([\w-]+)", other["location"] or "").group(1)
        approved_id, _ = device.approve_next()
        assert approved_id == other_id, "the device must see only the second transfer"
        assert client.request("GET", f"/poia/execute/{other_id}")["status"] == 200

    change = {"benign_update": lambda: benign(stack, payee, user["account"]),
              "other_transfer_same_payee": small_transfer,
              "rewrite_after_approval": lambda: rewrite(stack, payee, attacker)}.get(case)
    if backend == "webauthn":
        result, more = browser.sign_and_execute(transfer["intent_id"], between=change)
        row["signed"] = any(s["step"] == "assertion complete" and s["status"] == 200 for s in more)
        steps += more
    else:
        _, more = device.approve_next()
        row["signed"] = True
        steps += more
        if change:
            change()
        result = client.request("GET", f"/poia/execute/{transfer['intent_id']}")
        steps.append(dict(result, step="execute"))
    row["execute_status"] = result["status"]
    if result["status"] != 200:
        row["reason"] = execute_reason(stack, transfer["intent_id"], result.get("reason_header"))
    paid = destination(stack, user["account"], before)
    row["paid"] = None if paid is None else ("attacker" if paid == attacker else
                                            "approved" if paid == approved else "other")
    row["steps"] = [{"step": s["step"], "status": s["status"], "timing": s["timing"]} for s in steps]
    return row


def race_trial(stack, user, client, device, index) -> Dict[str, Any]:
    payee = stack.payee(user["user_id"], f"race-{index}")
    committed = stack.sql("SELECT account_number FROM beneficiaries WHERE id=?", (payee,))[0][0]
    edited = f"8{secrets.randbelow(10**11):011d}"
    transfer = request_transfer(client, user, payee)
    edit = client.request("POST", f"/beneficiaries/{payee}/edit", form={
        "name": f"Payee race-{index}", "bank": "Origin Bank", "account_number": edited,
        "confirm_account_number": edited})
    edit_id = re.search(r"poia_intent=([\w-]+)", edit["location"] or "").group(1)
    device.approve_next()
    device.approve_next()
    before = last_txn(stack)
    barrier, results = threading.Barrier(2), {}

    offsets = {"transfer": random.uniform(0, 0.004), "edit": random.uniform(0, 0.004)}

    def run(name, intent_id):
        barrier.wait()
        time.sleep(offsets[name])  # vary which request reaches the server first
        results[name] = client.request("GET", f"/poia/execute/{intent_id}")

    threads = [threading.Thread(target=run, args=("transfer", transfer["intent_id"])),
               threading.Thread(target=run, args=("edit", edit_id))]
    for thread in threads:
        thread.start()
    for thread in threads:
        thread.join()
    paid = destination(stack, user["account"], before)
    final = stack.sql("SELECT account_number FROM beneficiaries WHERE id=?", (payee,))[0][0]
    t, e = results["transfer"], results["edit"]
    if t["status"] == 200 and paid == committed and final == edited and e["status"] == 200:
        outcome = "transfer first: paid the committed account, then the edit applied"
    elif t["status"] == 409 and paid is None and final == edited and e["status"] == 200:
        outcome = "edit first: transfer refused"
    else:
        outcome = "VIOLATION"
    return {"trial": index, "outcome": outcome, "transfer_status": t["status"],
            "transfer_reason": execute_reason(stack, transfer["intent_id"], t["reason_header"]) if t["status"] != 200
            else "", "edit_status": e["status"],
            "paid": paid, "committed": committed, "edited": edited, "final": final}


def baseline_trial(stack, user, client, index) -> Dict[str, Any]:
    payee = stack.payee(user["user_id"], f"baseline-{index}")
    before = last_txn(stack)
    response = request_transfer(client, user, payee)
    executed = destination(stack, user["account"], before) is not None
    return {"backend": "none (PoIA disabled)", "case": "honest", "trial": index, "executed": executed,
            "steps": [{"step": "transfer request", "status": response["status"], "timing": response["timing"]}]}


# ---------------------------------------------------------------- reporting

def pct(values: List[float], q: float) -> Optional[float]:
    if not values:
        return None
    ordered = sorted(values)
    return round(ordered[min(len(ordered) - 1, int(round(q * (len(ordered) - 1))))], 3)


def latency_table(rows: List[Dict[str, Any]]) -> List[Dict[str, Any]]:
    """Per signing path: each request on the path, each part, and the path total."""
    out = []
    for backend in sorted({r["backend"] for r in rows}):
        selected = [r for r in rows if r["backend"] == backend]
        per_step: Dict[str, Dict[str, List[float]]] = {}
        totals = []
        for row in selected:
            total = 0.0
            for step in row["steps"]:
                for name, value in step["timing"].items():
                    per_step.setdefault(step["step"], {}).setdefault(name, []).append(value)
                total += step["timing"].get("total", 0.0)
            totals.append(total)
        parts: Dict[str, List[float]] = {}
        for row in selected:
            sums: Dict[str, float] = {}
            for step in row["steps"]:
                for name, value in step["timing"].items():
                    if name != "total":
                        sums[name] = sums.get(name, 0.0) + value
            sums["other"] = sum(step["timing"].get("total", 0.0) for step in row["steps"]) - sum(sums.values())
            for name, value in sums.items():
                parts.setdefault(name, []).append(value)
        out.append({
            "backend": backend, "n": len(selected),
            "path_total_ms": {"median": pct(totals, .5), "p95": pct(totals, .95), "p99": pct(totals, .99)},
            "parts_ms": {name: {"median": pct(v, .5), "p95": pct(v, .95), "p99": pct(v, .99)}
                         for name, v in sorted(parts.items())},
            "per_request_ms": {step: {name: {"median": pct(v, .5), "p95": pct(v, .95), "p99": pct(v, .99)}
                                      for name, v in sorted(spans.items())}
                               for step, spans in per_step.items()},
        })
    return out


def tally(rows: List[Dict[str, Any]], keys: Tuple[str, ...]) -> Dict[str, int]:
    out: Dict[str, int] = {}
    for row in rows:
        key = " | ".join(str(row.get(k)) for k in keys)
        out[key] = out.get(key, 0) + 1
    return dict(sorted(out.items()))


def render(summary: Dict[str, Any]) -> str:
    lines = ["## Lifecycle with genuine signatures (both gates on)", "",
             "| Signing | Case | Trials | Intent created | Signed | Execute status | Reason | Paid |",
             "| --- | --- | --- | --- | --- | --- | --- | --- |"]
    for key, count in summary["lifecycle"].items():
        backend, case, created, signed, status, reason, paid = key.split(" | ")
        lines.append(f"| {backend} | {case} | {count} | {created} | {signed} | {status} | {reason} | {paid} |")
    lines += ["", "## Concurrent edit and transfer (ZT signatures)", "", "| Outcome | Trials |", "| --- | --- |"]
    lines += [f"| {k} | {v} |" for k, v in summary["race"].items()]
    lines += ["", "## Server time on the authorization path (ms, automated approval, no human time)", "",
              "| Path | n | Path total median | p95 | p99 | Parts, exclusive (median) |",
             "| --- | --- | --- | --- | --- | --- |"]
    for item in summary["latency"]:
        parts = ", ".join(f"{k} {v['median']}" for k, v in item["parts_ms"].items())
        t = item["path_total_ms"]
        lines.append(f"| {item['backend']} | {item['n']} | {t['median']} | {t['p95']} | {t['p99']} | {parts} |")
    lines += ["", "Per request (median total ms):", ""]
    for item in summary["latency"]:
        lines.append(f"- {item['backend']}: " + "; ".join(
            f"{step} {spans['total']['median']}" for step, spans in item["per_request_ms"].items()
            if "total" in spans))
    return "\n".join(lines) + "\n"


def main() -> None:
    parser = argparse.ArgumentParser(description=__doc__.split("\n\n")[0])
    parser.add_argument("--trials", type=int, default=50, help="per signing path and case")
    parser.add_argument("--race-trials", type=int, default=200)
    parser.add_argument("--latency-trials", type=int, default=300, help="honest runs per path for timing")
    parser.add_argument("--out-dir", default=str(ROOT / "experiments" / "e2e_lifecycle"))
    args = parser.parse_args()
    started = time.time()
    with tempfile.TemporaryDirectory() as directory:
        os.environ.update({"POIA_DATA_DIR": str(Path(directory) / "harness"), "POIA_SERVER_TIMING": "false"})
        (Path(directory) / "harness").mkdir()
        stack = Stack(Path(directory) / "poia", poia_enabled=True)
        browser = None
        try:
            user = stack.bootstrap()
            client, device = Client(stack, user["cookie"]), Device(stack, user)
            browser = Browser(stack, user["cookie"])
            browser.register_passkey()
            lifecycle = [lifecycle_trial(stack, user, client, browser, device, backend, case, i)
                         for backend in ("webauthn", "zt") for case in CASES for i in range(args.trials)]
            for i in range(WARMUP):  # first requests pay import and cache costs; not reported
                for backend in ("webauthn", "zt"):
                    lifecycle_trial(stack, user, client, browser, device, backend, "honest", 10_000 + i)
            timing_rows = [lifecycle_trial(stack, user, client, browser, device, backend, "honest", i)
                           for backend in ("webauthn", "zt") for i in range(args.latency_trials)]
            race = [race_trial(stack, user, client, device, i) for i in range(args.race_trials)]
        finally:
            if browser is not None:
                browser.close()
            stack.close()
        baseline_stack = Stack(Path(directory) / "baseline", poia_enabled=False)
        try:
            base_user = baseline_stack.bootstrap()
            base_client = Client(baseline_stack, base_user["cookie"])
            for i in range(WARMUP):
                baseline_trial(baseline_stack, base_user, base_client, 10_000 + i)
            baseline = [baseline_trial(baseline_stack, base_user, base_client, i) for i in range(args.latency_trials)]
        finally:
            baseline_stack.close()

    checks = {
        "timing_rows_all_paid_approved": all(r["paid"] == "approved" for r in timing_rows),
        "baseline_all_executed": all(r["executed"] for r in baseline),
        "race_violations": sum(r["outcome"] == "VIOLATION" for r in race),
    }
    summary = {
        "lifecycle": tally(lifecycle, ("backend", "case", "intent_created", "signed", "execute_status",
                                       "reason", "paid")),
        "race": tally(race, ("outcome",)),
        "latency": latency_table([r for r in timing_rows if r["paid"] == "approved"] + baseline),
        "checks": checks,
        "environment": {
            "generated_at": int(started), "duration_s": round(time.time() - started, 1),
            "commit": subprocess.run(["git", "rev-parse", "HEAD"], cwd=ROOT, capture_output=True,
                                     text=True).stdout.strip(),
            "working_tree_clean": not subprocess.run(["git", "status", "--porcelain", "--", "app", "scripts"],
                                                     cwd=ROOT, capture_output=True, text=True).stdout.strip(),
            "python": sys.version.split()[0], "cpus": os.cpu_count(),
            "trials": args.trials, "race_trials": args.race_trials, "latency_trials": args.latency_trials},
    }
    out = Path(args.out_dir)
    out.mkdir(parents=True, exist_ok=True)
    (out / "e2e_summary.json").write_text(json.dumps(summary, indent=2, sort_keys=True) + "\n")
    (out / "e2e_table.md").write_text(render(summary))
    with (out / "race_trials.csv").open("w", newline="") as handle:
        writer = csv.DictWriter(handle, fieldnames=list(race[0]))
        writer.writeheader()
        writer.writerows(race)
    print(render(summary))
    print(json.dumps(checks))


if __name__ == "__main__":
    main()
