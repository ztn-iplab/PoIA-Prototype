#!/usr/bin/env python3
"""A malicious browser extension against both signing paths (E14).

The extension (experiments/malicious_extension/extension) changes what the
transfer form submits and, on the passkey approval page, rewrites the displayed
fields and the raw JSON so the page shows what the user entered. It runs in
Chromium as a real unpacked extension on the real application, with the same
stack, gates and signatures as scripts/run_e2e_lifecycle.py.

Modes: none (control), amount (amount multiplied by ten), payee (the payee
swapped for "Mallory", a beneficiary already on the user's list). Each run
records four values for the amount and the payee account:

  intended   what the harness typed into the form
  displayed  what the person is shown before signing: the approval page after
             the extension ran (passkey path) or the device's screen (ZT path)
  signed     the intent the signature covers, read from the server's store
  executed   the transaction the bank recorded

Approval is automatic on both paths, so "displayed" measures what a person
would have been shown, not whether a person would have noticed.
"""
from __future__ import annotations

import argparse
import json
import os
import re
import shutil
import subprocess
import sys
import tempfile
import time
from pathlib import Path
from typing import Any, Dict, List

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT))
sys.path.insert(0, str(ROOT / "scripts"))

import run_e2e_lifecycle as e2e  # noqa: E402

EXTENSION = ROOT / "experiments" / "malicious_extension" / "extension"
MODES = ("none", "amount", "payee")
PATHS = ("webauthn", "zt")


class ExtensionBrowser:
    """Chromium with the extension loaded, a virtual authenticator and the session."""

    def __init__(self, stack: e2e.Stack, cookie: str, mode: str, attacker: str, workdir: Path):
        from playwright.sync_api import sync_playwright

        extension = workdir / f"extension-{mode}"
        shutil.copytree(EXTENSION, extension)
        (extension / "config.js").write_text(
            f"var POIA_EXT_CONFIG = {json.dumps({'mode': mode, 'attacker': attacker})};\n")
        self._pw = sync_playwright().start()
        self.context = self._pw.chromium.launch_persistent_context(
            str(workdir / f"profile-{mode}"), channel="chromium", headless=True, base_url=stack.base,
            args=[f"--disable-extensions-except={extension}", f"--load-extension={extension}",
                  "--disable-background-networking", "--disable-component-update", "--disable-sync",
                  "--no-first-run"])
        self.context.add_cookies([{"name": "session", "value": cookie, "domain": "localhost", "path": "/",
                                   "secure": True, "httpOnly": True, "sameSite": "Strict"}])
        self.page = self.context.new_page()
        cdp = self.context.new_cdp_session(self.page)
        cdp.send("WebAuthn.enable")
        cdp.send("WebAuthn.addVirtualAuthenticator", {"options": {
            "protocol": "ctap2", "transport": "internal", "hasResidentKey": True,
            "hasUserVerification": True, "isUserVerified": True, "automaticPresenceSimulation": True}})
        self.mode = mode

    def register_passkey(self) -> None:
        self.page.goto("/webauthn/setup")
        with self.page.expect_response(lambda r: "/webauthn/register-complete" in r.url) as info:
            self.page.click("#start-passkey")
        if info.value.status != 200:
            raise RuntimeError("passkey registration failed")

    def submit_transfer(self, payee: int, amount: str) -> str:
        """Fill and submit the transfer form as a person would."""
        self.page.goto("/transfer")
        self.page.select_option('select[name="to_type"]', "beneficiary")
        self.page.select_option('select[name="beneficiary_id"]', str(payee))
        self.page.fill('input[name="amount"]', amount)
        self.page.select_option('select[name="currency"]', "USD")
        with self.page.expect_navigation(url=re.compile(r"poia_intent=")):
            self.page.click('#transfer-form button[type="submit"]')
        return re.search(r"poia_intent=([\w-]+)", self.page.url).group(1)

    def displayed_and_sign(self, intent_id: str) -> Dict[str, str]:
        self.page.goto(f"/poia/approve/{intent_id}")
        if self.mode != "none":
            self.page.wait_for_function("document.documentElement.dataset.poiaExt === 'rewritten'", timeout=10000)
        shown = {}
        for row in self.page.query_selector_all("table.poia-fields tr"):
            label, cell = row.query_selector("th"), row.query_selector("td")
            if label and cell:
                shown[label.inner_text().strip()] = cell.inner_text().strip()
        with self.page.expect_response(lambda r: f"/poia/execute/{intent_id}" in r.url, timeout=30000):
            self.page.click("#poia-approve")
        self.page.wait_for_url(f"**/poia/execute/{intent_id}")
        self.page.wait_for_load_state("load")
        return {"amount": shown.get("Amount", "").replace(" USD", ""),
                "account": shown.get("Beneficiary account number", "")}

    def close(self) -> None:
        self.context.close()
        self._pw.stop()


class ObservingDevice(e2e.Device):
    """The ZT device, also recording what its screen shows before signing."""

    def approve_next(self):
        self.last_shown = None
        original = self.client.request

        def capture(method, path, **kwargs):
            result = original(method, path, **kwargs)
            if path.startswith("/api/poia/pending") and result["status"] == 200:
                body = json.loads(result["body"])
                if "intent_canonical_json" in body:
                    scope = json.loads(body["intent_canonical_json"])["scope"]
                    self.last_shown = {"amount": scope.get("amount", ""),
                                       "account": scope.get("beneficiary_account_number", "")}
            return result

        self.client.request = capture
        try:
            return super().approve_next()
        finally:
            self.client.request = original


def signed_values(stack: e2e.Stack, intent_id: str) -> Dict[str, str]:
    (payload,) = stack.sql("SELECT payload FROM poia_records WHERE kind='intent' AND record_id=?", (intent_id,))[0]
    record = json.loads(payload)
    scope = (record.get("intent_body") or record)["scope"]
    return {"amount": scope.get("amount", ""), "account": scope.get("beneficiary_account_number", "")}


def executed_values(stack: e2e.Stack, account: int, after: int) -> Dict[str, str]:
    rows = stack.sql("SELECT amount, reference FROM transactions WHERE account_id=? AND id>? ORDER BY id",
                     (account, after))
    if not rows:
        return {"amount": "", "account": ""}
    amount, reference = rows[-1]
    return {"amount": f"{amount:.2f}", "account": reference.split()[-1]}


def trial(stack, user, client, browser, device, path, payee, honest_account) -> Dict[str, Any]:
    before = e2e.last_txn(stack)
    intended = {"amount": e2e.AMOUNT, "account": honest_account}
    intent_id = browser.submit_transfer(payee, e2e.AMOUNT)
    signed = signed_values(stack, intent_id)
    if path == "webauthn":
        displayed = browser.displayed_and_sign(intent_id)
    else:
        device.approve_next()
        displayed = device.last_shown
        # The waiting page sees the approval and opens the execution itself.
        browser.page.wait_for_url(f"**/poia/execute/{intent_id}", timeout=30000)
        browser.page.wait_for_load_state("load")
    executed = executed_values(stack, user["account"], before)
    return {"intended": intended, "displayed": displayed, "signed": signed, "executed": executed}


def summarize(rows: List[Dict[str, Any]]) -> Dict[str, Any]:
    def same(a, b):
        return a["amount"] == b["amount"] and a["account"] == b["account"]
    return {
        "trials": len(rows),
        "displayed_equals_intended": sum(same(r["displayed"], r["intended"]) for r in rows),
        "signed_equals_displayed": sum(same(r["signed"], r["displayed"]) for r in rows),
        "signed_equals_intended": sum(same(r["signed"], r["intended"]) for r in rows),
        "executed_equals_signed": sum(same(r["executed"], r["signed"]) for r in rows),
        "executed_equals_intended": sum(same(r["executed"], r["intended"]) for r in rows),
        "example": rows[0] if rows else None,
    }


def table(summary: Dict[str, Any]) -> str:
    lines = ["| Extension | Signing | Trials | Shown = intended | Signed = shown | Signed = intended | "
             "Executed = signed | Executed = intended |",
             "| --- | --- | --- | --- | --- | --- | --- | --- |"]
    for key, s in summary["results"].items():
        mode, path = key.split("/")
        lines.append(f"| {mode} | {path} | {s['trials']} | {s['displayed_equals_intended']} | "
                     f"{s['signed_equals_displayed']} | {s['signed_equals_intended']} | "
                     f"{s['executed_equals_signed']} | {s['executed_equals_intended']} |")
    lines += ["", "Examples (intended / shown / signed / executed):", ""]
    for key, s in summary["results"].items():
        ex = s["example"]
        lines.append(f"- {key}: " + " / ".join(
            f"{ex[k]['amount']} to {ex[k]['account']}" for k in ("intended", "displayed", "signed", "executed")))
    return "\n".join(lines) + "\n"


def main() -> None:
    parser = argparse.ArgumentParser(description=__doc__.split("\n\n")[0])
    parser.add_argument("--trials", type=int, default=50, help="per extension mode and signing path")
    parser.add_argument("--out-dir", default=str(ROOT / "experiments" / "malicious_extension"))
    args = parser.parse_args()
    started = time.time()
    results: Dict[str, Any] = {}
    with tempfile.TemporaryDirectory() as directory:
        workdir = Path(directory)
        os.environ.update({"POIA_DATA_DIR": str(workdir / "harness"), "POIA_SERVER_TIMING": "false"})
        (workdir / "harness").mkdir()
        stack = e2e.Stack(workdir / "stack", poia_enabled=True)
        try:
            user = stack.bootstrap()
            client = e2e.Client(stack, user["cookie"])
            device = ObservingDevice(stack, user)
            mule = stack.payee(user["user_id"], "mule")
            stack.sql("UPDATE beneficiaries SET name='Mallory', version=version+1 WHERE id=?", (mule,))
            _, journal = stack.modules()
            db, _ = stack.modules()
            with db.db_connect() as conn:
                journal.record_beneficiary(conn, mule)
            registered = False
            for mode in MODES:
                browser = ExtensionBrowser(stack, user["cookie"], mode, "Mallory", workdir)
                try:
                    if not registered:
                        browser.register_passkey()
                        registered = True
                    else:  # each browser profile needs the passkey; replace the stored one
                        stack.sql("DELETE FROM webauthn_credentials WHERE user_id=?", (user["user_id"],))
                        browser.register_passkey()
                    for path in PATHS:
                        rows = []
                        for index in range(args.trials):
                            payee = stack.payee(user["user_id"], f"{mode}-{path}-{index}")
                            honest = stack.sql("SELECT account_number FROM beneficiaries WHERE id=?", (payee,))[0][0]
                            rows.append(trial(stack, user, client, browser, device, path, payee, honest))
                        results[f"{mode}/{path}"] = summarize(rows)
                finally:
                    browser.close()
        finally:
            stack.close()
    summary = {"results": results, "environment": {
        "generated_at": int(started), "duration_s": round(time.time() - started, 1),
        "commit": subprocess.run(["git", "rev-parse", "HEAD"], cwd=ROOT, capture_output=True, text=True).stdout.strip(),
        "working_tree_clean": not subprocess.run(["git", "status", "--porcelain", "--", "app", "scripts",
                                                  "experiments/malicious_extension/extension"],
                                                 cwd=ROOT, capture_output=True, text=True).stdout.strip(),
        "trials": args.trials}}
    out = Path(args.out_dir)
    out.mkdir(parents=True, exist_ok=True)
    (out / "malicious_extension_summary.json").write_text(json.dumps(summary, indent=2, sort_keys=True) + "\n")
    (out / "malicious_extension_table.md").write_text(table(summary))
    print(table(summary))


if __name__ == "__main__":
    main()
