"""The 2-of-2 commitment gate, in either of two root configurations.

``inprocess`` (default, unchanged): both roots are functions in this process,
reading the same database over separate connections and separate queries. They
share inputs, a store, normalization, and a process, so agreement is a check on
read-path defects -- divergent queries, parser differences, stale or corrupted
reads, single-path coding errors -- and not evidence of independent trust roots.
Experiment hooks in this mode inject function outputs, not source compromises.

``service``: Root B is a separate OS process (``app.root_b_service``) reading
its own append-only referent journal, reached over a loopback request. Rewriting
a row in the primary store changes what Root A reports and leaves Root B's
answer intact, so the gate refuses to commit. This is the configuration the
k-of-n property actually assumes, and the one whose compromise behaviour can be
measured rather than asserted. It is still one host under one administrator;
separate hosts and separate administrative control remain deployment concerns.

Either way the gate is conjunctive and fails closed: a root that cannot be
reached, or cannot source its value, counts as disagreement. Only 2-of-2 is
implemented.
"""

from __future__ import annotations

import hashlib
import json
import os
import secrets
import urllib.error
import urllib.request

from cryptography.exceptions import InvalidSignature
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import ec
from typing import Any, Dict, Optional, Tuple

from .db import db_connect
from .intent_codec import CanonicalizationError, canonical_json, loads_strict, normalize_money
from .referents import project
from .server_timing import timed
from .settings import (
    KOFN_ENABLED,
    KOFN_K,
    KOFN_ROOT_PUBLIC_KEYS,
    KOFN_ROOT_URLS,
    KOFN_ROOT_B_MODE,
    KOFN_ROOT_B_PUBLIC_KEY,
    KOFN_ROOT_B_TIMEOUT_S,
    KOFN_ROOT_B_URL,
    POIA_EXPERIMENT_MODE,
)

_ROOT_B_PUBLIC_KEY = None


def _root_b_public_key():
    """The gate holds only Root B's public half: enough to check an answer,
    not to manufacture one."""
    global _ROOT_B_PUBLIC_KEY
    if _ROOT_B_PUBLIC_KEY is None:
        with open(KOFN_ROOT_B_PUBLIC_KEY, "rb") as handle:
            _ROOT_B_PUBLIC_KEY = serialization.load_pem_public_key(handle.read())
    return _ROOT_B_PUBLIC_KEY


def _digest(canonical: Dict[str, Any]) -> Optional[str]:
    """Digest of a root's report, or None if the report has no canonical form.
    A compromised root can report anything; a report that cannot be encoded
    agrees with nothing, so the gate refuses rather than fails."""
    try:
        return hashlib.sha256(canonical_json(canonical)).hexdigest()
    except CanonicalizationError:
        return None


def _normalize_amount(amount: Any, currency: Any) -> Any:
    """Request-supplied values are shared between the roots by design: both read the
    same submitted value, so this is formatting, not independent sourcing. It uses the
    codec's money rule so the roots and the signed intent cannot format an amount
    differently. A value with no canonical form is passed through unchanged; the
    intent codec then refuses it."""
    try:
        return normalize_money(amount, currency)
    except CanonicalizationError:
        return amount

def _root_a_canonical(action: str, scope: Dict[str, Any], context: Dict[str, Any]) -> Dict[str, Any]:
    """Primary root. Opens its own connection and reads referents with explicit column
    lists. For a referent it reports the full security-relevant projection and the
    version, so the value both roots agree on is exactly what gets committed."""
    canonical: Dict[str, Any] = {"action": action, "rp_id": context.get("rp_id")}
    if action == "transfer":
        canonical["amount"] = _normalize_amount(scope.get("amount"), scope.get("currency"))
        canonical["currency"] = scope.get("currency")
        canonical["from_account"] = scope.get("from_account")
        beneficiary_id = scope.get("beneficiary_id")
        if beneficiary_id:
            with db_connect() as conn:
                row = conn.execute(
                    "SELECT name, bank, account_number, version FROM beneficiaries WHERE id = ?",
                    (beneficiary_id,),
                ).fetchone()
            canonical["to"] = _versioned("beneficiary", row)
        else:
            canonical["to"] = {"external_account": scope.get("external_account")}
    elif action in {"beneficiary_add", "beneficiary_edit"}:
        canonical["name"] = scope.get("name")
        canonical["bank"] = scope.get("bank")
        canonical["account_number"] = scope.get("account_number")
    elif action in {"withdrawal", "deposit"}:
        canonical["amount"] = _normalize_amount(scope.get("amount"), scope.get("currency"))
        canonical["currency"] = scope.get("currency")
        canonical["account_id"] = scope.get("account_id")
    elif action in {"limit_change", "account_recovery"}:
        canonical["account_id"] = scope.get("account_id")
        if action == "limit_change":
            canonical["new_daily_limit"] = _normalize_amount(scope.get("new_daily_limit"), scope.get("currency"))
            canonical["currency"] = scope.get("currency")
        account_id = scope.get("account_id")
        if account_id:
            with db_connect() as conn:
                row = conn.execute(
                    "SELECT user_id, account_type, status, daily_transfer_limit, version "
                    "FROM accounts WHERE id = ?",
                    (account_id,),
                ).fetchone()
            canonical["account"] = _versioned("account", row)
    else:
        canonical["scope"] = scope
    return canonical


def _root_b_canonical(action: str, scope: Dict[str, Any], context: Dict[str, Any]) -> Dict[str, Any]:
    """Independent re-derivation. Deliberately does not import or call anything in
    Root A -- it opens its own connection and issues its own query (`SELECT *`,
    indexed by column name, rather than Root A's explicit column list), so a bug
    or compromise confined to Root A's query does not also corrupt this root."""
    canonical: Dict[str, Any] = {"action": action, "rp_id": context.get("rp_id")}
    if action == "transfer":
        canonical["amount"] = _normalize_amount(scope.get("amount"), scope.get("currency"))
        canonical["currency"] = scope.get("currency")
        canonical["from_account"] = scope.get("from_account")
        beneficiary_id = scope.get("beneficiary_id")
        if beneficiary_id:
            with db_connect() as conn:
                row = conn.execute(
                    "SELECT * FROM beneficiaries WHERE id = ?", (beneficiary_id,)
                ).fetchone()
            canonical["to"] = _versioned("beneficiary", row)
        else:
            canonical["to"] = {"external_account": scope.get("external_account")}
    elif action in {"beneficiary_add", "beneficiary_edit"}:
        canonical["name"] = scope.get("name")
        canonical["bank"] = scope.get("bank")
        canonical["account_number"] = scope.get("account_number")
    elif action in {"withdrawal", "deposit"}:
        canonical["amount"] = _normalize_amount(scope.get("amount"), scope.get("currency"))
        canonical["currency"] = scope.get("currency")
        canonical["account_id"] = scope.get("account_id")
    elif action in {"limit_change", "account_recovery"}:
        canonical["account_id"] = scope.get("account_id")
        if action == "limit_change":
            canonical["new_daily_limit"] = _normalize_amount(scope.get("new_daily_limit"), scope.get("currency"))
            canonical["currency"] = scope.get("currency")
        account_id = scope.get("account_id")
        if account_id:
            with db_connect() as conn:
                row = conn.execute("SELECT * FROM accounts WHERE id = ?", (account_id,)).fetchone()
            canonical["account"] = _versioned("account", row)
    else:
        canonical["scope"] = scope
    return canonical


def _versioned(referent_type: str, row: Any) -> Optional[Dict[str, Any]]:
    """A referent as a root reports it: its projection plus its version, or None."""
    if row is None:
        return None
    return {**project(referent_type, row), "version": row["version"]}


def _experiment_override(root: str, action: str, scope: Dict[str, Any]) -> Optional[Dict[str, Any]]:
    """Test-only hook so the RQ7 harness can simulate a compromised root and confirm
    the system refuses to commit, mirroring Compromise_RootA / Compromise_RootB in
    the Tamarin model. Only reachable when POIA_EXPERIMENT_MODE is set; never active
    in a normal deployment.

    An explicit ..._VALUE env var (JSON) lets the harness control whether the
    compromised root's report coincides with the honest root's true value for a
    given trial (a compromised-but-accidentally-correct component) or differs
    (a genuine substitution) -- without it, the override always returns a fixed
    marker value that can never coincide, which is fine for a smoke test but not
    for measuring a coincidence rate."""
    if not POIA_EXPERIMENT_MODE:
        return None
    flag = os.getenv(f"POIA_SIMULATE_COMPROMISE_{root.upper()}", "")
    if not flag or flag != action:
        return None
    value_json = os.getenv(f"POIA_SIMULATE_COMPROMISE_{root.upper()}_VALUE", "")
    if value_json:
        try:
            return json.loads(value_json)
        except (TypeError, ValueError):
            pass
    return {"__adversarial_value_injected_by_experiment_harness__": f"{root}:{action}"}


def _root_b_from_service(
    action: str, scope: Dict[str, Any], context: Dict[str, Any]
) -> Tuple[Optional[Dict[str, Any]], Optional[str]]:
    """Ask the separate Root B process for its own derivation.

    Any failure to obtain an answer is returned as a reason, never as an empty
    or default canonical value: a silent fallback to Root A's value would turn
    the second root off exactly when an attacker wants it off.
    """
    nonce = secrets.token_hex(16)
    payload = canonical_json({"action": action, "nonce": nonce, "scope": scope, "context": context})
    request = urllib.request.Request(
        f"{KOFN_ROOT_B_URL.rstrip('/')}/derive",
        data=payload,
        headers={"Content-Type": "application/json"},
        method="POST",
    )
    try:
        with urllib.request.urlopen(request, timeout=KOFN_ROOT_B_TIMEOUT_S) as response:
            body = loads_strict(response.read())
    except urllib.error.HTTPError as exc:
        try:
            detail = json.loads(exc.read()).get("error", "root_b_error")
        except (ValueError, OSError):
            detail = "root_b_error"
        return None, f"commitment_root_b_{detail}"
    except (urllib.error.URLError, OSError, ValueError, TimeoutError):
        return None, "commitment_root_b_unavailable"
    canonical = body.get("canonical")
    if not isinstance(canonical, dict):
        return None, "commitment_root_b_malformed"

    # The reply must be this root's, and must answer this request: a replayed
    # or reordered answer carries the wrong nonce, and an answer from anyone
    # else fails the signature.
    if body.get("nonce") != nonce:
        return None, "commitment_root_b_nonce_mismatch"
    signature = body.get("signature")
    if not isinstance(signature, str):
        return None, "commitment_root_b_unsigned"
    try:
        _root_b_public_key().verify(
            bytes.fromhex(signature),
            canonical_json({"nonce": nonce, "canonical": canonical}),
            ec.ECDSA(hashes.SHA256()),
        )
    except (InvalidSignature, ValueError, OSError):
        return None, "commitment_root_b_bad_signature"
    return canonical, None


def confine_commitment(*, action: str, scope: Dict[str, Any], context: Dict[str, Any]) -> Optional[str]:
    """Returns None if the roots agree (including when KOFN is disabled), otherwise
    a rejection reason."""
    reason, _ = agreed_commitment(action=action, scope=scope, context=context)
    return reason


@timed("roots")
def agreed_commitment(
    *, action: str, scope: Dict[str, Any], context: Dict[str, Any]
) -> Tuple[Optional[str], Optional[Dict[str, Any]]]:
    """Returns (None, agreed value) if the roots agree, else (reason, None).

    Called once, at intent-commit time, before anything is presented for signing.
    The caller commits exactly the agreed value; it must not read the referent
    again, or a write between agreement and commitment would be signed unchecked.
    With KOFN disabled the single root's value is returned."""
    root_a = _experiment_override("root_a", action, scope) or _root_a_canonical(action, scope, context)
    if not KOFN_ENABLED:
        return None, root_a

    if KOFN_ROOT_B_MODE == "service" and len(KOFN_ROOT_URLS) > 1:
        return _quorum(action, scope, context, root_a)
    if KOFN_ROOT_B_MODE == "service":
        root_b, reason = _root_b_from_service(action, scope, context)
        if reason is not None:
            return reason, None
    else:
        root_b = _experiment_override("root_b", action, scope) or _root_b_canonical(action, scope, context)

    digest_a, digest_b = _digest(root_a), _digest(root_b)
    if digest_a is None or digest_b is None:
        return "commitment_report_noncanonical", None
    if digest_a != digest_b:
        return "commitment_root_disagreement", None
    return None, root_a


# ---------------------------------------------------------------- k-of-n, n >= 3

_PUBLIC_KEYS: Dict[str, Any] = {}


def _public_key(path: str):
    if path not in _PUBLIC_KEYS:
        with open(path, "rb") as handle:
            _PUBLIC_KEYS[path] = serialization.load_pem_public_key(handle.read())
    return _PUBLIC_KEYS[path]


def query_root(
    url: str, public_key_path: str, action: str, scope: Dict[str, Any], context: Dict[str, Any]
) -> Tuple[Optional[Dict[str, Any]], Optional[str]]:
    """One service root's signed derivation, or a reason it could not be obtained."""
    nonce = secrets.token_hex(16)
    payload = canonical_json({"action": action, "nonce": nonce, "scope": scope, "context": context})
    request = urllib.request.Request(
        f"{url.rstrip('/')}/derive", data=payload,
        headers={"Content-Type": "application/json"}, method="POST",
    )
    try:
        with urllib.request.urlopen(request, timeout=KOFN_ROOT_B_TIMEOUT_S) as response:
            body = loads_strict(response.read())
    except urllib.error.HTTPError as exc:
        try:
            detail = loads_strict(exc.read()).get("error", "root_error")
        except (ValueError, OSError):
            detail = "root_error"
        return None, f"root_{detail}"
    except (urllib.error.URLError, OSError, ValueError, TimeoutError):
        return None, "root_unavailable"
    canonical = body.get("canonical")
    if not isinstance(canonical, dict) or body.get("nonce") != nonce:
        return None, "root_malformed_or_replayed"
    signature = body.get("signature")
    try:
        _public_key(public_key_path).verify(
            bytes.fromhex(signature) if isinstance(signature, str) else b"",
            canonical_json({"nonce": nonce, "canonical": canonical}),
            ec.ECDSA(hashes.SHA256()),
        )
    except (InvalidSignature, ValueError, OSError):
        return None, "root_bad_signature"
    return canonical, None


def collect_reports(
    action: str, scope: Dict[str, Any], context: Dict[str, Any], root_a: Dict[str, Any]
) -> Tuple[list, Dict[str, str]]:
    """Root A's value plus every service root that answered; failures by URL.

    Roots are queried concurrently, so one slow or hung root costs at most one
    timeout rather than one per root."""
    from concurrent.futures import ThreadPoolExecutor

    roots = list(zip(KOFN_ROOT_URLS, KOFN_ROOT_PUBLIC_KEYS))
    reports, failures = [("root_a", root_a)], {}
    with ThreadPoolExecutor(max_workers=len(roots)) as pool:
        answers = list(pool.map(lambda root: query_root(root[0], root[1], action, scope, context), roots))
    for (url, _), (canonical, reason) in zip(roots, answers):
        if reason is None:
            reports.append((url, canonical))
        else:
            failures[url] = reason
    return reports, failures


def _quorum(
    action: str, scope: Dict[str, Any], context: Dict[str, Any], root_a: Dict[str, Any]
) -> Tuple[Optional[str], Optional[Dict[str, Any]]]:
    """Agreement among n >= 3 roots: a value reported by at least k of them.

    An unreachable or failing root contributes no report; it is not a vote for
    anything. Because k > n/2 (enforced in settings), at most one value can reach
    k. The agreed value may come from the other roots when Root A is outvoted,
    for example after its primary record was rewritten; that value is then
    committed, and execution re-checks it against the live record."""
    reports, _ = collect_reports(action, scope, context, root_a)
    groups: Dict[str, list] = {}
    for _, canonical in reports:
        digest = _digest(canonical)
        if digest is not None:  # a report with no canonical form is not a vote
            groups.setdefault(digest, []).append(canonical)
    best = max(groups.values(), key=len) if groups else []
    if len(best) >= KOFN_K:
        return None, best[0]
    if len(reports) < KOFN_K:
        return "commitment_quorum_unavailable", None
    return "commitment_root_disagreement", None
