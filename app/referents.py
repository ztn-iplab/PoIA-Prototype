"""The security-relevant projection of each referent type.

A referent is a record an intent names by identifier (a beneficiary, an account). Its
projection is the set of fields that decide what the operation does. One definition is
used everywhere the projection matters, so none of them can drift apart:

* the content digest committed at signing and re-checked at execution (RSI),
* the referent journal that the independent commitment root reads,
* the value both commitment roots report and must agree on (k-of-n),
* the fields shown to the person approving the intent.

Fields outside the projection (a balance, a last-used timestamp) can change freely
without invalidating an approval, and the record's version is incremented only by
writes that change a projected field.
"""
from __future__ import annotations

import hashlib
from typing import Any, Dict, Mapping

from .intent_codec import canonical_json

BANK_CURRENCY = "USD"

BENEFICIARY_FIELDS = ("name", "bank", "account_number")
ACCOUNT_FIELDS = ("user_id", "account_type", "status", "daily_transfer_limit")


def project(referent_type: str, record: Mapping[str, Any]) -> Dict[str, Any]:
    """The projected content of a record, as a plain dict (no version)."""
    if referent_type == "beneficiary":
        return {field: record[field] for field in BENEFICIARY_FIELDS}
    if referent_type == "account":
        content = {field: record[field] for field in ACCOUNT_FIELDS}
        content["currency"] = BANK_CURRENCY  # makes the limit a monetary value
        return content
    raise ValueError(f"unknown referent type: {referent_type}")


def content_digest(referent_type: str, record: Mapping[str, Any]) -> str:
    """SHA-256 over the canonical encoding of the projected content."""
    return hashlib.sha256(canonical_json(project(referent_type, record))).hexdigest()


def display_fields(referent_type: str, content: Mapping[str, Any], referent_id: Any) -> Dict[str, Any]:
    """Scope fields that let a person verify the referent, built from committed content.

    Every value here comes from the agreed, committed content, so what is shown is what
    the digest covers. Beneficiaries always show bank and full account number, so two
    payees with the same name are never shown identically."""
    if referent_type == "beneficiary":
        return {
            "beneficiary_name": content["name"],
            "beneficiary_bank": content["bank"],
            "beneficiary_account_number": content["account_number"],
        }
    if referent_type == "account":
        return {
            "account": f"{str(content['account_type']).title()} account #{referent_id}",
            "account_status": content["status"],
            "current_daily_limit": content["daily_transfer_limit"],
        }
    raise ValueError(f"unknown referent type: {referent_type}")
