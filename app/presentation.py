"""Render signed scope and context without resolving mutable database values.

Every value shown comes from the signed intent, in a form a person can check:

* Amounts are shown with their currency: the clients pair the amount with the
  signed currency field ("250.00 USD"), and limits carry it inline, with thousands
  separators ("1,000,000.00 USD"). Separators are presentation only; the signed
  value is unchanged.
* A referent is shown by its committed content (beneficiary name, bank and account
  number; account, status and current limit), which is exactly what the referent
  digest covers. Its internal identifier is not shown as well: a person cannot
  check a database identifier, and the content shown is what execution re-checks.
* The authorizing user is shown by the name the person signed in with. The caller
  passes that name only after checking that the intent's signed user identifier is
  the signed-in user's own, so the name stands for exactly the signed identifier.
* Referent commitment metadata (version, digest) is enforced at execution rather
  than read by a person, so it is not displayed.
"""

import json
import re
from typing import Any, Dict, List, Optional, Tuple

from .intent_codec import MONETARY_FIELDS

Field = Tuple[str, str]

LABELS = {
    "amount": "Amount",
    "beneficiary_name": "Beneficiary name",
    "beneficiary_bank": "Beneficiary bank",
    "beneficiary_account_number": "Beneficiary account number",
    "account": "Account",
    "account_status": "Account status",
    "current_daily_limit": "Current daily limit",
    "new_daily_limit": "New daily limit",
    "from_account": "From account",
    "external_account": "To external account",
    "rp_id": "Relying party",
    "user_id": "Authorizing user",
    "workflow_id": "Workflow",
    "on_behalf_of": "Acting on behalf of",
}

_NOT_DISPLAYED = {"referent_commitments"}


def _label(key: str) -> str:
    return LABELS.get(key, key.replace("_", " ").capitalize())


def _value(value: Any) -> str:
    if isinstance(value, (dict, list)):
        return json.dumps(value, ensure_ascii=False, sort_keys=True)
    if value is None or value == "":
        return "Not specified"
    return str(value)


# An identifier is not shown when the referent's committed content is in the scope.
_SHOWN_BY_CONTENT = {"beneficiary_id": "beneficiary_name", "account_id": "account"}


def group_thousands(value: str) -> str:
    """'1000000.00' -> '1,000,000.00'; anything that is not a plain decimal is unchanged."""
    match = re.fullmatch(r"(-?)(\d+)(\.\d+)?", value)
    if not match:
        return value
    sign, whole, fraction = match.groups()
    return f"{sign}{int(whole):,}{fraction or ''}"


def render_intent_fields(action: str, scope: Dict[str, Any], context: Dict[str, Any],
                         principal_name: Optional[str] = None) -> List[Field]:
    """Display fields for a signed intent. ``principal_name`` is the signed-in user's
    name, passed only when the caller has checked that ``context['user_id']`` is that
    user's identifier."""
    fields = [("Action", action.replace("_", " ").capitalize())]
    currency = scope.get("currency")
    for key, value in scope.items():
        if key in _SHOWN_BY_CONTENT and _SHOWN_BY_CONTENT[key] in scope:
            continue
        if key == "from_account":
            # The user's own account, written as the bank's pages write it ("Account #25").
            fields.append((_label(key), f"#{_value(value)}"))
            continue
        if key in MONETARY_FIELDS and currency and key != "amount":
            # The amount is shown with its currency by the clients' amount card
            # (numeral plus the signed currency field, and the amount in words),
            # so only the other monetary fields carry the currency inline.
            fields.append((_label(key), f"{group_thousands(_value(value))} {currency}"))
        else:
            fields.append((_label(key), _value(value)))
    for key, value in context.items():
        if key in _NOT_DISPLAYED:
            continue
        if key == "user_id" and principal_name:
            fields.append((_label(key), principal_name))
            continue
        fields.append((_label(key), _value(value)))
    return fields


def render_intent_summary_text(action: str, scope: Dict[str, Any], context: Dict[str, Any],
                               principal_name: Optional[str] = None) -> str:
    return "\n".join(f"{label}: {value}"
                     for label, value in render_intent_fields(action, scope, context, principal_name))


def resolve_scope_display_overrides(scope: Dict[str, Any]) -> Dict[str, str]:
    # Legacy callers must not substitute current database values for signed IDs.
    return {}
