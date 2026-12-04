"""The transaction-confirmation baseline gets PoIA's assumptions."""
from concurrent.futures import ThreadPoolExecutor

from app.authorization_baselines import AuthorizationRequest, DynamicLinkingGate


def _request(**changes):
    scope = {"amount": "50.00", "currency": "USD", "beneficiary_id": 7, "tenant": "a"}
    context = {"rp_id": "bank.example", "workflow_id": "w1"}
    scope.update(changes.pop("scope", {}))
    context.update(changes.pop("context", {}))
    return AuthorizationRequest("1", changes.pop("action", "transfer"), scope, context)


def test_binds_displayed_fields_and_origin_only():
    for changed, expected in [
        (_request(scope={"amount": "51.00"}), False),
        (_request(scope={"beneficiary_id": 8}), False),
        (_request(action="limit_change"), False),
        (_request(context={"rp_id": "attacker.example"}), False),
        (_request(scope={"tenant": "b"}), True),          # not a payment field
        (_request(context={"workflow_id": "w2"}), True),  # not a payment field
    ]:
        gate = DynamicLinkingGate()
        gate.approve(_request(), 0.0)
        assert gate.authorize(changed, 1.0)[0] is expected


def test_single_use_under_concurrency_and_expiry():
    gate = DynamicLinkingGate()
    gate.approve(_request(), 0.0)
    with ThreadPoolExecutor(max_workers=16) as pool:
        results = list(pool.map(lambda _: gate.authorize(_request(), 1.0)[0], range(64)))
    assert sum(results) == 1
    late = DynamicLinkingGate()
    late.approve(_request(), 0.0)
    assert late.authorize(_request(), 61.0) == (False, "confirmation_expired")
