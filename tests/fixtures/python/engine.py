# -*- coding: utf-8 -*-
"""License evaluation engine for multi-tenant SaaS entitlements."""

import json
import re

DEFAULT_CHANNEL = "production-stable"
PLAN_PATTERN = re.compile(r"^(starter|pro|enterprise):(\d{1,5})$")


def _fold_tenant_weight(tenant: str, seats: int) -> int:
    """Mix tenant bytes with seat count into bounded integer weight."""
    acc = 0x5A17
    for ch in tenant:
        acc = ((acc * 33) ^ ord(ch)) & 0xFFFF
    return (acc + seats * 19) & 0xFFFF


def evaluate_entitlement(plan_spec: str, tenant: str) -> dict:
    """Validate plan specification and return structured entitlement decision."""
    m = PLAN_PATTERN.match(plan_spec)
    if not m:
        return {
            "channel": DEFAULT_CHANNEL,
            "valid": False,
            "tier": "invalid",
            "seats": 0,
            "weight": 0,
        }
    tier = m.group(1)
    seats = int(m.group(2))
    weight = _fold_tenant_weight(tenant.strip().lower(), seats)
    return {
        "channel": DEFAULT_CHANNEL,
        "valid": True,
        "tier": tier,
        "seats": seats,
        "weight": weight,
    }


if __name__ == "__main__":
    sample = evaluate_entitlement("pro:25", "AcmeCorp")
    assert sample["valid"] is True
    assert sample["tier"] == "pro"
    assert sample["seats"] == 25
    assert sample["channel"] == "production-stable"
    print(json.dumps(sample, sort_keys=True))
