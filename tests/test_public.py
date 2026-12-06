"""Public acceptance tests for PKINIT certificate login."""

from __future__ import annotations

import pytest

from pkinit import (
    STAGES,
    evaluate_policy,
    issue_ticket,
    match_principal,
    parse_certificate,
    profile,
    run_as,
    validate_chain,
)

REALM = "CORP.EXAMPLE"


def cert(**over):
    raw = {
        "subject": "CN=alice",
        "issuer": "CN=Corp CA",
        "serial": 7,
        "not_before": 1000,
        "not_after": 5000,
        "sans": [{"type": "upn", "value": f"alice@{REALM}"}],
        "eku": ["1.3.6.1.5.2.3.4"],
        "key_usage": ["digitalSignature"],
        "key_bits": 2048,
        "ca": False,
        "chain": [{"subject": "CN=Corp CA", "issuer": "CN=Corp CA", "ca": True, "key_bits": 4096}],
    }
    raw.update(over)
    return {"cert": raw}


def parsed(document=None):
    return parse_certificate(document or cert())


def chained(document=None, now=2000):
    return validate_chain(parsed(document), now)


def matched(document=None, now=2000):
    return match_principal(chained(document, now), REALM)


def authorized(document=None, request=None):
    return evaluate_policy(matched(document), request or {"lifetime": 3600, "renewal": 0, "flags": ["forwardable"]})


def test_certificate_shape_and_limits():
    front = profile()
    assert front["stages"] == list(STAGES)
    assert front["lifetime"] == [300, 36000] and front["max_chain"] == 4
    assert parsed()["state"] == "parsed" and parsed()["stages"] == ["parse"]

    with pytest.raises(ValueError):
        parsed(cert(serial=0))
    with pytest.raises(ValueError):
        parsed(cert(not_after=1000))
    with pytest.raises(ValueError):
        parsed(cert(sans=[]))
    with pytest.raises(ValueError):
        parsed(cert(sans=[{"type": "upn", "value": f"alice@{REALM}"}] * 5))
    with pytest.raises(ValueError):
        parsed(cert(sans=[{"type": "email", "value": "alice@corp"}]))
    with pytest.raises(ValueError):
        parsed(cert(eku=["pkinit"]))
    with pytest.raises(ValueError):
        parsed(cert(eku=["1.3.6.1.5.2.3.4"] * 5))
    with pytest.raises(ValueError):
        parsed(cert(key_usage=["keyCertSign"]))
    with pytest.raises(ValueError):
        parsed(cert(chain=[{"subject": "CN=Corp CA", "issuer": "CN=Corp CA", "ca": True, "key_bits": 4096}] * 5))


def test_chain_linkage_usage_and_validity_window():
    out = chained()
    assert out["state"] == "chained" and out["stages"] == ["parse", "chain"]

    with pytest.raises(ValueError):
        chained(cert(ca=True))
    with pytest.raises(ValueError):
        chained(cert(key_bits=1024))
    with pytest.raises(ValueError):
        chained(cert(eku=["1.3.6.1.4.1.311.20.2.2"]))
    with pytest.raises(ValueError):
        chained(cert(key_usage=["keyEncipherment"]))
    with pytest.raises(ValueError):
        chained(cert(issuer="CN=Other CA"))
    with pytest.raises(ValueError):
        chained(cert(chain=[{"subject": "CN=Corp CA", "issuer": "CN=Root", "ca": False, "key_bits": 4096}]))
    with pytest.raises(ValueError):
        chained(cert(chain=[{"subject": "CN=Corp CA", "issuer": "CN=Corp CA", "ca": True, "key_bits": 2048}, {"subject": "CN=Root", "issuer": "CN=Root", "ca": True, "key_bits": 2048}]))

    assert chained(now=700)["state"] == "chained"
    with pytest.raises(ValueError):
        chained(now=699)
    assert chained(now=5300)["state"] == "chained"
    with pytest.raises(ValueError):
        chained(now=5301)


def test_principal_mapping_requires_one_upn_and_exact_realm():
    out = matched()
    assert out["state"] == "matched" and out["principal"] == f"alice@{REALM}"

    two = cert(sans=[{"type": "upn", "value": f"alice@{REALM}"}, {"type": "upn", "value": f"bob@{REALM}"}])
    with pytest.raises(ValueError):
        matched(two)
    dns_only = cert(sans=[{"type": "dns", "value": "host.corp.example"}])
    with pytest.raises(ValueError):
        matched(dns_only)
    with pytest.raises(ValueError):
        matched(cert(sans=[{"type": "upn", "value": "alice@OTHER.EXAMPLE"}]))
    with pytest.raises(ValueError):
        matched(cert(sans=[{"type": "upn", "value": f"Alice@{REALM}"}]))
    with pytest.raises(ValueError):
        match_principal(chained(), "corp.example")


def test_ticket_policy_bounds_and_flags():
    assert evaluate_policy(matched(), {"lifetime": 300, "renewal": 0, "flags": ["forwardable"]})["state"] == "authorized"
    renewable = evaluate_policy(matched(), {"lifetime": 3600, "renewal": 7200, "flags": ["renewable"]})
    assert renewable["state"] == "authorized"

    with pytest.raises(ValueError):
        evaluate_policy(matched(), {"lifetime": 299, "renewal": 0, "flags": ["forwardable"]})
    with pytest.raises(ValueError):
        evaluate_policy(matched(), {"lifetime": 36001, "renewal": 0, "flags": ["forwardable"]})
    with pytest.raises(ValueError):
        evaluate_policy(matched(), {"lifetime": 3600, "renewal": 1000, "flags": ["renewable"]})
    with pytest.raises(ValueError):
        evaluate_policy(matched(), {"lifetime": 3600, "renewal": 7200, "flags": ["forwardable"]})
    with pytest.raises(ValueError):
        evaluate_policy(matched(), {"lifetime": 3600, "renewal": 0, "flags": ["forwardable", "forwardable"]})


def test_ticket_bounds_and_pipeline_stages():
    request = {"lifetime": 3600, "renewal": 7200, "flags": ["forwardable", "renewable"]}
    ticket = issue_ticket(authorized(request=request))
    assert ticket["state"] == "issued" and ticket["stages"] == list(STAGES)
    assert ticket["start"] == 2000 and ticket["end"] == 5600 and ticket["renew_till"] == 9200
    assert ticket["ticket"].startswith("krb_") and issue_ticket(authorized(request=request)) == ticket

    ok = run_as(cert(), request, REALM, 2000)
    assert ok["state"] == "issued" and ok["principal"] == f"alice@{REALM}"
    assert run_as({"cert": {}}, request, REALM, 2000)["stages"] == ["parse"]
    assert run_as(cert(ca=True), request, REALM, 2000)["stages"] == ["parse", "chain"]
    assert run_as(cert(), request, "OTHER.EXAMPLE", 2000)["stage"] == "principal"
    assert run_as(cert(), {"lifetime": 200, "renewal": 0, "flags": ["forwardable"]}, REALM, 2000)["stage"] == "policy"