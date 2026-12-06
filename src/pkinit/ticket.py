"""PKINIT certificate validation and ticket issuance for one realm."""

from __future__ import annotations

import hashlib
import re

ERROR = "invalid pkinit certificate"
STAGES = ("parse", "chain", "principal", "policy", "ticket")
PKINIT_EKU = "1.3.6.1.5.2.3.4"
SMARTCARD_EKU = "1.3.6.1.4.1.311.20.2.2"
EKU = re.compile(r"^[0-9]+(\.[0-9]+)+$")
REALM = re.compile(r"^[A-Z0-9.-]{1,63}$")
LOCAL = re.compile(r"^[a-z0-9._-]{1,64}$")
FLAGS = ("forwardable", "proxiable", "renewable")
MAX_CHAIN = 4
MAX_SANS = 4
MAX_LIFETIME = 36000
MAX_RENEWAL = 70800
MIN_LIFETIME = 300
SKEW = 300


def _fail():
    raise ValueError(ERROR)


def _text(value, limit):
    if not isinstance(value, str) or not value.isascii() or not 1 <= len(value) <= limit:
        _fail()
    return value


def _mapping(value, keys):
    if not isinstance(value, dict) or set(value) != set(keys):
        _fail()
    return value


def _items(value, low, high):
    if not isinstance(value, list) or not low <= len(value) <= high:
        _fail()
    return value


def _int(value, low, high):
    if not isinstance(value, int) or isinstance(value, bool) or not low <= value <= high:
        _fail()
    return value


def profile():
    """Report PKINIT vocabulary and ticket budgets."""
    return {
        "stages": list(STAGES),
        "pkinit_eku": PKINIT_EKU,
        "smartcard_eku": SMARTCARD_EKU,
        "flags": list(FLAGS),
        "lifetime": [MIN_LIFETIME, MAX_LIFETIME],
        "max_chain": MAX_CHAIN,
    }


def parse_certificate(document):
    """Parse and validate one leaf certificate description."""
    if not isinstance(document, dict) or set(document) != {"cert"}:
        _fail()
    raw = _mapping(
        document["cert"],
        ("subject", "issuer", "serial", "not_before", "not_after", "sans", "eku", "key_usage", "key_bits", "ca", "chain"),
    )
    subject = _text(raw["subject"], 128)
    issuer = _text(raw["issuer"], 128)
    serial = _int(raw["serial"], 1, 2 ** 63 - 1)
    not_before = _int(raw["not_before"], 0, 10 ** 10)
    not_after = _int(raw["not_after"], 0, 10 ** 10)
    if not_after <= not_before:
        _fail()
    sans = []
    for item in _items(raw["sans"], 1, MAX_SANS):
        _mapping(item, ("type", "value"))
        if item["type"] not in ("upn", "dns"):
            _fail()
        sans.append({"type": item["type"], "value": _text(item["value"], 128)})
    if sum(1 for item in sans if item["type"] == "upn") > 1:
        _fail()
    eku = [_text(item, 64) for item in _items(raw["eku"], 1, 4)]
    if any(EKU.match(item) is None for item in eku) or len(set(eku)) != len(eku):
        _fail()
    usage = [_text(item, 32) for item in _items(raw["key_usage"], 1, 4)]
    if any(item not in ("digitalSignature", "keyEncipherment") for item in usage) or len(set(usage)) != len(usage):
        _fail()
    if not isinstance(raw["ca"], bool):
        _fail()
    chain = []
    for item in _items(raw["chain"], 1, MAX_CHAIN):
        _mapping(item, ("subject", "issuer", "ca", "key_bits"))
        if not isinstance(item["ca"], bool):
            _fail()
        chain.append(
            {
                "subject": _text(item["subject"], 128),
                "issuer": _text(item["issuer"], 128),
                "ca": item["ca"],
                "key_bits": _int(item["key_bits"], 1024, 8192),
            }
        )
    return {
        "state": "parsed",
        "stage": "parse",
        "stages": list(STAGES[:1]),
        "subject": subject,
        "issuer": issuer,
        "serial": serial,
        "not_before": not_before,
        "not_after": not_after,
        "sans": sans,
        "eku": eku,
        "key_usage": usage,
        "key_bits": _int(raw["key_bits"], 1024, 8192),
        "ca": raw["ca"],
        "chain": chain,
    }


def validate_chain(parsed, now):
    """Check chain linkage, CA flags, algorithms, usages and validity window."""
    if parsed.get("state") != "parsed":
        return parsed
    now = _int(now, 0, 10 ** 10)
    if parsed["ca"]:
        _fail()
    if parsed["key_bits"] < 2048:
        _fail()
    if PKINIT_EKU not in parsed["eku"]:
        _fail()
    if "digitalSignature" not in parsed["key_usage"]:
        _fail()
    if parsed["issuer"] != parsed["chain"][0]["subject"]:
        _fail()
    for index, link in enumerate(parsed["chain"]):
        if not link["ca"] or link["key_bits"] < 2048:
            _fail()
        if index + 1 < len(parsed["chain"]):
            if link["issuer"] != parsed["chain"][index + 1]["subject"]:
                _fail()
    if now < parsed["not_before"] - SKEW or now > parsed["not_after"] + SKEW:
        _fail()
    state = dict(parsed)
    state["state"] = "chained"
    state["stage"] = "chain"
    state["stages"] = list(STAGES[:2])
    state["now"] = now
    return state


def match_principal(chained, realm):
    """Map exactly one UPN SAN to a realm-qualified Kerberos principal."""
    if chained.get("state") != "chained":
        return chained
    realm = _text(realm, 64)
    if REALM.match(realm) is None:
        _fail()
    upns = [item["value"] for item in chained["sans"] if item["type"] == "upn"]
    if len(upns) != 1:
        _fail()
    upn = upns[0]
    if "@" not in upn:
        _fail()
    local, suffix = upn.rsplit("@", 1)
    if suffix != realm or LOCAL.match(local) is None:
        _fail()
    state = dict(chained)
    state["state"] = "matched"
    state["stage"] = "principal"
    state["stages"] = list(STAGES[:3])
    state["realm"] = realm
    state["principal"] = f"{local}@{realm}"
    return state


def evaluate_policy(matched, request):
    """Validate requested lifetimes and ticket flags."""
    if matched.get("state") != "matched":
        return matched
    raw = _mapping(request, ("lifetime", "renewal", "flags"))
    lifetime = _int(raw["lifetime"], MIN_LIFETIME, MAX_LIFETIME)
    renewal = _int(raw["renewal"], 0, MAX_RENEWAL)
    if renewal != 0 and renewal < lifetime:
        _fail()
    flags = []
    for item in _items(raw["flags"], 1, 3):
        if item not in FLAGS or item in flags:
            _fail()
        flags.append(item)
    if renewal != 0 and "renewable" not in flags:
        _fail()
    state = dict(matched)
    state["state"] = "authorized"
    state["stage"] = "policy"
    state["stages"] = list(STAGES[:4])
    state["lifetime"] = lifetime
    state["renewal"] = renewal
    state["flags"] = flags
    return state


def issue_ticket(authorized):
    """Issue a deterministic ticket for the authorized principal."""
    if authorized.get("state") != "authorized":
        return authorized
    start = authorized["now"]
    end = start + authorized["lifetime"]
    renew_till = start + authorized["renewal"] if authorized["renewal"] else 0
    digest = hashlib.sha256(f"{authorized['principal']}:{start}:{end}".encode("utf-8")).hexdigest()[:32]
    state = dict(authorized)
    state["state"] = "issued"
    state["stage"] = "ticket"
    state["stages"] = list(STAGES)
    state["ticket"] = "krb_" + digest
    state["start"] = start
    state["end"] = end
    state["renew_till"] = renew_till
    return state


def _rejected(stage, reason):
    return {
        "state": "rejected",
        "stage": stage,
        "stages": list(STAGES[: STAGES.index(stage) + 1]),
        "reason": reason,
        "ticket": None,
    }


def run_as(document, request, realm, now):
    """Drive parse, chain, principal, policy and ticket."""
    try:
        parsed = parse_certificate(document)
    except ValueError:
        return _rejected("parse", "malformed_certificate")
    try:
        chained = validate_chain(parsed, now)
    except ValueError:
        return _rejected("chain", "invalid_chain")
    try:
        matched = match_principal(chained, realm)
    except ValueError:
        return _rejected("principal", "principal_mismatch")
    try:
        authorized = evaluate_policy(matched, request)
    except ValueError:
        return _rejected("policy", "policy_violation")
    return issue_ticket(authorized)