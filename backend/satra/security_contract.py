import hashlib
import json
from pathlib import Path
from backend.satra.trust import read_policy, read_requirements

FAMILY_TO_CWE = {
    "AUTHZ.IDOR.001": "CWE-639",
    "AUTHZ.ROLE.001": "CWE-285",
    "AUTH.REQ.001": "CWE-306",
    "INJ.SQL.001": "CWE-89",
    "PATH.TRAV.001": "CWE-22",
    "INJ.CMD.001": "CWE-78",
    "DESER.INSEC.001": "CWE-502",
    "SSRF.WEBHOOK.001": "CWE-918",
    "XSS.STORED.001": "CWE-79",
    "AUTH.CSRF.001": "CWE-352",
}

# The only rule IDs that have a localized-family equivalent. A rule's broad name, or the
# fact that its tests pass, does not establish coverage of a different family.
# Threat-repository rule IDs and the frozen InvoiceHub policy route IDs are both authorities
# for synthesized contracts, so both spellings are mapped explicitly.
CONTRACT_LOCALIZED_FAMILY = {
    "AUTHZ.IDOR.001": "AUTHZ.IDOR.001",
    "AUTHN.001": "AUTH.REQ.001",
    "AUTHZ.ADMIN.001": "AUTHZ.ROLE.001",
    "POL-INV-READ": "AUTHZ.IDOR.001",
    "POL-INV-CREATE": "AUTH.REQ.001",
    "POL-INV-SEARCH": "INJ.SQL.001",
    "POL-FILE-READ": "PATH.TRAV.001",
}


def match_policy_route(policy, region_route):
    if not region_route:
        return None
    r_method = region_route.get("method", "").upper()
    r_path = region_route.get("path", "")

    for p_route in policy.get("routes", []):
        if p_route.get("method", "").upper() == r_method and p_route.get("path") == r_path:
            return p_route
    return None


def derive_contracts_for_regions(regions, policy=None, requirements_text=None):
    if policy is None:
        policy = read_policy()
    if requirements_text is None:
        requirements_text = read_requirements()

    contracts = []
    seen_ids = set()

    for reg in regions:
        route_info = reg.get("route")
        p_route = match_policy_route(policy, route_info)

        families = list(reg.get("families") or [])
        # A policy route is an authority only for its own declared family. If the AST found a
        # different family, do not manufacture a contract for the policy family as well: that
        # produced a SQLi region paired with an AUTH route (and vice versa).
        if p_route and p_route.get("family") and not families:
            families.append(p_route.get("family"))

        for fam in families:
            paired_route = p_route if (p_route and p_route.get("family") == fam) else None
            cwe = FAMILY_TO_CWE.get(fam, "CWE-699")
            req_id = paired_route.get("requirement", "SRS-01") if paired_route else "SRS-01"
            rule_id = paired_route.get("id", f"RULE-{fam}") if paired_route else f"RULE-{fam}"

            contract_seed = f"{fam}:{reg['file']}:{reg['function']}:{paired_route['id'] if paired_route else ''}"
            contract_id = f"SCC-{fam}-{hashlib.sha256(contract_seed.encode()).hexdigest()[:8]}"

            if contract_id in seen_ids:
                continue
            seen_ids.add(contract_id)

            contract = {
                "contractId": contract_id,
                "family": fam,
                "cwe": cwe,
                "subject": f"Operation {reg['function']}",
                "action": f"{route_info['method']} {route_info['path']}" if route_info else reg["function"],
                "preconditions": [
                    "Authenticated caller" if (paired_route and paired_route.get("authentication") == "required") else "Any caller"
                ],
                "expected_secure_outcome": {
                    "denied_status": paired_route.get("denied_status", 403) if paired_route else 403,
                    "state_effect": "No mutation and zero unauthorized data leakage"
                },
                "invariant": f"Strict adherence to {fam} boundary constraints",
                "region": {
                    "file": reg["file"],
                    "old_file": reg.get("old_file"),
                    "function": reg["function"],
                    "start_line": reg.get("start_line"),
                    "end_line": reg.get("end_line"),
                    "changed_lines": reg.get("changed_lines"),
                    "is_container": reg.get("is_container", False),
                    "route": route_info
                },
                "source_of_authority": {
                    "policy_rule_id": rule_id,
                    "srs_requirement_id": req_id
                },
                "regression_notes": reg.get("regression_notes", []),
                "status_flags": {
                    "guard_dropped": any("removed" in n for n in reg.get("regression_notes", [])),
                    "sink_tampered": any("became" in n or "introduced" in n for n in reg.get("regression_notes", []))
                }
            }
            contracts.append(contract)

    return contracts


def _container_contract(contract, contracts):
    region = contract.get("region") or {}
    if region.get("is_container"):
        return True
    function = region.get("function")
    if not function:
        return False
    prefix = function + "."
    return any(((other.get("region") or {}).get("function") or "").startswith(prefix)
               for other in contracts
               if (other.get("region") or {}).get("function") not in (None, function))


def select_primary_contract(contracts, regions=None, policy=None):
    """Pick the contract that best explains the reviewed change, not ``contracts[0]``.

    Preference order: a real route handler, a family that matches its policy route, a changed
    line inside the localized span, then the smallest region. Container scopes (factories that
    only hold nested handlers, such as ``create_app``) are never primary.
    """
    contracts = [contract for contract in (contracts or []) if isinstance(contract, dict)]
    if not contracts:
        return None
    if policy is None:
        try:
            policy = read_policy()
        except Exception:
            policy = {}

    region_index = {}
    for region in regions or []:
        region_index[(region.get("file"), region.get("function"))] = region

    best, best_key = None, None
    for order, contract in enumerate(contracts):
        region = dict(contract.get("region") or {})
        local = region_index.get((region.get("file"), region.get("function")))
        if local:
            region.update({key: value for key, value in local.items() if value is not None})

        if _container_contract(contract, contracts):
            continue

        start, end = region.get("start_line"), region.get("end_line")
        changed_lines = region.get("changed_lines")
        intersects = None
        if changed_lines and start is not None and end is not None:
            intersects = any(start <= line <= end for line in changed_lines)
            if not intersects:
                continue

        route = region.get("route")
        policy_route = match_policy_route(policy, route) if route else None
        policy_family = policy_route.get("family") if policy_route else None
        family = contract.get("family")
        rule_id = (contract.get("source_of_authority") or {}).get("policy_rule_id")

        # A contract whose family contradicts the route's declared policy family is not a
        # legitimate primary, even if it survived derivation.
        if policy_family and family and policy_family != family:
            continue

        family_match = bool(
            (policy_family and policy_family == family)
            or (CONTRACT_LOCALIZED_FAMILY.get(rule_id) == family)
        )
        span_length = (end - start) if (start is not None and end is not None) else 10 ** 9
        key = (1 if route else 0,
               1 if family_match else 0,
               1 if intersects else 0,
               -span_length,
               -order)
        if best_key is None or key > best_key:
            best, best_key = contract, key
    return best


def build(context):
    # The contract authority is the trusted SRS and policy, not the candidate's own SRS.
    # If the candidate workspace has replaced or removed the relevant security requirements
    # (e.g. set srs to content that lacks ownership/invoice semantics), there is no supported
    # InvoiceHub security contract to enforce.
    srs_text = (context.srs or "").lower()
    required_keywords = ("invoice", "owner", "authoriz", "authenticat", "access")
    if not any(kw in srs_text for kw in required_keywords):
        return None
    p = context.policy.get("ownership", {}) if hasattr(context, "policy") and isinstance(context.policy, dict) else {}
    from backend.orchestrator.hashing import digest
    contract = {
        "rule_id": "AUTHZ.IDOR.001",
        "version": 1,
        **p,
        "route": "GET /invoices/{invoice_id}",
        "expected_status": p.get("denied_status", 403),
        "authority_sources": ["SRS.md#FR-03", "policy.json#ownership", "trusted baseline app/main.py"],
        "preconditions": ["authenticated normal user", "existing invoice owned by another user"],
        "counterfactual": "bypass can_access_invoice ownership guard",
        "scope": ["app/main.py", "app/security.py"]
    }
    contract["digest"] = digest(contract)
    return contract
