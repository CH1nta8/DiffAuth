"""Turns a batch of probe outcomes for one request into a verdict + findings."""
from __future__ import annotations

from typing import Dict, List

from .models import Finding, ProbeOutcome, ReqSpec, RequestResult

LENGTH_TOLERANCE = 0.25   # other user's response within 25% of owner's length counts as "same data"


def _success(o: ProbeOutcome) -> bool:
    return o.error is None and 200 <= o.status < 300


def _denied(o: ProbeOutcome) -> bool:
    return o.error is None and o.status in (401, 403, 404)


def _similar_size(a: ProbeOutcome, b: ProbeOutcome) -> bool:
    if a.length == 0 and b.length == 0:
        return True
    biggest = max(a.length, b.length, 1)
    return abs(a.length - b.length) / biggest <= LENGTH_TOLERANCE


def evaluate(spec: ReqSpec, owner_outcome: ProbeOutcome,
            other_outcomes: Dict[str, ProbeOutcome]) -> RequestResult:
    findings: List[Finding] = []

    if owner_outcome.error:
        return RequestResult(spec, owner_outcome, other_outcomes, "skipped", [Finding(
            "DA-000", "Could not get a baseline response for the owner session", "info",
            spec.id, spec.method, spec.path, spec.owner, "-",
            f"owner request failed: {owner_outcome.error}",
            "Check the owner session is valid and the path is correct, then re-run.")])

    if not _success(owner_outcome):
        return RequestResult(spec, owner_outcome, other_outcomes, "skipped", [Finding(
            "DA-000", "Owner request itself did not succeed", "info", spec.id, spec.method,
            spec.path, spec.owner, "-", f"owner got HTTP {owner_outcome.status}",
            "This request is not a valid baseline (the owner can't do this either). "
            "Check the session/path.")])

    any_vuln = False
    for other_name, outcome in other_outcomes.items():
        if outcome.error:
            findings.append(Finding(
                "DA-000", "Request failed for comparison session", "info", spec.id, spec.method,
                spec.path, spec.owner, other_name, outcome.error,
                "Network error; re-run to get a result for this session."))
            continue
        if _denied(outcome):
            continue  # correctly blocked: no finding needed
        if _success(outcome) and _similar_size(owner_outcome, outcome):
            any_vuln = True
            sev = "critical" if spec.method.upper() in ("POST", "PUT", "PATCH", "DELETE") else "high"
            findings.append(Finding(
                "DA-001", "Broken object-level authorization (IDOR/BOLA)", sev, spec.id,
                spec.method, spec.path, spec.owner, other_name,
                f"owner({spec.owner})={owner_outcome.status}/{owner_outcome.length}b, "
                f"{other_name}={outcome.status}/{outcome.length}b (sizes match within "
                f"{int(LENGTH_TOLERANCE*100)}%)",
                "Verify server-side that the authenticated user owns or is permitted to "
                "access this specific object id, not just that they are logged in."))
        elif _success(outcome):
            findings.append(Finding(
                "DA-002", "Other session got HTTP 2xx but a different-sized response", "medium",
                spec.id, spec.method, spec.path, spec.owner, other_name,
                f"owner({spec.owner})={owner_outcome.status}/{owner_outcome.length}b, "
                f"{other_name}={outcome.status}/{outcome.length}b",
                "Manually check the response body: this may be a redacted/empty response "
                "(safe) or partial data leakage (not safe)."))
        else:
            findings.append(Finding(
                "DA-003", "Unexpected status for other session", "info", spec.id, spec.method,
                spec.path, spec.owner, other_name,
                f"other({other_name}) got HTTP {outcome.status}",
                "Review manually; this status was not 2xx/401/403/404."))

    verdict = "vulnerable" if any_vuln else (
        "inconclusive" if any(f.rule_id in ("DA-002", "DA-003") for f in findings) else "safe")
    return RequestResult(spec, owner_outcome, other_outcomes, verdict, findings)
