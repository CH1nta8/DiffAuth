from __future__ import annotations

from dataclasses import dataclass, field, asdict
from typing import Any, Dict, List, Optional

SEVERITIES = ["info", "low", "medium", "high", "critical"]
SEVERITY_RANK = {s: i for i, s in enumerate(SEVERITIES)}


@dataclass
class ReqSpec:
    """One request to test, as the app's owning user ('owner') normally performs it."""
    id: str
    method: str
    path: str                      # e.g. /api/orders/123  (relative to base_url)
    owner: str                     # key into sessions.json, e.g. "userA"
    body: Optional[str] = None
    content_type: Optional[str] = None
    note: str = ""                 # what this request does, for the report


@dataclass
class ProbeOutcome:
    session: str
    status: int
    length: int
    body_hash: str
    elapsed_ms: int
    error: Optional[str] = None


@dataclass
class Finding:
    rule_id: str
    title: str
    severity: str
    request_id: str
    method: str
    path: str
    owner: str
    other_session: str
    evidence: str
    recommendation: str

    def to_dict(self) -> Dict[str, Any]:
        return asdict(self)


@dataclass
class RequestResult:
    spec: ReqSpec
    owner_outcome: Optional[ProbeOutcome]
    other_outcomes: Dict[str, ProbeOutcome]
    verdict: str                  # vulnerable | safe | inconclusive | skipped
    findings: List[Finding] = field(default_factory=list)

    def to_dict(self) -> Dict[str, Any]:
        return {
            "id": self.spec.id, "method": self.spec.method, "path": self.spec.path,
            "owner": self.spec.owner, "note": self.spec.note, "verdict": self.verdict,
            "owner_outcome": asdict(self.owner_outcome) if self.owner_outcome else None,
            "other_outcomes": {k: asdict(v) for k, v in self.other_outcomes.items()},
            "findings": [f.to_dict() for f in self.findings],
        }


@dataclass
class RunResult:
    base_url: str
    results: List[RequestResult]
    generated_at: str

    def counts(self) -> Dict[str, int]:
        c = {"vulnerable": 0, "safe": 0, "inconclusive": 0, "skipped": 0}
        for r in self.results:
            c[r.verdict] += 1
        return c

    def findings(self) -> List[Finding]:
        out: List[Finding] = []
        for r in self.results:
            out.extend(r.findings)
        return out

    def to_dict(self) -> Dict[str, Any]:
        return {
            "tool": "diffauth", "base_url": self.base_url, "generated_at": self.generated_at,
            "counts": self.counts(), "requests_tested": len(self.results),
            "results": [r.to_dict() for r in self.results],
        }
