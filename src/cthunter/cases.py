"""Group findings into cases by following identities that create or become others."""

from __future__ import annotations

from collections import defaultdict
from dataclasses import dataclass, field

from .events import Event
from .hunts import WEIGHTS, Finding


@dataclass
class Case:
    start: str  # the identity where the case begins
    links: list[tuple[str, str, Event]] = field(default_factory=list)  # parent, child, event
    findings: list[Finding] = field(default_factory=list)

    @property
    def identities(self) -> list[str]:
        return [self.start, *(child for _, child, _ in self.links)]

    @property
    def score(self) -> int:
        # Repeats of one hunt count once, so a noisy hunt cannot win by volume.
        worst: dict[str, int] = {}
        for finding in self.findings:
            worst[finding.title] = max(worst.get(finding.title, 0), WEIGHTS[finding.severity])
        return sum(worst.values())

    @property
    def priority(self) -> str:
        if self.score >= 100:
            return "critical"
        return "high" if self.score >= 40 else "medium" if self.score >= 20 else "low"

    @property
    def addresses(self) -> list[str]:
        return sorted({event.ip for finding in self.findings for event in finding.events})


def child_of(event: Event) -> str | None:
    """Name the identity that this event created or switched to."""
    if not event.ok:
        return None
    if event.name in {"CreateUser", "CreateAccessKey", "CreateLoginProfile"}:
        return event.request.get("userName")
    if event.name == "AssumeRole":
        arn = str((event.response.get("assumedRoleUser") or {}).get("arn", ""))
        session = arn.partition(":assumed-role/")[2]
        return f"role/{session}" if session else None
    return None


def build_cases(events: list[Event], findings: list[Finding]) -> list[Case]:
    by_identity: dict[str, list[Finding]] = defaultdict(list)
    for finding in findings:
        by_identity[finding.identity].append(finding)

    children: dict[str, dict[str, Event]] = defaultdict(dict)
    for event in events:
        child = child_of(event)
        if child and child != event.identity:
            children[event.identity].setdefault(child, event)

    cases: list[Case] = []
    claimed: set[str] = set()
    # The earliest finding starts a case, so a parent is handled before its children.
    for start in by_identity:
        if start in claimed:
            continue
        case = Case(start)
        claimed.add(start)
        queue = [start]
        while queue:
            parent = queue.pop(0)
            case.findings += by_identity.get(parent, [])
            for child, event in children[parent].items():
                if child not in claimed:
                    claimed.add(child)
                    case.links.append((parent, child, event))
                    queue.append(child)
        case.findings.sort(key=lambda finding: finding.events[0].time)
        cases.append(case)
    return sorted(cases, key=lambda case: -case.score)
