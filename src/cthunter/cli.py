"""Hunt for attacker activity in AWS CloudTrail logs."""

from __future__ import annotations

import argparse
import json
import sys
from pathlib import Path

from . import __version__
from .cases import Case, build_cases
from .events import load
from .hunts import Baseline, run


def _clean(text: str) -> str:
    # User agents, names and tags in the log can be chosen by an attacker.
    return "".join(char if char.isprintable() else "?" for char in text)


def to_text(cases: list[Case], total: int) -> str:
    lines = [f"{total} events, {len(cases)} case(s)"]
    for number, case in enumerate(cases, 1):
        lines += ["", f"Case {number}: {case.start}  [{case.priority}, score {case.score}]"]
        for parent, child, event in case.links:
            lines.append(f"  link  {parent} -> {child}  ({event.name})")
        for finding in case.findings:
            first = finding.events[0]
            lines.append(
                f"  {first.time:%Y-%m-%d %H:%M:%S}  {finding.severity:<8}  {finding.technique:<9}  "
                f"{finding.title}: {finding.detail}"
            )
        lines.append(f"  addresses: {', '.join(case.addresses)}")
    return "\n".join(_clean(line) for line in lines)


def to_json(cases: list[Case]) -> str:
    return json.dumps(
        [
            {
                "start": case.start,
                "priority": case.priority,
                "score": case.score,
                "identities": case.identities,
                "addresses": case.addresses,
                "findings": [
                    {
                        "time": finding.events[0].time.isoformat(),
                        "title": finding.title,
                        "severity": finding.severity,
                        "technique": finding.technique,
                        "identity": finding.identity,
                        "detail": finding.detail,
                        "event_ids": [event.id for event in finding.events],
                    }
                    for finding in case.findings
                ],
            }
            for case in cases
        ],
        indent=2,
    )


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(prog="cthunter", description=__doc__)
    parser.add_argument("--version", action="version", version=__version__)
    parser.add_argument("logs", type=Path, help="a CloudTrail file, or a folder of them")
    parser.add_argument("--baseline", type=Path, help="logs from a known good period")
    parser.add_argument("--format", choices=["text", "json"], default="text")
    args = parser.parse_args(argv)
    if hasattr(sys.stdout, "reconfigure"):
        sys.stdout.reconfigure(encoding="utf-8")
    try:
        events, problems = load(args.logs)
        baseline = None
        if args.baseline:
            known, more = load(args.baseline)
            baseline = Baseline(known)
            problems += more
    except OSError as exc:
        print(f"error: {exc}", file=sys.stderr)
        return 2
    for problem in problems:
        print(f"warning: {problem}", file=sys.stderr)
    cases = build_cases(events, run(events, baseline))
    print(to_json(cases) if args.format == "json" else to_text(cases, len(events)))
    return int(any(case.priority in {"high", "critical"} for case in cases))
