"""Read CloudTrail files and work out who did what."""

from __future__ import annotations

import gzip
import ipaddress
import json
import zlib
from collections.abc import Iterator
from dataclasses import dataclass
from datetime import UTC, datetime
from pathlib import Path
from typing import Any


@dataclass
class Event:
    time: datetime
    id: str
    name: str
    service: str
    region: str
    ip: str
    identity: str
    kind: str  # userIdentity type, e.g. IAMUser or AssumedRole
    key: str
    error: str
    read_only: bool
    request: dict[str, Any]
    response: dict[str, Any]
    extra: dict[str, Any]

    @property
    def ok(self) -> bool:
        return not self.error


def identity_name(user: dict[str, Any]) -> str:
    """Name the caller.

    A role can be used by many people at once, so the session name is kept.
    """
    kind = user.get("type", "")
    if kind == "Root":
        return "root"
    if kind == "AssumedRole":
        parts = str(user.get("arn", "")).split(":assumed-role/")[-1]
        return f"role/{parts}" if parts else "role/unknown"
    return str(user.get("userName") or user.get("arn") or user.get("invokedBy") or "unknown")


def public_ip(address: str) -> bool:
    """CloudTrail also puts service names in the address field. Those return False."""
    try:
        ip = ipaddress.ip_address(address)
    except ValueError:
        return False
    if ip.is_loopback or ip.is_link_local:
        return False
    inside = ("10.0.0.0/8", "172.16.0.0/12", "192.168.0.0/16", "100.64.0.0/10", "fc00::/7")
    return not any(ip in ipaddress.ip_network(block) for block in inside)


def parse(record: dict[str, Any]) -> Event:
    user = record.get("userIdentity") or {}
    time = datetime.fromisoformat(record["eventTime"])
    return Event(
        time=time.replace(tzinfo=UTC) if time.tzinfo is None else time.astimezone(UTC),
        id=str(record["eventID"]),
        name=str(record["eventName"]),
        service=str(record["eventSource"]).removesuffix(".amazonaws.com"),
        region=str(record.get("awsRegion") or ""),
        ip=str(record.get("sourceIPAddress") or ""),
        identity=identity_name(user),
        kind=str(user.get("type") or ""),
        key=str(user.get("accessKeyId") or ""),
        error=str(record.get("errorCode") or ""),
        read_only=record.get("readOnly") in (True, "true"),
        request=record.get("requestParameters") or {},
        response=record.get("responseElements") or {},
        extra=record.get("additionalEventData") or {},
    )


def _files(path: Path) -> Iterator[Path]:
    if path.is_dir():
        yield from sorted(p for p in path.rglob("*") if p.name.endswith((".json", ".json.gz")))
    else:
        yield path


def load(path: Path) -> tuple[list[Event], list[str]]:
    """Read one file or a folder tree, as CloudTrail delivers it to S3.

    Delivery can repeat a file, so events are kept once by event ID. Problems are
    returned, because a file that cannot be read is a gap in the evidence.
    """
    events: dict[str, Event] = {}
    problems: list[str] = []
    files = list(_files(path))
    if not files:
        raise FileNotFoundError(f"no .json or .json.gz files in {path}")
    for file in files:
        raw = file.read_bytes()
        try:
            text = gzip.decompress(raw) if raw[:2] == b"\x1f\x8b" else raw
            records = json.loads(text)["Records"]
            if not isinstance(records, list):
                raise ValueError("Records is not a list")
        except (ValueError, KeyError, TypeError, EOFError, OSError, zlib.error) as exc:
            problems.append(f"{file.name}: not a CloudTrail file ({type(exc).__name__})")
            continue
        for number, record in enumerate(records, 1):
            try:
                event = parse(record)
            except (ValueError, KeyError, TypeError, AttributeError) as exc:
                problems.append(f"{file.name}: record {number} skipped ({type(exc).__name__})")
            else:
                events.setdefault(event.id, event)
    return sorted(events.values(), key=lambda event: event.time), problems
