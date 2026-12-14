"""The hunts. Each one takes the events in time order and yields findings."""

from __future__ import annotations

import json
from collections import defaultdict
from collections.abc import Callable, Iterator
from dataclasses import dataclass
from datetime import timedelta
from typing import Any

from .events import Event, public_ip

WEIGHTS = {"low": 5, "medium": 20, "high": 40, "critical": 60}


@dataclass
class Finding:
    title: str
    technique: str
    severity: str
    events: list[Event]
    detail: str

    @property
    def identity(self) -> str:
        return self.events[0].identity


class Baseline:
    """Regions and addresses each identity used in a known good period."""

    def __init__(self, events: list[Event]):
        self.regions: dict[str, set[str]] = defaultdict(set)
        self.addresses: dict[str, set[str]] = defaultdict(set)
        for event in events:
            self.regions[event.identity].add(event.region)
            self.addresses[event.identity].add(event.ip)


Hunt = Callable[[list[Event], Baseline | None], Iterator[Finding]]
HUNTS: list[Hunt] = []


def hunt(function: Hunt) -> Hunt:
    HUNTS.append(function)
    return function


def run(events: list[Event], baseline: Baseline | None = None) -> list[Finding]:
    findings = [finding for function in HUNTS for finding in function(events, baseline)]
    return sorted(findings, key=lambda finding: finding.events[0].time)


def _items(value: Any) -> list[Any]:
    """CloudTrail wraps EC2 lists as {"items": [...]}."""
    if isinstance(value, dict):
        value = value.get("items")
    return value if isinstance(value, list) else []


def _list(value: Any) -> list[Any]:
    return value if isinstance(value, list) else [value]


def statements(policy: Any) -> list[dict[str, Any]]:
    """Read a policy that may be an object or a JSON string."""
    if isinstance(policy, str):
        try:
            policy = json.loads(policy)
        except ValueError:
            return []
    if not isinstance(policy, dict):
        return []
    return [item for item in _list(policy.get("Statement")) if isinstance(item, dict)]


# --- Access ---------------------------------------------------------------


@hunt
def root_used(events: list[Event], _: Baseline | None) -> Iterator[Finding]:
    used = [e for e in events if e.kind == "Root" and e.ok and public_ip(e.ip)]
    if used:
        names = ", ".join(sorted({e.name for e in used}))
        yield Finding("Root account used", "T1078.004", "high", used, f"{names} from {used[0].ip}")


@hunt
def login_without_mfa(events: list[Event], _: Baseline | None) -> Iterator[Finding]:
    for event in events:
        # Federated users also show MFAUsed=No, because MFA happens at their
        # identity provider. Only IAM users are judged here.
        if (
            event.name == "ConsoleLogin"
            and event.kind == "IAMUser"
            and event.response.get("ConsoleLogin") == "Success"
            and event.extra.get("MFAUsed") == "No"
        ):
            detail = f"{event.identity} signed in from {event.ip}"
            yield Finding("Console login without MFA", "T1078.004", "medium", [event], detail)


@hunt
def instance_credentials_outside(events: list[Event], _: Baseline | None) -> Iterator[Finding]:
    """EC2 role credentials belong to one instance, so one public address is normal."""
    uses: dict[str, list[Event]] = defaultdict(list)
    for event in events:
        session = event.identity.rpartition("/")[2]
        if event.kind == "AssumedRole" and session.startswith("i-") and public_ip(event.ip):
            uses[event.key].append(event)
    for group in uses.values():
        addresses = list(dict.fromkeys(event.ip for event in group))
        if len(addresses) > 1:
            later = [event for event in group if event.ip != addresses[0]]
            detail = f"{group[0].identity} used from {' and '.join(addresses)}"
            title = "Instance credentials used in two places"
            yield Finding(title, "T1552.005", "critical", later, detail)


@hunt
def new_to_baseline(events: list[Event], baseline: Baseline | None) -> Iterator[Finding]:
    if baseline is None:
        return
    addresses: dict[tuple[str, str], list[Event]] = defaultdict(list)
    regions: dict[tuple[str, str], list[Event]] = defaultdict(list)
    for event in events:
        # An identity that is missing from the baseline has nothing to compare with.
        if event.identity not in baseline.regions:
            continue
        if public_ip(event.ip) and event.ip not in baseline.addresses[event.identity]:
            addresses[event.identity, event.ip].append(event)
        if not event.read_only and event.region not in baseline.regions[event.identity]:
            regions[event.identity, event.region].append(event)
    for (identity, ip), group in addresses.items():
        detail = f"{identity} has not used {ip} before ({len(group)} events)"
        yield Finding("New source address", "T1078.004", "low", group, detail)
    for (identity, region), group in regions.items():
        detail = f"{identity} changed things in {region} for the first time"
        yield Finding("Changes in a new region", "T1535", "medium", group, detail)


# --- Discovery and secrets ------------------------------------------------


def _busiest(events: list[Event], window: timedelta, value: Callable[[Event], str]) -> list[Event]:
    """Return the window with the most distinct values."""
    best: list[Event] = []
    best_size = start = 0
    for end, event in enumerate(events):
        while event.time - events[start].time > window:
            start += 1
        group = events[start : end + 1]
        size = len({value(item) for item in group})
        if size > best_size:
            best, best_size = group, size
    return best


def _by_identity(events: list[Event]) -> dict[str, list[Event]]:
    groups: dict[str, list[Event]] = defaultdict(list)
    for event in events:
        groups[event.identity].append(event)
    return groups


@hunt
def permission_probing(events: list[Event], _: Baseline | None) -> Iterator[Finding]:
    denied = [e for e in events if "AccessDenied" in e.error or "UnauthorizedOperation" in e.error]
    for identity, group in _by_identity(denied).items():
        burst = _busiest(group, timedelta(minutes=10), lambda e: f"{e.service}:{e.name}")
        actions = {f"{e.service}:{e.name}" for e in burst}
        if len(actions) >= 6:
            detail = f"{identity} was denied {len(actions)} different actions in 10 minutes"
            yield Finding("Permission probing", "T1580", "medium", burst, detail)


@hunt
def secrets_harvested(events: list[Event], _: Baseline | None) -> Iterator[Finding]:
    reads = [e for e in events if e.name == "GetSecretValue" and e.ok]
    for identity, group in _by_identity(reads).items():
        burst = _busiest(group, timedelta(minutes=10), lambda e: str(e.request.get("secretId")))
        secrets = {str(e.request.get("secretId")) for e in burst}
        if len(secrets) >= 5:
            detail = f"{identity} read {len(secrets)} secrets in 10 minutes"
            yield Finding("Many secrets read", "T1555.006", "high", burst, detail)


# --- Persistence and privilege --------------------------------------------


@hunt
def key_for_another_user(events: list[Event], _: Baseline | None) -> Iterator[Finding]:
    for event in events:
        if event.name in {"CreateAccessKey", "CreateLoginProfile"} and event.ok:
            target = event.request.get("userName")
            if target and target != event.identity:
                what = "an access key" if event.name == "CreateAccessKey" else "a console password"
                detail = f"{event.identity} created {what} for {target}"
                title = "Credentials created for another user"
                yield Finding(title, "T1098.001", "medium", [event], detail)


def _allows_everything(policy: Any) -> bool:
    return any(
        item.get("Effect") == "Allow"
        and any(action in {"*", "*:*"} for action in _list(item.get("Action")))
        and "*" in _list(item.get("Resource"))
        for item in statements(policy)
    )


@hunt
def admin_granted(events: list[Event], _: Baseline | None) -> Iterator[Finding]:
    attach = {"AttachUserPolicy", "AttachRolePolicy", "AttachGroupPolicy"}
    inline = {"PutUserPolicy", "PutRolePolicy", "PutGroupPolicy", "CreatePolicyVersion"}
    for event in events:
        if not event.ok:
            continue
        request = event.request
        managed = str(request.get("policyArn", "")).endswith(":policy/AdministratorAccess")
        if (event.name in attach and managed) or (
            event.name in inline and _allows_everything(request.get("policyDocument"))
        ):
            names = ("userName", "roleName", "groupName", "policyArn")
            target = next((request[name] for name in names if request.get(name)), "unknown")
            detail = f"{event.identity} gave full admin rights to {target}"
            yield Finding("Admin rights granted", "T1098.003", "high", [event], detail)


# --- Defense impairment ---------------------------------------------------

_LOGGING_OFF = {
    "StopLogging",
    "DeleteTrail",
    "DeleteDetector",
    "DeleteFlowLogs",
    "StopConfigurationRecorder",
    "DeleteConfigurationRecorder",
}


@hunt
def logging_disabled(events: list[Event], _: Baseline | None) -> Iterator[Finding]:
    for event in events:
        disabled = event.name in _LOGGING_OFF or (
            event.name == "UpdateDetector" and event.request.get("enable") is False
        )
        if disabled:
            # A failed attempt still shows intent, so it is reported one level lower.
            result = "ran" if event.ok else "tried but failed to run"
            detail = f"{event.identity} {result} {event.service}:{event.name} in {event.region}"
            severity = "critical" if event.ok else "high"
            yield Finding("Security logging disabled", "T1685.002", severity, [event], detail)


# --- Exposure and impact --------------------------------------------------


@hunt
def bucket_made_public(events: list[Event], _: Baseline | None) -> Iterator[Finding]:
    for event in events:
        if not event.ok or event.service != "s3":
            continue
        public = False
        if event.name == "PutBucketPolicy":
            public = any(
                item.get("Effect") == "Allow"
                and item.get("Principal") in ("*", {"AWS": "*"}, {"AWS": ["*"]})
                and not item.get("Condition")
                for item in statements(event.request.get("bucketPolicy"))
            )
        elif event.name == "PutBucketAcl":
            acl = json.dumps(event.request)
            public = "global/AllUsers" in acl or "public-read" in acl
        if public:
            bucket = event.request.get("bucketName", "unknown")
            detail = f"{event.identity} opened bucket {bucket} to everyone"
            yield Finding("Bucket made public", "T1530", "high", [event], detail)


_ADMIN_PORTS = {22: "SSH", 3389: "RDP"}


@hunt
def admin_port_opened(events: list[Event], _: Baseline | None) -> Iterator[Finding]:
    for event in events:
        if event.name != "AuthorizeSecurityGroupIngress" or not event.ok:
            continue
        for rule in _items(event.request.get("ipPermissions")):
            sources = [r.get("cidrIp") for r in _items(rule.get("ipRanges"))]
            sources += [r.get("cidrIpv6") for r in _items(rule.get("ipv6Ranges"))]
            if not {"0.0.0.0/0", "::/0"} & set(sources):
                continue
            # Protocol -1 means all traffic and carries no port numbers.
            everything = str(rule.get("ipProtocol")) == "-1"
            low, high = int(rule.get("fromPort") or 0), int(rule.get("toPort") or 0)
            ports = [n for p, n in _ADMIN_PORTS.items() if everything or low <= p <= high]
            if ports:
                group = event.request.get("groupId", "unknown")
                detail = f"{event.identity} opened {' and '.join(ports)} on {group} to the internet"
                title = "Admin port opened to the internet"
                yield Finding(title, "T1686.001", "medium", [event], detail)


@hunt
def many_instances(events: list[Event], _: Baseline | None) -> Iterator[Finding]:
    for event in events:
        if event.name == "RunInstances" and event.ok:
            count = len(_items(event.response.get("instancesSet")))
            if count >= 10:
                size = event.request.get("instanceType", "unknown type")
                detail = f"{event.identity} started {count} x {size} in {event.region}"
                yield Finding("Many instances started", "T1496.001", "high", [event], detail)
