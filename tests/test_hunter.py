import gzip
import json
from itertools import count
from pathlib import Path

import pytest

from cthunter.cases import build_cases
from cthunter.cli import main
from cthunter.events import load, parse, public_ip
from cthunter.hunts import Baseline, run

ROOT = Path(__file__).resolve().parent.parent
IP = "203.0.113.5"
_ids = count()


def ev(name, minute=0, user="ann", service="iam", ip=IP, region="eu-west-1", **more):
    kind = more.pop("kind", "IAMUser")
    identity = {"type": kind, "userName": user, "accessKeyId": f"key-{user}"}
    if kind == "AssumedRole":
        identity["arn"] = f"arn:aws:sts::1:assumed-role/{user}"
    return parse(
        {
            "eventID": f"e{next(_ids)}",
            "eventTime": f"2026-01-01T{minute // 60:02}:{minute % 60:02}:00Z",
            "eventName": name,
            "eventSource": f"{service}.amazonaws.com",
            "awsRegion": region,
            "sourceIPAddress": ip,
            "userIdentity": identity,
            **more,
        }
    )


def titles(*events, baseline=None):
    return [finding.title for finding in run(list(events), baseline)]


def request(**values):
    return {"requestParameters": values}


ADMIN = "arn:aws:iam::aws:policy/AdministratorAccess"
ALL = {"Statement": {"Effect": "Allow", "Action": "*", "Resource": "*"}}


def login(result="Success", mfa="No", **more):
    more |= {"responseElements": {"ConsoleLogin": result}, "additionalEventData": {"MFAUsed": mfa}}
    return ev("ConsoleLogin", service="signin", **more)


def ingress(low, high, cidr="0.0.0.0/0", protocol="tcp"):
    rule = {"ipProtocol": protocol, "fromPort": low, "toPort": high}
    rule["ipRanges"] = {"items": [{"cidrIp": cidr}]}
    return ev("AuthorizeSecurityGroupIngress", **request(ipPermissions={"items": [rule]}))


def bucket(principal="*", **more):
    statement = {"Effect": "Allow", "Principal": principal, "Action": "s3:GetObject", **more}
    return ev("PutBucketPolicy", service="s3", **request(bucketPolicy={"Statement": [statement]}))


@pytest.mark.parametrize(
    ("event", "title"),
    [
        (ev("CreateAccessKey", kind="Root"), "Root account used"),
        (login(), "Console login without MFA"),
        (ev("CreateAccessKey", **request(userName="bob")), "Credentials created for another user"),
        (ev("AttachRolePolicy", **request(policyArn=ADMIN)), "Admin rights granted"),
        (ev("PutUserPolicy", **request(policyDocument=json.dumps(ALL))), "Admin rights granted"),
        (ev("StopLogging", service="cloudtrail"), "Security logging disabled"),
        (ev("StopLogging", errorCode="AccessDenied"), "Security logging disabled"),
        (ev("UpdateDetector", **request(enable=False)), "Security logging disabled"),
        (bucket(), "Bucket made public"),
        (bucket({"AWS": "*"}), "Bucket made public"),
        (
            ev("PutBucketAcl", service="s3", **request(**{"x-amz-acl": ["public-read"]})),
            "Bucket made public",
        ),
        (ingress(22, 22), "Admin port opened to the internet"),
        (ingress(0, 65535), "Admin port opened to the internet"),
        (ingress(None, None, protocol="-1"), "Admin port opened to the internet"),
        (
            ev("RunInstances", responseElements={"instancesSet": {"items": [{}] * 10}}),
            "Many instances started",
        ),
    ],
)
def test_bad_event_is_found(event, title):
    assert titles(event) == [title]


@pytest.mark.parametrize(
    "event",
    [
        login(mfa="Yes"),
        login(result="Failure"),
        login(kind="SAMLUser"),
        ev("CreateAccessKey"),
        ev("CreateAccessKey", **request(userName="ann")),
        ev("AttachUserPolicy", **request(policyArn="arn:aws:iam::aws:policy/ReadOnlyAccess")),
        ev("AttachUserPolicy", errorCode="AccessDenied", **request(policyArn=ADMIN)),
        ev("PutUserPolicy", **request(policyDocument="not json")),
        ev("UpdateDetector", **request(enable=True)),
        bucket({"AWS": "arn:aws:iam::1:root"}),
        bucket(Condition={"StringEquals": {"aws:PrincipalOrgID": "o-1"}}),
        ingress(443, 443),
        ingress(22, 22, cidr="10.0.0.0/8"),
        ev("RunInstances", responseElements={"instancesSet": {"items": [{}]}}),
        ev("GenerateDataKey", kind="Root", ip="s3.amazonaws.com"),
    ],
)
def test_normal_event_is_ignored(event):
    assert titles(event) == []


def test_probing_needs_many_actions_in_a_short_time():
    names = [f"List{i}" for i in range(6)]
    fast = [ev(n, i, errorCode="AccessDenied") for i, n in enumerate(names)]
    slow = [ev(n, i * 30, errorCode="AccessDenied") for i, n in enumerate(names)]
    same = [ev("ListX", i, errorCode="AccessDenied") for i in range(9)]
    assert titles(*fast) == ["Permission probing"]
    assert titles(*slow) == []
    assert titles(*same) == []


def test_many_secrets():
    reads = [ev("GetSecretValue", i, **request(secretId=str(i))) for i in range(5)]
    again = [ev("GetSecretValue", i, **request(secretId="one")) for i in range(9)]
    assert titles(*reads) == ["Many secrets read"]
    assert titles(*again) == []


def test_instance_credentials():
    def use(ip, session="i-0abc"):
        return ev("ListBuckets", user=f"app/{session}", kind="AssumedRole", ip=ip)

    assert titles(use(IP), use("198.51.100.1")) == ["Instance credentials used in two places"]
    assert titles(use(IP), use("10.0.0.4"), use("ec2.amazonaws.com")) == []
    # People move between networks, so this only applies to instance sessions.
    assert titles(use(IP, "ann"), use("198.51.100.1", "ann")) == []


def test_baseline():
    known = Baseline([ev("RunTask")])
    away = ev("RunTask", region="sa-east-1")
    assert titles(away, baseline=known) == ["Changes in a new region"]
    assert titles(ev("ListX", region="sa-east-1", readOnly=True), baseline=known) == []
    assert titles(ev("RunTask", ip="198.51.100.1"), baseline=known) == ["New source address"]
    assert titles(ev("RunTask", user="new", region="sa-east-1"), baseline=known) == []
    assert titles(away) == []


def test_case_follows_new_users_and_roles():
    role_arn = "arn:aws:sts::1:assumed-role/ops/x"
    events = [
        ev("StopLogging", 1),
        ev("CreateUser", 2, **request(userName="bob")),
        ev("AssumeRole", 3, user="bob", responseElements={"assumedRoleUser": {"arn": role_arn}}),
        ev("DeleteTrail", 4, user="ops/x", kind="AssumedRole"),
        ev("StopLogging", 5, user="other"),
    ]
    cases = build_cases(events, run(events))
    assert [case.identities for case in cases] == [["ann", "bob", "role/ops/x"], ["other"]]


def test_failed_create_user_is_not_a_link():
    events = [
        ev("StopLogging", 1),
        ev("CreateUser", 2, errorCode="AccessDenied", **request(userName="bob")),
    ]
    assert build_cases(events, run(events))[0].identities == ["ann"]


def test_circular_links_end():
    events = [
        ev("CreateAccessKey", 1, **request(userName="bob")),
        ev("CreateAccessKey", 2, user="bob", **request(userName="ann")),
    ]
    (case,) = build_cases(events, run(events))
    assert case.identities == ["ann", "bob"]


def test_repeated_finding_scores_once():
    events = [ev("StopLogging", i) for i in range(5)]
    assert build_cases(events, run(events))[0].score == 60


def test_load_removes_repeats_and_reports_problems(tmp_path):
    record = json.loads((ROOT / "samples/incident/day.json").read_text())["Records"][0]
    good = json.dumps({"Records": [record, record, {"eventID": "x"}, None]}).encode()
    (tmp_path / "a.json").write_bytes(good)
    (tmp_path / "b.json.gz").write_bytes(gzip.compress(good))
    (tmp_path / "c.json.gz").write_bytes(gzip.compress(good)[:40])
    (tmp_path / "d.json").write_text('{"other": 1}')
    events, problems = load(tmp_path)
    assert len(events) == 1
    assert len(problems) == 6


def test_public_ip():
    assert public_ip("203.0.113.1")
    assert not public_ip("10.1.2.3")
    assert not public_ip("cloudformation.amazonaws.com")


def test_samples_give_two_separate_cases(capsys):
    samples = ROOT / "samples"
    args = [str(samples / "incident"), "--baseline", str(samples / "baseline"), "--format", "json"]
    assert main(args) == 1
    first, second = json.loads(capsys.readouterr().out)
    assert first["identities"] == ["ci-deploy", "aws-support"]
    assert {finding["title"] for finding in first["findings"]} == {
        "New source address",
        "Permission probing",
        "Admin rights granted",
        "Credentials created for another user",
        "Security logging disabled",
        "Many secrets read",
        "Bucket made public",
        "Admin port opened to the internet",
        "Many instances started",
    }
    assert second["identities"] == ["role/app-server/i-0aa11bb22cc33dd44"]


def test_normal_week_gives_no_cases(capsys):
    assert main([str(ROOT / "samples" / "baseline")]) == 0
    assert "0 case(s)" in capsys.readouterr().out
    assert main(["missing.json"]) == 2
