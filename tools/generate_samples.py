"""Write the CloudTrail samples. The account, users, keys and addresses are invented.

baseline/ is a normal week. incident/ is one day with normal work and an attack:
a leaked key is used to look around, add a new admin, turn off logging and start
mining in a region the company does not use.
"""

from __future__ import annotations

import gzip
import json
from datetime import UTC, datetime, timedelta
from pathlib import Path

SAMPLES = Path(__file__).resolve().parent.parent / "samples"
ACCOUNT = "111122223333"
OFFICE, EVIL, NAT = "192.0.2.10", "203.0.113.90", "198.51.100.5"


class Trail:
    def __init__(self, start: datetime, prefix: str):
        self.start, self.prefix, self.records = start, prefix, []

    def add(self, minute, who, service, name, ip=OFFICE, region="eu-west-1", error="", read=None, **more):
        record = {
            "eventVersion": "1.11",
            "userIdentity": who,
            "eventTime": f"{self.start + timedelta(minutes=minute):%Y-%m-%dT%H:%M:%SZ}",
            "eventSource": f"{service}.amazonaws.com",
            "eventName": name,
            "awsRegion": region,
            "sourceIPAddress": ip,
            "userAgent": "aws-cli/2.31.0",
            "requestParameters": more.get("request"),
            "responseElements": more.get("response"),
            "readOnly": name.startswith(("List", "Get", "Describe")) if read is None else read,
            "eventID": f"{self.prefix}-{len(self.records):04}",
            "recipientAccountId": ACCOUNT,
        }
        if error:
            record["errorCode"] = error
        if "extra" in more:
            record["additionalEventData"] = more["extra"]
        self.records.append(record)

    def save(self, name: str) -> None:
        self.records.sort(key=lambda record: record["eventTime"])
        path = SAMPLES / name
        path.parent.mkdir(parents=True, exist_ok=True)
        data = json.dumps({"Records": self.records}, indent=1).encode()
        path.write_bytes(gzip.compress(data, mtime=0) if name.endswith(".gz") else data)
        print(f"{name}: {len(self.records)} events")


def user(name: str) -> dict:
    return {
        "type": "IAMUser",
        "arn": f"arn:aws:iam::{ACCOUNT}:user/{name}",
        "userName": name,
        "accessKeyId": f"AKIA-SAMPLE-{name.upper()}",
    }


def role(name: str, session: str) -> dict:
    return {
        "type": "AssumedRole",
        "arn": f"arn:aws:sts::{ACCOUNT}:assumed-role/{name}/{session}",
        "accessKeyId": f"ASIA-SAMPLE-{session.upper()}",
    }


APP = role("app-server", "i-0aa11bb22cc33dd44")


def normal_day(trail: Trail, day: int) -> None:
    base = day * 24 * 60
    login = {"response": {"ConsoleLogin": "Success"}, "extra": {"MFAUsed": "Yes"}}
    trail.add(base, user("maria"), "signin", "ConsoleLogin", read=False, **login)
    for i, name in enumerate(["DescribeInstances", "DescribeVolumes", "ListBuckets"]):
        trail.add(base + 5 + i, user("maria"), "ec2" if i < 2 else "s3", name)
    trail.add(base + 30, user("ci-deploy"), "ecs", "UpdateService", request={"service": "web"})
    for i in range(2):
        trail.add(base + 40 + i, APP, "secretsmanager", "GetSecretValue", ip=NAT, request={"secretId": f"app/{i}"})


def baseline() -> None:
    trail = Trail(datetime(2026, 11, 9, 8, 0, tzinfo=UTC), "base")
    for day in range(5):
        normal_day(trail, day)
    trail.save("baseline/week.json.gz")


def incident() -> None:
    trail = Trail(datetime(2026, 11, 16, 8, 0, tzinfo=UTC), "inc")
    normal_day(trail, 0)
    # Normal changes that sit close to the hunts.
    maria = user("maria")
    trail.add(60, maria, "iam", "CreateUser", request={"userName": "tom"})
    trail.add(61, maria, "iam", "AttachUserPolicy", request={"userName": "tom", "policyArn": "arn:aws:iam::aws:policy/ReadOnlyAccess"})
    web = {"ipProtocol": "tcp", "fromPort": 443, "toPort": 443, "ipRanges": {"items": [{"cidrIp": "0.0.0.0/0"}]}}
    trail.add(65, maria, "ec2", "AuthorizeSecurityGroupIngress", request={"groupId": "sg-web", "ipPermissions": {"items": [web]}})
    trail.add(70, maria, "ec2", "RunInstances", request={"instanceType": "t3.small"}, response={"instancesSet": {"items": [{}] * 2}})

    # The attack starts with the leaked key of the deployment user.
    ci, t = user("ci-deploy"), 300
    trail.add(t, ci, "sts", "GetCallerIdentity", ip=EVIL)
    for i, (service, name) in enumerate([
        ("s3", "ListBuckets"), ("rds", "DescribeDBInstances"), ("lambda", "ListFunctions20150331"),
        ("secretsmanager", "ListSecrets"), ("kms", "ListKeys"), ("dynamodb", "ListTables"),
        ("organizations", "ListAccounts"),
    ]):
        trail.add(t + 1 + i, ci, service, name, ip=EVIL, error="AccessDenied")
    trail.add(t + 15, ci, "iam", "CreateUser", ip=EVIL, request={"userName": "aws-support"})
    trail.add(t + 16, ci, "iam", "AttachUserPolicy", ip=EVIL, request={"userName": "aws-support", "policyArn": "arn:aws:iam::aws:policy/AdministratorAccess"})
    trail.add(t + 17, ci, "iam", "CreateAccessKey", ip=EVIL, request={"userName": "aws-support"})
    fake = user("aws-support")
    trail.add(t + 25, fake, "cloudtrail", "StopLogging", ip=EVIL, request={"name": "main"})
    for i in range(6):
        trail.add(t + 30 + i, fake, "secretsmanager", "GetSecretValue", ip=EVIL, request={"secretId": f"prod/{i}"})
    public = {"Statement": [{"Effect": "Allow", "Principal": "*", "Action": "s3:GetObject", "Resource": "arn:aws:s3:::backups/*"}]}
    trail.add(t + 40, fake, "s3", "PutBucketPolicy", ip=EVIL, request={"bucketName": "backups", "bucketPolicy": public})
    ssh = {"ipProtocol": "tcp", "fromPort": 22, "toPort": 22, "ipRanges": {"items": [{"cidrIp": "0.0.0.0/0"}]}}
    trail.add(t + 48, fake, "ec2", "AuthorizeSecurityGroupIngress", ip=EVIL, region="ap-southeast-3", request={"groupId": "sg-new", "ipPermissions": {"items": [ssh]}})
    trail.add(t + 50, fake, "ec2", "RunInstances", ip=EVIL, region="ap-southeast-3", request={"instanceType": "g5.12xlarge"}, response={"instancesSet": {"items": [{}] * 20}})

    # A second, separate problem: credentials taken from an instance.
    trail.add(500, APP, "s3", "ListBuckets", ip="203.0.113.14")
    trail.save("incident/day.json")


if __name__ == "__main__":
    baseline()
    incident()
