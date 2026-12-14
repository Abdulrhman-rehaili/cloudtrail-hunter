# cloudtrail-hunter

Finds attacker activity in AWS CloudTrail logs and groups it into cases, so an analyst sees one story instead of ten alerts.

It works offline on exported log files and uses only the Python standard library. It needs no AWS access.

## Quick start

Needs Python 3.11 or newer.

```
pip install -e ".[dev]"
cthunter samples/incident --baseline samples/baseline
```

```
33 events, 2 case(s)

Case 1: ci-deploy  [critical, score 285]
  link  ci-deploy -> aws-support  (CreateUser)
  2026-11-16 13:00:00  low       T1078.004  New source address: ci-deploy has not used 203.0.113.90 before (11 events)
  2026-11-16 13:01:00  medium    T1580      Permission probing: ci-deploy was denied 7 different actions in 10 minutes
  2026-11-16 13:16:00  high      T1098.003  Admin rights granted: ci-deploy gave full admin rights to aws-support
  ...
```

The sample is one attack with a leaked key, one separate theft of instance credentials, and normal work on the same day. The normal work creates no case.

Use `--format json` for automation. The exit code is 1 when there is a high or critical case.

## Hunts

| Hunt | Technique | How it decides |
|---|---|---|
| Root account used | T1078.004 | Any successful root activity from a public address |
| Console login without MFA | T1078.004 | IAM users only |
| Instance credentials used in two places | T1552.005 | One EC2 role key seen from more than one public address |
| New source address, changes in a new region | T1078.004, T1535 | Compared with the baseline logs |
| Permission probing | T1580 | Six or more different denied actions in ten minutes |
| Many secrets read | T1555.006 | Five or more different secrets in ten minutes |
| Credentials created for another user | T1098.001 | Access key or console password |
| Admin rights granted | T1098.003 | AdministratorAccess, or an inline policy that allows everything |
| Security logging disabled | T1685.002 | CloudTrail, GuardDuty, Config or flow logs. Failed attempts are reported too |
| Bucket made public | T1530 | Policy or ACL open to everyone, unless a condition limits it |
| Admin port opened to the internet | T1686.001 | SSH or RDP from any address, also inside a port range |
| Many instances started | T1496.001 | Ten or more in one call |

Technique IDs follow the ATT&CK version current in December 2026, where the cloud logging and firewall techniques have new numbers.

## How cases work

Attackers in AWS change identity. They create a user, make a key for another user, or assume a role. The tool follows those three links from the first suspicious identity and puts the later findings in the same case.

Each type of finding counts once in the score, so a noisy hunt cannot push a case to the top by repeating.

## Avoiding false alarms

- People who sign in through an identity provider always show `MFAUsed: No`, because MFA happens at the provider. They are not reported.
- A laptop moves between networks, but an EC2 instance does not. The "two places" hunt only looks at instance sessions.
- An identity that is missing from the baseline is not reported as new activity, because there is nothing to compare.

## Limits

- Deciding by public address can be wrong for an instance whose address changes, for example after a stop and start, or when traffic uses several NAT gateways.
- S3 object reads are only visible if data events are turned on in CloudTrail.
- The limits are constants in `hunts.py`, chosen by judgment. Tune them with your own logs.
- All files are loaded into memory, which suits an investigation but not a large archive.
- The samples are synthetic.

## License

MIT
