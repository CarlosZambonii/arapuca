# Arapuca weekly report, 2026-W52

_Generated 2026-12-28 17:11 UTC from the sensor's own telemetry, sensor `arapuca-sa-saopaulo-1`._

## Summary

- **620,261 events** (down 25% on the week before) from **1,995 distinct addresses** (down 12% on the week before) across **47,461 sessions** (about the same as the week before).
- **7 new samples** captured and quarantined (last week hit the 25-sample cap, so the count is not comparable with last week).
- **0 download attempts refused** by the address policy (down 100% on the week before).

## Authentication attempts

65,410 authentication attempts in total (about the same as the week before).

| service | attempts |
|---|---:|
| `ssh` | 49,087 |
| `telnet` | 16,160 |
| `http` | 163 |


## MITRE ATT&CK

| technique | events | Vs last week |
|---|---:|---|
| `T1110 / Brute Force` | 65,410 | about the same as the week before |
| `T1070.004 / File Deletion` | 14,065 | down 29% on the week before |
| `T1105 / Ingress Tool Transfer` | 10,637 | down 29% on the week before |
| `T1552.001 / Credentials In Files` | 9,179 | up 513% on the week before |
| `T1059.004 / Command and Scripting Interpreter: Unix Shell` | 5,265 | down 23% on the week before |
| `T1021.004 / Remote Services: SSH` | 1,592 | up 114% on the week before |
| `T1190 / Exploit Public-Facing Application` | 1,582 | down 60% on the week before |
| `T1082 / System Information Discovery` | 545 | down 38% on the week before |
| `T1595.002 / Active Scanning: Vulnerability Scanning` | 197 | up 7% on the week before |
| `T1595.003 / Active Scanning: Wordlist Scanning` | 147 | up 20% on the week before |
| `T1087.001 / Account Discovery: Local Account` | 72 | up 350% on the week before |
| `T1562.001 / Impair Defenses: Disable or Modify Tools` | 11 | up 22% on the week before |
| `T1057 / Process Discovery` | 5 | not in last week's top 15 |
| `T1003.008 / OS Credential Dumping: /etc/passwd and /etc/shadow` | 3 | up 200% on the week before |
| `T1046 / Network Service Discovery` | 3 | about the same as the week before |

In last week's top 15, not in this week's: `T1095 / Non-Application Layer Protocol` (650).


## Where from

| country | events | Vs last week |
|---|---:|---|
| `Vietnam` | 452,833 | down 14% on the week before |
| `France` | 46,958 | down 77% on the week before |
| `Andorra` | 30,063 | up 339% on the week before |
| `Slovenia` | 17,498 | not in last week's top 15 |
| `The Netherlands` | 11,922 | down 12% on the week before |
| `United States` | 9,488 | up 19% on the week before |
| `Japan` | 6,327 | up 125% on the week before |
| `Germany` | 5,066 | up 52% on the week before |
| `United Kingdom` | 4,709 | up 46% on the week before |
| `China` | 4,218 | down 26% on the week before |
| `Ukraine` | 2,986 | not in last week's top 15 |
| `India` | 2,963 | down 14% on the week before |
| `South Korea` | 2,918 | up 20% on the week before |
| `Hong Kong` | 2,204 | not in last week's top 15 |
| `Philippines` | 2,073 | not in last week's top 15 |

In last week's top 15, not in this week's: `Mozambique` (7,039), `Finland` (5,036), `Colombia` (2,830), `Argentina` (2,375).


## Sessions

Shell sessions with at least one command, grouped by protocol. The 47,461 sessions in the summary also count logins that never ran a command, so the two numbers differ on purpose.

| Protocol | Sessions | One command | Mean commands | Vs last week |
|---|---:|---:|---:|---|
| telnet | 14,518 | 614 | 29.0 | down 6% on the week before |
| ssh | 581 | 324 | 20.7 | up 45% on the week before |

Sessions of 3 or more commands, by verdict:

| protocol / classification | sessions |
|---|---:|
| `telnet / unknown` | 7,583 |
| `telnet / bot` | 6,117 |
| `ssh / unknown` | 223 |
| `telnet / likely_human` | 185 |
| `ssh / bot` | 33 |
| `ssh / likely_human` | 1 |


Classification is by rhythm, not content: a script pastes commands at
machine speed with almost no variation, a person pauses to read, mistypes
and uses the line editor. Shorter sessions carry no evidence and are left
out. Verdicts before 8 December 2026 came from an older classifier that
left most scripted sessions `unknown`.

Why the remaining long sessions stayed `unknown`:

| reason | sessions |
|---|---:|
| `timing is irregular` | 1,890 |
| `median gap 0ms is below human typing speed, timing is irregular, 5 unrecognized commands, possibly typing mistakes` | 220 |
| `median gap 367ms is fast, timing is irregular` | 139 |
| `median gap 370ms is fast, timing is irregular` | 136 |
| `median gap 366ms is fast, timing is irregular` | 136 |


### Agent-compatible sessions

Sessions whose rhythm and narration are compatible with an LLM agent
driving the shell, listed for review. Compatible is not a detection:
a person pasting long commands at a deliberate pace earns the same
label, and an agent that does not narrate earns none. There is no
labelled ground truth behind the score, so no precision is claimed.

| Session | Protocol | Score | Commands/requests | Why |
|---|---|---:|---:|---|
| `216.180.246.x` | http | 0.55 | 6 | 2 user agents across 3 connections from one address, 5 distinct paths |
| `130.12.182.x` | http | 0.55 | 11 | 6 user agents across 9 connections from one address, tool and browser, 8 distinct paths |
| `01MAWBBWWW9V4EEAK6PKYV3HBD` | telnet | 0.55 | 4 | 4 long commands, median gap 9000ms is a deliberate pace, no line editing or tab completion |
| `01MAW1TJ127F2G3DJMCCBJK56N` | telnet | 0.55 | 4 | 4 long commands, median gap 9000ms is a deliberate pace, no line editing or tab completion |
| `185.177.72.x` | http | 0.55 | 742 | 2 user agents across 64 connections from one address, tool and browser, 64 distinct paths |
| `01MAVZP6DJRYZEPW4Q1BBCZXD7` | telnet | 0.55 | 4 | 4 long commands, median gap 9000ms is a deliberate pace, no line editing or tab completion |
| `01MAVZNVNK5F84R90B1YMZD4Z2` | telnet | 0.55 | 4 | 4 long commands, median gap 9000ms is a deliberate pace, no line editing or tab completion |
| `01MAVYYW6K41TV32V1R29AKN3K` | telnet | 0.55 | 4 | 4 long commands, median gap 9001ms is a deliberate pace, no line editing or tab completion |
| `01MAVYYPKB5RRY1MDGWQFS14N3` | telnet | 0.55 | 4 | 4 long commands, median gap 9000ms is a deliberate pace, no line editing or tab completion |
| `01MAVW7045ZXDK1WJPRS6002SW` | telnet | 0.55 | 4 | 4 long commands, median gap 8999ms is a deliberate pace, no line editing or tab completion |
| `01MAVVH4EGBQZEGVMYNNQFSTC6` | telnet | 0.55 | 4 | 4 long commands, median gap 9000ms is a deliberate pace, no line editing or tab completion |
| `01MAVVGVE31EV0BW5KDA1Q9Z6R` | telnet | 0.55 | 4 | 4 long commands, median gap 9000ms is a deliberate pace, no line editing or tab completion |
| `01MAVTHMCDFZNYJ778H2PMG2AJ` | telnet | 0.55 | 4 | 4 long commands, median gap 9000ms is a deliberate pace, no line editing or tab completion |
| `01MAVTAPBMTN51RKK3DB7YE67W` | telnet | 0.55 | 4 | 4 long commands, median gap 9000ms is a deliberate pace, no line editing or tab completion |
| `01MAVTAF74B0WKF3DFRX41907D` | telnet | 0.55 | 4 | 4 long commands, median gap 8993ms is a deliberate pace, no line editing or tab completion |
| `01MAVT0JJRY5TES62657624PZS` | telnet | 0.55 | 4 | 4 long commands, median gap 9000ms is a deliberate pace, no line editing or tab completion |
| `01MAVT0EQBQSC41WMB5H1DBAB5` | telnet | 0.55 | 4 | 4 long commands, median gap 9000ms is a deliberate pace, no line editing or tab completion |
| `167.94.146.x` | http | 0.55 | 6 | 2 user agents across 6 connections from one address, 5 distinct paths |
| `216.218.206.x` | http | 0.55 | 4 | 3 user agents across 4 connections from one address, 4 distinct paths |
| `216.180.246.x` | http | 0.55 | 12 | 2 user agents across 4 connections from one address, 10 distinct paths |
| `216.180.246.x` | http | 0.55 | 5 | 2 user agents across 3 connections from one address, 4 distinct paths |
| `66.132.195.x` | http | 0.55 | 5 | 2 user agents across 5 connections from one address, 4 distinct paths |
| `01MASWYQN7A5MZ05JQB98X44AB` | telnet | 0.55 | 4 | 4 long commands, median gap 8984ms is a deliberate pace, no line editing or tab completion |
| `01MASWXSD0NFR4XZA8MMR46FZ8` | telnet | 0.55 | 4 | 4 long commands, median gap 8999ms is a deliberate pace, no line editing or tab completion |
| `01MASWVD5V3MFBEV3AQAFKPE0N` | telnet | 0.55 | 4 | 4 long commands, median gap 9001ms is a deliberate pace, no line editing or tab completion |

The list is capped at 25; there may be more.

## Decoy files taken

Whoever took these credentials will use them somewhere, and that use is
visible from elsewhere. Every value in them is fabricated.

| decoy | hits | Vs last week |
|---|---:|---|
| `login-form` | 1,917 | up 16% on the week before |
| `env` | 348 | up 39% on the week before |
| `favicon` | 211 | up 225% on the week before |
| `aws-credentials` | 110 | up 93% on the week before |
| `robots` | 59 | up 228% on the week before |
| `git-config` | 51 | down 50% on the week before |
| `config-php` | 37 | up 85% on the week before |
| `backup-sql` | 17 | down 26% on the week before |
| `docker-compose` | 11 | up 120% on the week before |
| `server-status` | 5 | down 29% on the week before |
| `tomcat-manager` | 2 | down 60% on the week before |


## Samples captured

| sha256 | size | VirusTotal label |
|---|---:|---|
| `5fba657d19984033...` | 4,351 | unknown to VirusTotal |
| `65473df97b996858...` | 4,483 | unknown to VirusTotal |
| `0e5c4290438eb56b...` | 4,703 | unknown to VirusTotal |
| `8176705fb9388f23...` | 1,821 | trojan.shell/abapplication |
| `5fd7f68fa2fa2d79...` | 1,128 | downloader.mirai/bash |
| `824931b1e384e117...` | 16,320 | unknown to VirusTotal |
| `b2c88b19699e3d22...` | 3,509,741 | miner.aplw/applicunwnt |

Each one is in quarantine as `<sha256>.zip`, encrypted with the
sensor's quarantine password (`capture.zip_password`, see SECURITY.md),
stored read only, and never executed. A hash
VirusTotal does not recognise is the most interesting outcome: nobody
has seen that sample yet.

## Refused by the honeypot's own limits

### Download attempts to blocked ranges

An attacker aiming the honeypot at a private range or at the cloud
metadata service. The address is checked after resolution and before
every connect, so none of these reached anything.

_Nothing recorded this week._


### SSH channel requests refused

Port forwarding and subsystem requests. Someone wanted a proxy or a file
transfer, not a shell.

| request type | attempts |
|---|---:|
| `direct-tcpip` | 1,584 |
| `subsystem` | 8 |


---

Generated by `tools/weekly_report.py`. Every figure comes from events this
sensor recorded itself.
