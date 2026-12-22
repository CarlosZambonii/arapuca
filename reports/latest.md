# Arapuca weekly report, 2026-W51

_Generated 2026-12-21 16:05 UTC from the sensor's own telemetry, sensor `arapuca-sa-saopaulo-1`._

## Summary

- **826,030 events** (up 114% on the week before) from **2,257 distinct addresses** (down 6% on the week before) across **46,505 sessions** (up 7% on the week before).
- **25 new samples** captured and quarantined (the 25 most recent are listed below; the cap means the count is not comparable with last week).
- **1 download attempts refused** by the address policy (new this week).

## Authentication attempts

66,952 authentication attempts in total (down 14% on the week before).

| service | attempts |
|---|---:|
| `ssh` | 48,711 |
| `telnet` | 18,087 |
| `http` | 154 |


## MITRE ATT&CK

| technique | events | Vs last week |
|---|---:|---|
| `T1110 / Brute Force` | 66,952 | down 14% on the week before |
| `T1070.004 / File Deletion` | 19,845 | up 117% on the week before |
| `T1105 / Ingress Tool Transfer` | 15,011 | up 228% on the week before |
| `T1059.004 / Command and Scripting Interpreter: Unix Shell` | 6,826 | up 50% on the week before |
| `T1190 / Exploit Public-Facing Application` | 3,942 | up 358% on the week before |
| `T1552.001 / Credentials In Files` | 1,498 | up 19% on the week before |
| `T1082 / System Information Discovery` | 874 | up 10% on the week before |
| `T1021.004 / Remote Services: SSH` | 745 | up 77% on the week before |
| `T1095 / Non-Application Layer Protocol` | 650 | new this week |
| `T1595.002 / Active Scanning: Vulnerability Scanning` | 184 | up 86% on the week before |
| `T1595.003 / Active Scanning: Wordlist Scanning` | 122 | up 213% on the week before |
| `T1087.001 / Account Discovery: Local Account` | 16 | down 20% on the week before |
| `T1562.001 / Impair Defenses: Disable or Modify Tools` | 9 | down 10% on the week before |
| `T1046 / Network Service Discovery` | 3 | up 200% on the week before |
| `T1003.008 / OS Credential Dumping: /etc/passwd and /etc/shadow` | 1 | new this week |


## Where from

| country | events | Vs last week |
|---|---:|---|
| `Vietnam` | 527,523 | up 147% on the week before |
| `France` | 207,677 | up 154% on the week before |
| `The Netherlands` | 13,521 | down 65% on the week before |
| `United States` | 7,976 | up 38% on the week before |
| `Mozambique` | 7,039 | not in last week's top 15 |
| `Andorra` | 6,845 | down 10% on the week before |
| `China` | 5,729 | up 157% on the week before |
| `Finland` | 5,036 | not in last week's top 15 |
| `India` | 3,456 | up 24% on the week before |
| `Germany` | 3,334 | up 117% on the week before |
| `United Kingdom` | 3,229 | up 5% on the week before |
| `Colombia` | 2,830 | not in last week's top 15 |
| `Japan` | 2,812 | not in last week's top 15 |
| `South Korea` | 2,426 | down 52% on the week before |
| `Argentina` | 2,375 | not in last week's top 15 |

In last week's top 15, not in this week's: `Hong Kong` (2,330), `Brazil` (2,094), `Indonesia` (1,962), `Singapore` (1,454), `Slovenia` (1,424).


## Sessions

Shell sessions with at least one command, grouped by protocol. The 46,505 sessions in the summary also count logins that never ran a command, so the two numbers differ on purpose.

| Protocol | Sessions | One command | Mean commands | Vs last week |
|---|---:|---:|---:|---|
| telnet | 15,377 | 690 | 41.2 | up 206% on the week before |
| ssh | 400 | 261 | 16.5 | down 51% on the week before |

Sessions of 3 or more commands, by verdict:

| protocol / classification | sessions |
|---|---:|
| `telnet / unknown` | 9,266 |
| `telnet / bot` | 4,854 |
| `telnet / likely_human` | 517 |
| `ssh / unknown` | 121 |
| `ssh / bot` | 16 |
| `ssh / likely_human` | 2 |


Classification is by rhythm, not content: a script pastes commands at
machine speed with almost no variation, a person pauses to read, mistypes
and uses the line editor. Shorter sessions carry no evidence and are left
out. Verdicts before 8 December 2026 came from an older classifier that
left most scripted sessions `unknown`.

Why the remaining long sessions stayed `unknown`:

| reason | sessions |
|---|---:|
| `timing is irregular` | 1,417 |
| `median gap 347ms is fast, timing is irregular` | 658 |
| `median gap 348ms is fast, timing is irregular` | 645 |
| `median gap 349ms is fast, timing is irregular` | 456 |
| `median gap 0ms is below human typing speed, timing is irregular, 5 unrecognized commands, possibly typing mistakes` | 351 |


### Agent-compatible sessions

Sessions whose rhythm and narration are compatible with an LLM agent
driving the shell, listed for review. Compatible is not a detection:
a person pasting long commands at a deliberate pace earns the same
label, and an agent that does not narrate earns none. There is no
labelled ground truth behind the score, so no precision is claimed.

| Session | Protocol | Score | Commands/requests | Why |
|---|---|---:|---:|---|
| `66.132.159.x` | http | 0.55 | 5 | 2 user agents across 5 connections from one address, 5 distinct paths |
| `66.132.172.x` | http | 0.55 | 5 | 2 user agents across 5 connections from one address, 5 distinct paths |
| `48.214.149.x` | http | 0.75 | 26 | 10 user agents across 26 connections from one address, 26 distinct paths, median gap 1606ms is a deliberate pace |
| `62.210.142.x` | http | 0.55 | 7 | 2 user agents across 3 connections from one address, 5 distinct paths |
| `216.218.206.x` | http | 0.55 | 4 | 3 user agents across 4 connections from one address, 4 distinct paths |
| `101.200.187.x` | http | 0.55 | 5 | 2 user agents across 5 connections from one address, median gap 5384ms is a deliberate pace |

## Decoy files taken

Whoever took these credentials will use them somewhere, and that use is
visible from elsewhere. Every value in them is fabricated.

| decoy | hits | Vs last week |
|---|---:|---|
| `login-form` | 1,650 | up 6% on the week before |
| `env` | 251 | up 41% on the week before |
| `git-config` | 103 | up 151% on the week before |
| `favicon` | 65 | new this week |
| `aws-credentials` | 57 | up 338% on the week before |
| `backup-sql` | 23 | up 188% on the week before |
| `config-php` | 20 | up 43% on the week before |
| `robots` | 18 | new this week |
| `server-status` | 7 | up 600% on the week before |
| `docker-compose` | 5 | down 55% on the week before |
| `tomcat-manager` | 5 | up 400% on the week before |


## Samples captured

| sha256 | size | VirusTotal label |
|---|---:|---|
| `808fb17434c20ab0...` | 20,207 | unknown to VirusTotal |
| `579d956d0297d67a...` | 1,662 | downloader.shell |
| `a04ac6d98ad98931...` | 80,280 | trojan.mirai/hajime |
| `f65ff7f9a35cd054...` | 5,111,960 | unknown to VirusTotal |
| `d4796c795317b8a2...` | 2,009,328 | unknown to VirusTotal |
| `60bc51c6065c4f6a...` | 2,008,172 | unknown to VirusTotal |
| `bbadb2e60e65fb8c...` | 2,083,256 | unknown to VirusTotal |
| `0866ae7911a9e1ad...` | 2,082,798 | unknown to VirusTotal |
| `014660561cda840a...` | 5,111,960 | unknown to VirusTotal |
| `3f367260974eabd4...` | 2,082,831 | unknown to VirusTotal |
| `db98833844347ab8...` | 5,111,960 | unknown to VirusTotal |
| `1c4b42fac8678602...` | 5,111,960 | unknown to VirusTotal |
| `8cbd6592e9237698...` | 2,082,391 | unknown to VirusTotal |
| `32f9d0f5ae28afc9...` | 3,509 | trojan.iotbotnetdropper |
| `b57ef38b09ea0f36...` | 5,111,960 | unknown to VirusTotal |
| `0de97e4de3018e90...` | 2,082,494 | unknown to VirusTotal |
| `2d4aaede9898285b...` | 5,046,424 | unknown to VirusTotal |
| `496fdaad3990741d...` | 2,056,533 | unknown to VirusTotal |
| `f90f6724844eea81...` | 5,046,424 | unknown to VirusTotal |
| `751a609cb0e6e919...` | 2,056,264 | unknown to VirusTotal |
| `e8ceced0ca28d68f...` | 169,592 | trojan.mirai/flooder |
| `e3005d8c7cadcb55...` | 2,055,122 | unknown to VirusTotal |
| `7da33e0923778f3b...` | 5,046,424 | unknown to VirusTotal |
| `633523e8272f7922...` | 2,055,112 | unknown to VirusTotal |
| `aa90b47a33f75cb4...` | 2,722 | unknown to VirusTotal |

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

| range | attempts |
|---|---:|
| `carrier_grade_nat` | 1 |


### SSH channel requests refused

Port forwarding and subsystem requests. Someone wanted a proxy or a file
transfer, not a shell.

| request type | attempts |
|---|---:|
| `direct-tcpip` | 717 |
| `channel-open` | 24 |
| `subsystem` | 4 |


---

Generated by `tools/weekly_report.py`. Every figure comes from events this
sensor recorded itself.
