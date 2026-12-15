# Arapuca weekly report, 2026-W50

_Generated 2026-12-15 02:34 UTC from the sensor's own telemetry, sensor `arapuca-sa-saopaulo-1`._

## Summary

- **385,882 events** (up 208% on the week before) from **2,392 distinct addresses** (down 8% on the week before) across **43,488 sessions** (up 47% on the week before).
- **15 new samples** captured and quarantined (up 400% on the week before).
- **0 download attempts refused** by the address policy (no comparable week).

## Authentication attempts

77,645 authentication attempts in total (up 52% on the week before).

| service | attempts |
|---|---:|
| `ssh` | 71,311 |
| `telnet` | 6,214 |
| `http` | 120 |


## MITRE ATT&CK

| technique | events | Vs last week |
|---|---:|---|
| `T1110 / Brute Force` | 77,645 | up 52% on the week before |
| `T1070.004 / File Deletion` | 9,125 | first week with data |
| `T1105 / Ingress Tool Transfer` | 4,571 | up 3031% on the week before |
| `T1059.004 / Command and Scripting Interpreter: Unix Shell` | 4,549 | up 55% on the week before |
| `T1552.001 / Credentials In Files` | 1,262 | up 64% on the week before |
| `T1190 / Exploit Public-Facing Application` | 865 | first week with data |
| `T1082 / System Information Discovery` | 798 | up 51% on the week before |
| `T1021.004 / Remote Services: SSH` | 422 | down 23% on the week before |
| `T1595.002 / Active Scanning: Vulnerability Scanning` | 99 | first week with data |
| `T1595.003 / Active Scanning: Wordlist Scanning` | 39 | first week with data |
| `T1087.001 / Account Discovery: Local Account` | 20 | up 900% on the week before |
| `T1562.001 / Impair Defenses: Disable or Modify Tools` | 10 | first week with data |
| `T1046 / Network Service Discovery` | 1 | first week with data |

Not seen this week, seen last week: `T1003.008 / OS Credential Dumping: /etc/passwd and /etc/shadow` (1).


## Where from

| country | events | Vs last week |
|---|---:|---|
| `Vietnam` | 213,659 | up 11790% on the week before |
| `France` | 81,790 | up 153% on the week before |
| `The Netherlands` | 38,326 | about the same as the week before |
| `Andorra` | 7,597 | down 28% on the week before |
| `United States` | 5,786 | down 24% on the week before |
| `South Korea` | 5,023 | up 209% on the week before |
| `United Kingdom` | 3,068 | up 9% on the week before |
| `India` | 2,796 | up 38% on the week before |
| `Hong Kong` | 2,330 | up 16% on the week before |
| `China` | 2,232 | down 14% on the week before |
| `Brazil` | 2,118 | down 51% on the week before |
| `Indonesia` | 1,962 | up 40% on the week before |
| `Germany` | 1,538 | down 8% on the week before |
| `Singapore` | 1,454 | down 54% on the week before |
| `Slovenia` | 1,424 | not in last week's top 15 |

In last week's top 15, not in this week's: `Russia` (1,618).


## Sessions

Shell sessions with at least one command, grouped by protocol. The 43,488 sessions in the summary also count logins that never ran a command, so the two numbers differ on purpose.

| Protocol | Sessions | One command | Mean commands | Vs last week |
|---|---:|---:|---:|---|
| telnet | 5,025 | 271 | 39.6 | up 2270% on the week before |
| ssh | 821 | 599 | 12.9 | up 12% on the week before |

Sessions of 3 or more commands, by verdict:

| protocol / classification | sessions |
|---|---:|
| `telnet / unknown` | 3,258 |
| `telnet / bot` | 1,404 |
| `ssh / unknown` | 194 |
| `telnet / likely_human` | 78 |
| `ssh / bot` | 27 |
| `ssh / likely_human` | 1 |


Classification is by rhythm, not content: a script pastes commands at
machine speed with almost no variation, a person pauses to read, mistypes
and uses the line editor. Shorter sessions carry no evidence and are left
out. Verdicts before 8 December 2026 came from an older classifier that
left most scripted sessions `unknown`.

Why the remaining long sessions stayed `unknown`:

| reason | sessions |
|---|---:|
| `timing is irregular` | 335 |
| `median gap 347ms is fast, timing is irregular` | 300 |
| `median gap 348ms is fast, timing is irregular` | 267 |
| `median gap 337ms is fast, timing is irregular` | 231 |
| `median gap 336ms is fast, timing is irregular` | 219 |


## Decoy files taken

Whoever took these credentials will use them somewhere, and that use is
visible from elsewhere. Every value in them is fabricated.

| decoy | hits | Vs last week |
|---|---:|---|
| `login-form` | 1,557 | up 8% on the week before |
| `env` | 182 | about the same as the week before |
| `git-config` | 41 | up 46% on the week before |
| `config-php` | 14 | up 56% on the week before |
| `aws-credentials` | 13 | up 333% on the week before |
| `docker-compose` | 11 | up 120% on the week before |
| `backup-sql` | 8 | up 167% on the week before |
| `server-status` | 1 | about the same as the week before |
| `tomcat-manager` | 1 | first week with data |


## Samples captured

| sha256 | size | VirusTotal label |
|---|---:|---|
| `a505de0af54408dc...` | 3,716,336 | trojan.malpack/usblie26 |
| `7b6d8b9b5275a5a8...` | 657,304 | unknown to VirusTotal |
| `cef2362df38c68f2...` | 155,596 | unknown to VirusTotal |
| `d08aaabc2c1aebbc...` | 75,560 | unknown to VirusTotal |
| `707773343261488c...` | 65,129 | trojan.perl/shellbot |
| `d2b1ef99760e74cf...` | 5,014 | unknown to VirusTotal |
| `89041808317d8667...` | 4,178 | trojan.shell/iotbotnetdropper |
| `4cd524b8a5f10704...` | 2,826 | downloader.bash/miraia |
| `6d6d0ae6eebc42e1...` | 1,479 | downloader.shell/maloader |
| `d77ae108bc33108e...` | 1,461 | unknown to VirusTotal |
| `0f20f5e7fb18c41c...` | 1,236 | trojan.mirai |
| `d55ca48e1b0d6192...` | 762 | unknown to VirusTotal |
| `5719bf7113fb6d32...` | 521 | trojan.medusa/shell |
| `f533f666179c215d...` | 432 | trojan.gen2/mirai |
| `a5c68f39fccbf692...` | 17 | unknown to VirusTotal |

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
| `direct-tcpip` | 383 |
| `channel-open` | 32 |
| `subsystem` | 7 |


---

Generated by `tools/weekly_report.py`. Every figure comes from events this
sensor recorded itself.
