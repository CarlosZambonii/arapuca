# Indicators of compromise

Generated daily by `.github/workflows/iocs.yml` from this sensor's own
telemetry over the preceding 24 hours. Nothing here comes from a third party feed.

| File | Contents |
|------|----------|
| `latest-ips.csv` | source addresses seen attacking, most active first |
| `latest-hashes.csv` | sha256 of samples captured, newest first |
| `ips-YYYY-MM-DD.{csv,json}` | that day's snapshot |
| `hashes-YYYY-MM-DD.{csv,json}` | that day's snapshot |

## What an entry means

An address is here because it tried to log in, ran a command, fetched a
sample, asked SSH for a proxy channel, or took a decoy file over HTTP.
Merely connecting, or fetching the fake web page without taking a decoy,
is not listed:
the sensor has a public showcase page that invites visitors to try it, and
a visit is not an attack. The operator's own addresses are excluded by
configuration (`ARAPUCA_EXCLUDED_SOURCES`) when the feed is generated.
There is no confidence score, because there is nothing to be unsure about:
an address here did the thing, and the timestamps say when.

That said, read them with the obvious caveats:

* **Addresses are reused.** A compromised home router today is somebody's
  home internet tomorrow. These are observations with timestamps, not a
  permanent blocklist, and `last_seen` is there for exactly that reason.
* **Shared addresses exist.** Carrier grade NAT and cloud egress mean one
  address can cover thousands of unrelated users.
* **Blocking on this alone is a bad idea.** It is evidence to correlate with
  what you see in your own logs, not a drop list to paste into a firewall.

## Sample hashes

A hash is here because the sample was fetched from a URL an attacker typed
into the fake shell, and the file is held in quarantine on the sensor. Where
a VirusTotal verdict is present it is a lookup by hash: no sample is ever
uploaded anywhere.

`vt_status` says what the counts mean. `ok` is a verdict; `not_found` means
VirusTotal has never seen that hash, which is the most interesting case in
the file; `pending`, `disabled`, `rate_limited` and `error` mean no verdict
was obtained, and the counts and label are empty rather than borrowed from
an older lookup. `vt_checked_at` dates the lookup the status came from:
verdicts are carried forward for up to 90 days, so an `ok` beside today's
sample can be a verdict from weeks ago, and detection counts move. A sample captured again does not
spend a second lookup: the feed carries the last real verdict forward
instead of publishing the recapture's empty one. Publishing `vt_status` at
all is a deliberate trade-off: whoever sent a unique sample can confirm it
was captured and whether VirusTotal already knew it. The feed's readers
need the same distinction to tell "never seen" from "nobody asked", and the
capture itself is already visible in the hash list, so the status stays.
The two counts are integers. Before 8 December 2026 the JSON feed wrote
them as floats, `23.0`.

`latest-ips.csv` and `latest-hashes.csv` are full copies of the day's files,
not links, so a raw URL to them works without following anything. Each
JSON file names the sensor it came from, in its `sensor` key, since 8
December 2026.

## Known gaps

The feed is a daily snapshot, and a day the export did not run, or ran on a
broken query, is not filled in afterwards. These days are known:

| Day | What happened |
|-----|---------------|
| 2026-12-01 | No file. The export did not run that day. |
| 2026-12-07 | Partial: 173 addresses against about 470 on the days around it. The export filtered on the new sensor name while most of that day's events still carried the old one. Fixed in `4526f65`. |

Since 8 December 2026 the exporter refuses to write a day with no source
address, so a failed query fails the job instead of publishing an empty feed.
No sample hashes on a given day is normal: captures are rare.

## Using them

```bash
# Addresses active in the last day
cut -d, -f1 iocs/latest-ips.csv | tail -n +2

# Cross reference against your own logs. The addresses are masked to
# their /24 (1.2.3.x), so the pattern is the prefix, not the literal
# masked form, which never appears in a log.
cut -d, -f1 iocs/latest-ips.csv | tail -n +2 | sed 's/\.x$//' | \
  while read -r prefix; do grep -F "$prefix." /var/log/auth.log; done
```
