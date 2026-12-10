# Weekly reports

Generated every Monday by `.github/workflows/report.yml` from this sensor's
own telemetry. `latest.md` is always the most recent one.

Each report answers what changed, rather than repeating what the live
dashboards already show: which credentials are being sprayed this week, what
attackers did once they were inside, which ATT&CK techniques appeared, what
was captured, and what the honeypot refused to do.

The workflow runs on Mondays at 06:41 UTC (`.github/workflows/report.yml`),
so a report dated `YYYY-Www` covers the week that ended the morning it was
generated; the "Generated ..." line is the time the job ran, not the week it
covers.

## Known faults in the committed reports

* `2026-W49.md` was overwritten on 8 December by commit `bf23cd5`, whose
  message says W50: the workflow labelled the commit with the current week,
  the tool wrote the completed one. The original W49 report, for 23 to 29
  November, exists only in git history, at `79a4c66`. The workflow now
  names the commit after the file it wrote.
* `2026-W46.md` to `2026-W48.md` predate the fix that made a report cover
  the completed calendar week. Each was labelled with the ISO week it ran
  in, a Monday, but covers the seven days before that run, `SINCE 7 days
  ago`: so `2026-W46.md`, run on 9 November, is mostly week 45. Their names
  are kept, since links to them exist.
* None of the reports before 8 December names its sensor. All of them are
  from `arapuca-sa-saopaulo-1`.
* `2026-W49.md` and `latest.md` print the quarantine archive password. It is
  a public convention value, documented as such in `SECURITY.md`, not a
  secret; the template no longer prints it.

Where a number is zero the report says so plainly. A quiet week on a public
address almost always means the sensor broke, not that the internet got
polite.
