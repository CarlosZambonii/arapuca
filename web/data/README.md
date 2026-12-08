# Page data

| File | Where it comes from |
|------|---------------------|
| `live.json` | Regenerated hourly by `.github/workflows/live-map.yml`, which runs `tools/live_export.py` against New Relic. Do not edit by hand: the next run overwrites it. |
| `shell.json` | The fake filesystem the page's terminal walks. Written by `tools/shell_export.py` from `config/filesystem.yaml`, the file the daemon loads, and checked by a test that regenerates it. |
| `host.json` | Not in the repository. The Pages deploy writes it beside the page from the `ARAPUCA_PUBLIC_HOST` variable, so the sensor's address is never committed. |
| `world-110m.json` | `world-atlas@2.0.2/countries-110m.json`, committed verbatim. |

The world geometry is bundled rather than fetched from a CDN at runtime. It is
the centrepiece of the page, and a map that silently fails to draw because a
third party had a bad minute is worse than 108 KB in the repository. It also
keeps the page working with a strict `connect-src 'self'`.

To refresh it:

```bash
curl -sfL -o web/data/world-110m.json \
  https://cdn.jsdelivr.net/npm/world-atlas@2.0.2/countries-110m.json
```

Country shapes are keyed on the ISO 3166-1 numeric code. The honeypot records
the alpha-2 code, and `tools/live_export.py` converts between them with a table
generated once from the `iso-codes` package.

## Reading older snapshots

`live.json` is rewritten in place, so its history is in git. Two things to know
when reading an old one:

* **Sessions before 7 December 2026 are inflated.** Until `e4d6ef8` the
  sessions total counted every distinct `session_id`, and the HTTP service gives
  each request its own id. The last snapshot before the change, `e122c0c`,
  says 213,897 sessions; most of them are single HTTP requests. From that
  commit on only SSH and Telnet sessions are counted.
* **`c502561` is empty.** On 7 December 2026 the export filtered on the new
  sensor name before the sensor itself reported it, New Relic returned
  nothing, and an all zero snapshot was published. `live_export.py` now
  refuses to write zero events or a partial snapshot, and the workflow has a
  second floor of its own.
