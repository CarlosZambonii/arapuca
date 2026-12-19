#!/usr/bin/env python3
"""Export indicators of compromise from the honeypot's own telemetry.

Writes two pairs of files under iocs/:

    iocs/ips-<date>.csv / .json      source addresses seen attacking, last octet masked
    iocs/hashes-<date>.csv / .json   sha256 of samples captured

plus iocs/latest-ips.csv and iocs/latest-hashes.csv, which are stable paths
something else can fetch without knowing today's date.

Everything published here was observed by this sensor. An address appears
because it tried to log in, ran a command, fetched a sample, asked SSH
for a proxy channel, or took a decoy file over HTTP: merely connecting,
or fetching the fake web page the showcase invites visitors to try, is
not an indicator and is not published. The operator's own
addresses can be kept out entirely with ARAPUCA_EXCLUDED_SOURCES (see
nerdgraph.exclusion_clause). There is no confidence score: an address here
did the thing, and the timestamps say when.
"""

from __future__ import annotations

import argparse
import csv
import json
import os
import pathlib
import sys
from concurrent.futures import ThreadPoolExecutor
from datetime import UTC, datetime
from typing import Any

sys.path.insert(0, str(pathlib.Path(__file__).parent))
from live_export import ATTACK_CLAUSE, mask
from nerdgraph import DEFAULT_SENSOR, ApiSettings, run_nrql, settings_from_environment

IPS_QUERY = f"""
SELECT count(*) AS events,
       filter(uniqueCount(session_id), WHERE service IN ('ssh', 'telnet')) AS sessions,
       earliest(timestamp) AS first_seen,
       latest(timestamp) AS last_seen,
       latest(geo.country_iso) AS country,
       latest(geo.as_org) AS network
FROM Log
WHERE logtype = 'arapuca' AND {ATTACK_CLAUSE}
  AND src_ip IS NOT NULL AND src_ip != ''{{part}}
FACET src_ip
LIMIT MAX
SINCE {{window}}
"""

HASHES_QUERY = """
SELECT count(*) AS captures,
       latest(size_bytes) AS size_bytes,
       latest(md5) AS md5,
       earliest(timestamp) AS first_seen
FROM Log
WHERE logtype = 'arapuca' AND event_type = 'capture.download'
      AND quarantined IS TRUE AND sha256 IS NOT NULL
FACET sha256
LIMIT MAX
SINCE {window}
"""

IPS_TOTAL_QUERY = f"""
SELECT uniqueCount(src_ip) AS total
FROM Log
WHERE logtype = 'arapuca' AND {ATTACK_CLAUSE}
  AND src_ip IS NOT NULL AND src_ip != ''
SINCE {{window}}
"""

# The verdict join, over a wider window than the samples and without the
# duplicate rows. A recapture emits a vt_lookup with status 'duplicate'
# and 0/0 counts; latest() per field let that row win the counts while an
# older 'ok' row supplied the label, publishing "duplicate, 0/0,
# trojan.mirai". Excluding duplicate rows keeps the last real verdict, and
# the 90 day window keeps it when the lookup predates the sample window:
# a verdict is cumulative, not a property of the day.
VT_QUERY = """
SELECT latest(vt_detections) AS detections,
       latest(vt_total_engines) AS engines,
       latest(vt_popular_label) AS label,
       latest(vt_status) AS status,
       latest(timestamp) AS checked_at
FROM Log
WHERE logtype = 'arapuca' AND event_type = 'capture.vt_lookup'
  AND vt_status != 'duplicate'
FACET sha256
LIMIT MAX
SINCE 90 days ago
"""


# NRQL returns at most this many facets, and says nothing when it cuts.
MAX_FACETS = 5000
# Every address starts with one of these: a decimal digit for IPv4, a hex
# digit or ':' for IPv6. NRQL's LIKE ignores case, so 'a%' already returns
# an address recorded as 2A01:... as well as 2a01:...; asking for 'A%' too
# would return it twice and double its figures. One case keeps the parts
# disjoint, so the per address figures of a split query are exactly those
# of the whole one.
ADDRESS_FIRST_CHARACTERS = "0123456789abcdef:"


class FeedTruncated(RuntimeError):
    """A query returned as many rows as NRQL allows, so some are missing."""


def _address_rows(window: str, api: ApiSettings) -> list[dict[str, Any]]:
    """Every per address row in the window, however many there are."""
    rows = run_nrql(IPS_QUERY.format(window=window, part=""), **api)
    if len(rows) < MAX_FACETS:
        return rows
    out: list[dict[str, Any]] = []
    for first in ADDRESS_FIRST_CHARACTERS:
        part = run_nrql(IPS_QUERY.format(window=window, part=f" AND src_ip LIKE '{first}%'"), **api)
        if len(part) >= MAX_FACETS:
            raise FeedTruncated(f"addresses starting with {first!r} alone reach {MAX_FACETS}")
        out.extend(part)
    # Disjoint by construction; a row seen twice anyway (a facet NRQL
    # matched under two patterns) is counted once, never added up.
    unique: dict[str, dict[str, Any]] = {}
    for row in out:
        unique.setdefault(facet_of(row), row)
    return list(unique.values())


def _count(value: Any) -> int | None:
    """An integer count, or None when the value is missing or not a number."""
    if value is None:
        return None
    try:
        return int(float(value))
    except (TypeError, ValueError):
        return None


def facet_of(row: dict[str, Any]) -> str:
    """NerdGraph returns the facet value under 'facet'."""
    value = row.get("facet")
    if isinstance(value, list):
        return str(value[0]) if value else ""
    return str(value) if value is not None else ""


def as_timestamp(value: Any) -> str:
    """Milliseconds since the epoch to an ISO 8601 string, whole seconds.

    The millis carry microseconds from the event clock; the rest of the
    feed is second precision, and a reader comparing strings should not
    have to parse fractions to see two times are the same second.
    """
    if not value:
        return ""
    try:
        return (
            datetime.fromtimestamp(float(value) / 1000.0, tz=UTC)
            .replace(microsecond=0)
            .isoformat()
            .replace("+00:00", "Z")
        )
    except (TypeError, ValueError, OSError):
        return ""


def _csv_safe(value: Any) -> Any:
    """A cell a spreadsheet must not read as a formula.

    The network and label fields come from GeoIP and VirusTotal, not
    from this sensor: a value starting with =, +, - or @ executes as a
    formula when a reader opens the feed in a spreadsheet. The leading
    apostrophe is the standard neutraliser and reads as text."""
    if isinstance(value, str) and value[:1] in ("=", "+", "-", "@", "\t", "\r"):
        return "'" + value
    return value


def write_csv(path: pathlib.Path, rows: list[dict[str, Any]], columns: list[str]) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    # Written beside the target and renamed over it: a crash or a full
    # disk mid-write used to leave a truncated feed that the workflow
    # then committed as the day's indicators.
    staged = path.with_name(path.name + ".tmp")
    with staged.open("w", newline="", encoding="utf-8") as handle:
        writer = csv.DictWriter(
            handle, fieldnames=columns, extrasaction="ignore", lineterminator="\n"
        )
        writer.writeheader()
        for row in rows:
            writer.writerow({key: _csv_safe(value) for key, value in row.items()})
        handle.flush()
        os.fsync(handle.fileno())
    os.replace(staged, path)


def write_json(path: pathlib.Path, payload: dict[str, Any]) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    staged = path.with_name(path.name + ".tmp")
    staged.write_text(json.dumps(payload, indent=2, sort_keys=True) + "\n", encoding="utf-8")
    os.replace(staged, path)


def collect_ips(window: str, api: ApiSettings) -> list[dict[str, Any]]:
    return collect_ips_with_count(window, api)[0]


def collect_ips_with_count(window: str, api: ApiSettings) -> tuple[list[dict[str, Any]], int]:
    """Indicators keyed by masked address.

    The feed publishes the last octet masked, the same as the public page, so
    the full address of a visitor is never committed. Addresses that share a
    masked prefix are merged into one row: their events and sessions add up,
    the window runs from the earliest to the latest, and the country and
    network come from the busiest address in the group.
    """
    rows = _address_rows(window, api)
    groups: dict[str, dict[str, Any]] = {}
    busiest: dict[str, int] = {}
    for row in rows:
        address = facet_of(row)
        if not address:
            continue
        prefix = mask(address)
        if not prefix:
            continue
        events = int(row.get("events") or 0)
        first_seen = as_timestamp(row.get("first_seen"))
        last_seen = as_timestamp(row.get("last_seen"))
        group = groups.setdefault(
            prefix,
            {
                "ip": prefix,
                "events": 0,
                "sessions": 0,
                "first_seen": first_seen,
                "last_seen": last_seen,
                "country": "",
                "network": "",
            },
        )
        group["events"] += events
        group["sessions"] += int(row.get("sessions") or 0)
        if first_seen and (not group["first_seen"] or first_seen < group["first_seen"]):
            group["first_seen"] = first_seen
        if last_seen > group["last_seen"]:
            group["last_seen"] = last_seen
        if events > busiest.get(prefix, -1):
            busiest[prefix] = events
            group["country"] = row.get("country") or ""
            group["network"] = row.get("network") or ""
    out = list(groups.values())
    out.sort(key=lambda item: item["events"], reverse=True)
    # The distinct addresses behind the masked rows, so main can check
    # the feed against the total query instead of publishing both
    # numbers side by side when they disagree.
    return out, len({facet_of(row) for row in rows if facet_of(row)})


def count_ips(window: str, api: ApiSettings) -> int:
    """Distinct source addresses in the window.

    The facet query is LIMIT MAX and says nothing when it cuts, and the
    feed groups addresses by masked prefix, so the row count alone does not
    say how many addresses the feed stands for. The total does: a reader
    comparing it with the rows knows whether the list is whole.
    """
    rows = run_nrql(IPS_TOTAL_QUERY.format(window=window), **api)
    return int((rows or [{}])[0].get("total") or 0)


def collect_hashes(window: str, api: ApiSettings) -> list[dict[str, Any]]:
    # The two queries are independent, so they run together; the samples
    # without their verdicts are still samples, but the join is the point.
    with ThreadPoolExecutor(max_workers=2) as pool:
        samples_future = pool.submit(run_nrql, HASHES_QUERY.format(window=window), **api)
        verdicts_future = pool.submit(run_nrql, VT_QUERY, **api)
        samples = samples_future.result()
        verdict_rows = verdicts_future.result()
        if len(samples) >= MAX_FACETS:
            raise FeedTruncated("the hash query reached the NRQL row cap")
        if len(verdict_rows) >= MAX_FACETS:
            # A cut verdict join publishes samples with no verdict that
            # look unlooked-up; refuse like a cut address feed.
            raise FeedTruncated("the verdict query reached the NRQL row cap")
        verdicts = {facet_of(row): row for row in verdict_rows}

    out: list[dict[str, Any]] = []
    for row in samples:
        sha256 = facet_of(row)
        if not sha256:
            continue
        verdict = verdicts.get(sha256, {})
        # latest() is per field: the newest row can be an error while
        # the counts still come from an older ok row, publishing a
        # verdict the status contradicts. Only an ok status carries
        # counts and a label; anything else says so and carries none.
        # checked_at dates the verdict, which the 90 day window can
        # make far older than the sample beside it.
        ok = verdict.get("status") == "ok"
        out.append(
            {
                "sha256": sha256,
                "md5": row.get("md5") or "",
                "size_bytes": int(row.get("size_bytes") or 0),
                "captures": int(row.get("captures") or 0),
                "first_seen": as_timestamp(row.get("first_seen")),
                # NRQL returns latest() of a number as a float, which the
                # feed published as 23.0. Counts are integers.
                "vt_detections": _count(verdict.get("detections")) if ok else None,
                "vt_total_engines": _count(verdict.get("engines")) if ok else None,
                "vt_label": (verdict.get("label") or "") if ok else "",
                "vt_checked_at": as_timestamp(verdict.get("checked_at")),
                # Why the counts are what they are. Without it a null
                # detection count cannot tell "VirusTotal has never seen
                # this hash" from "nobody asked", and a reader of the feed
                # would take both for a clean sample.
                "vt_status": verdict.get("status") or "",
            }
        )
    out.sort(key=lambda item: item["first_seen"], reverse=True)
    return out


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument(
        "--window",
        default="1 day ago",
        choices=("1 day ago", "7 days ago"),
        help="NRQL SINCE window",
    )
    parser.add_argument("--output", default="iocs", help="directory to write into")
    parser.add_argument(
        "--allow-empty",
        action="store_true",
        help="Write the feed even with no source address. The default refuses.",
    )
    parser.add_argument(
        "--sensor",
        default=os.environ.get("ARAPUCA_SENSOR_NAME") or DEFAULT_SENSOR,
        help="Name of the sensor to query",
    )
    arguments = parser.parse_args()

    api = settings_from_environment()
    api["sensor"] = arguments.sensor

    # The three queries are independent, so they run together. A cut address
    # query still refuses the feed before anything is written, exactly as
    # it did when the queries ran one after another.
    with ThreadPoolExecutor(max_workers=3) as pool:
        ips_future = pool.submit(collect_ips_with_count, arguments.window, api)
        hashes_future = pool.submit(collect_hashes, arguments.window, api)
        total_future = pool.submit(count_ips, arguments.window, api)
        try:
            ips, raw_addresses = ips_future.result()
            hashes = hashes_future.result()
        except FeedTruncated as error:
            print(
                f"refusing to publish a cut feed: {error}; {arguments.output}/ was left as it was",
                file=sys.stderr,
            )
            return 2
        total_addresses = total_future.result()
    # The total beside the feed must stand for the addresses in it. A
    # split that lost a spelling (uppercase IPv6) published a total
    # larger than the feed with nothing comparing them. uniqueCount is
    # approximate at scale and the queries run seconds apart, so the
    # check allows slack; a feed missing a whole spelling does not fit
    # in it.
    if total_addresses > raw_addresses + max(5, raw_addresses // 50):
        print(
            f"refusing to publish: the total counts {total_addresses} addresses "
            f"but the feed holds {raw_addresses}; {arguments.output}/ was left as it was",
            file=sys.stderr,
        )
        return 2

    # A public sensor that saw no address at all in a day did not have a quiet
    # day: the query failed, the shipper stopped or the sensor name is wrong.
    # Writing the files anyway publishes a header only feed as that day's
    # indicators, and replaces latest-*.csv with it. No hashes on its own is
    # normal, since samples are rare, so only the addresses decide.
    if not ips and not arguments.allow_empty:
        print(
            f"refusing to publish: no source address in the last {arguments.window} "
            f"for sensor {arguments.sensor}; {arguments.output}/ was left as it was",
            file=sys.stderr,
        )
        return 2

    # UTC, like the NRQL window it names. The local date put a run just after
    # midnight UTC on a machine west of Greenwich under the previous day.
    today = datetime.now(UTC).date().isoformat()
    directory = pathlib.Path(arguments.output)

    generated = {
        "generated_at": datetime.now(tz=UTC)
        .replace(microsecond=0)
        .isoformat()
        .replace("+00:00", "Z"),
        "window": arguments.window,
        "source": "arapuca honeypot, self observed",
        "sensor": arguments.sensor,
    }

    ip_columns = ["ip", "events", "sessions", "first_seen", "last_seen", "country", "network"]
    hash_columns = [
        "sha256",
        "md5",
        "size_bytes",
        "captures",
        "first_seen",
        "vt_detections",
        "vt_total_engines",
        "vt_label",
        "vt_status",
        "vt_checked_at",
    ]

    write_csv(directory / f"ips-{today}.csv", ips, ip_columns)
    write_csv(directory / "latest-ips.csv", ips, ip_columns)
    write_json(
        directory / f"ips-{today}.json",
        {**generated, "count": len(ips), "total_addresses": total_addresses, "ips": ips},
    )

    write_csv(directory / f"hashes-{today}.csv", hashes, hash_columns)
    write_csv(directory / "latest-hashes.csv", hashes, hash_columns)
    write_json(
        directory / f"hashes-{today}.json",
        {**generated, "count": len(hashes), "hashes": hashes},
    )

    print(f"wrote {len(ips)} addresses and {len(hashes)} hashes for {today}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
