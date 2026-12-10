#!/usr/bin/env python3
"""Generate the weekly report from the honeypot's own telemetry.

Writes reports/YYYY-Www.md and refreshes reports/latest.md.

The report is written for someone who was not watching: it answers what
changed this week, not what the dashboards already show live. Where a number
is zero that is said plainly rather than hidden, because a quiet week on a
public address usually means the sensor broke.
"""

from __future__ import annotations

import argparse
import os
import pathlib
import sys
from collections import OrderedDict
from datetime import UTC, datetime, timedelta
from typing import Any

sys.path.insert(0, str(pathlib.Path(__file__).parent))
from nerdgraph import DEFAULT_SENSOR, run_nrql, settings_from_environment

SCOPE = "logtype = 'arapuca' AND event_type != 'honeypot.lifecycle'"

# The classifier gives no verdict below this many commands; see
# kMinimumCommandsForVerdict in include/arapuca/enrich/session_classifier.hpp.
MIN_COMMANDS_FOR_VERDICT = 3

# The samples table is capped, and the summary says so when the cap is hit.
SAMPLE_LIMIT = 25


def plural(count: int, noun: str) -> str:
    """'1 new sample', '3 new samples'."""
    return f"{count:,} {noun}" + ("" if count == 1 else "s")


QUERIES: OrderedDict[str, str] = OrderedDict(
    totals=f"SELECT count(*) AS events, uniqueCount(src_ip) AS attackers, "
    f"filter(uniqueCount(session_id), WHERE service IN ('ssh', 'telnet')) AS sessions "
    f"FROM Log WHERE {SCOPE} {{window}}",
    authentication=f"SELECT count(*) AS attempts FROM Log WHERE {SCOPE} AND event_type "
    f"IN ('ssh.auth_attempt', 'telnet.auth_attempt', 'http.login_attempt') "
    f"FACET service {{window}}",
    countries=f"SELECT count(*) FROM Log WHERE {SCOPE} AND geo.country IS NOT NULL "
    f"FACET geo.country LIMIT 15 {{window}}",
    techniques=f"SELECT count(*) FROM Log WHERE {SCOPE} AND mitre.technique_id IS NOT NULL "
    f"FACET mitre.technique_id, mitre.technique LIMIT 15 {{window}}",
    decoys=f"SELECT count(*) AS hits FROM Log WHERE {SCOPE} AND decoy IS NOT NULL "
    f"FACET decoy LIMIT 15 {{window}}",
    samples=f"SELECT latest(size_bytes) AS size FROM Log WHERE {SCOPE} AND "
    f"event_type = 'capture.download' AND quarantined IS TRUE AND duplicate IS FALSE "
    f"FACET sha256 LIMIT {SAMPLE_LIMIT} {{window}}",
    verdicts=f"SELECT latest(vt_popular_label) AS label FROM Log WHERE {SCOPE} "
    f"AND event_type = 'capture.vt_lookup' FACET sha256 LIMIT MAX {{window}}",
    blocked=f"SELECT count(*) AS attempts FROM Log WHERE {SCOPE} AND "
    f"outcome = 'blocked_address' FACET blocked_range LIMIT 10 {{window}}",
    denied=f"SELECT count(*) AS attempts FROM Log WHERE {SCOPE} AND "
    f"event_type = 'ssh.channel_denied' FACET request_type LIMIT 10 {{window}}",
    session_depth=f"SELECT count(*) AS sessions, "
    f"filter(count(*), WHERE command_count = 1) AS single_command, "
    f"average(command_count) AS average_commands FROM Log WHERE {SCOPE} "
    f"AND event_type IN ('ssh.session_end', 'telnet.session_end') "
    f"AND command_count > 0 FACET service {{window}}",
    # Only sessions long enough for a verdict, so this table and the one above
    # count the same thing. Counting every session_end put 27,503 sessions,
    # mostly logins with no command, beside 943 with a command.
    classification=f"SELECT count(*) AS sessions FROM Log WHERE {SCOPE} AND "
    f"event_type IN ('ssh.session_end', 'telnet.session_end') "
    f"AND command_count >= {MIN_COMMANDS_FOR_VERDICT} FACET service, classification {{window}}",
    # Why long sessions stayed unknown. Without it a week of nothing but
    # unknown cannot be told apart from a classifier that never decides.
    undecided=f"SELECT count(*) AS sessions FROM Log WHERE {SCOPE} AND "
    f"event_type IN ('ssh.session_end', 'telnet.session_end') "
    f"AND command_count >= {MIN_COMMANDS_FOR_VERDICT} AND classification = 'unknown' "
    f"FACET classification_reason LIMIT 5 {{window}}",
)


def facet_of(row: dict[str, Any]) -> str:
    value = row.get("facet")
    if isinstance(value, list):
        return " / ".join(str(item) for item in value)
    return str(value) if value is not None else ""


def first_number(row: dict[str, Any]) -> int:
    for key, value in row.items():
        if key != "facet" and isinstance(value, (int, float)):
            return int(value)
    return 0


def table(rows: list[dict[str, Any]], label: str, value_label: str = "count") -> str:
    if not rows:
        return "_Nothing recorded this week._\n"
    lines = [f"| {label} | {value_label} |", "|---|---:|"]
    for row in rows:
        name = facet_of(row).replace("|", "\\|") or "(empty)"
        lines.append(f"| `{name}` | {first_number(row):,} |")
    return "\n".join(lines) + "\n"


def change(current: int, previous: int) -> str:
    """Describe a change without pretending to more precision than exists."""
    if previous == 0:
        return "no comparable week" if current == 0 else "first week with data"
    delta = (current - previous) / previous * 100
    if abs(delta) < 5:
        return "about the same as the week before"
    direction = "up" if delta > 0 else "down"
    return f"{direction} {abs(delta):.0f}% on the week before"


def build(results: dict[str, Any], previous: dict[str, Any], week: str, sensor: str = "") -> str:
    totals = (results["totals"] or [{}])[0]
    before = (previous["totals"] or [{}])[0]

    events = int(totals.get("events") or 0)
    attackers = int(totals.get("attackers") or 0)
    sessions = int(totals.get("sessions") or 0)
    before_events = int(before.get("events") or 0)
    before_attackers = int(before.get("attackers") or 0)
    before_sessions = int(before.get("sessions") or 0)

    samples = results["samples"]
    blocked = results["blocked"]
    blocked_total = sum(first_number(row) for row in blocked)
    before_blocked = sum(first_number(row) for row in previous.get("blocked") or [])
    auth_total = sum(first_number(row) for row in results["authentication"])
    before_auth = sum(first_number(row) for row in previous.get("authentication") or [])

    session_depth = [
        f"| {facet_of(row)} | {int(row.get('sessions') or 0):,} | "
        f"{int(row.get('single_command') or 0):,} | "
        f"{float(row.get('average_commands') or 0):.1f} |"
        for row in results["session_depth"]
    ]

    parts = [
        f"# Arapuca weekly report, {week}",
        "",
        f"_Generated {datetime.now(tz=UTC).strftime('%Y-%m-%d %H:%M UTC')} "
        "from the sensor's own telemetry" + (f", sensor `{sensor}`._" if sensor else "._"),
        "",
        "## Summary",
        "",
        f"- **{events:,} events** ({change(events, before_events)}) from "
        f"**{attackers:,} distinct addresses** ({change(attackers, before_attackers)}) "
        f"across **{sessions:,} sessions** ({change(sessions, before_sessions)}).",
        f"- **{plural(len(samples), 'new sample')}** captured and quarantined"
        + (
            f" (the {SAMPLE_LIMIT} most recent are listed below)."
            if len(samples) >= SAMPLE_LIMIT
            else "."
        ),
        f"- **{blocked_total:,} download attempts refused** "
        f"by the address policy ({change(blocked_total, before_blocked)}).",
        "",
    ]

    if events == 0:
        parts += [
            "> **No events at all this week.** On a public address that is almost",
            "> never real. Check that the sensor is running, that the log shipper",
            "> is forwarding, and that the disk is not full.",
            "",
        ]

    parts += [
        "## Authentication attempts",
        "",
        f"{auth_total:,} authentication attempts in total ({change(auth_total, before_auth)}).",
        "",
        table(results["authentication"], "service", "attempts"),
        "",
        "## MITRE ATT&CK",
        "",
        table(results["techniques"], "technique", "events"),
        "",
        "## Where from",
        "",
        table(results["countries"], "country", "events"),
        "",
        "## Sessions",
        "",
        f"Shell sessions with at least one command, grouped by protocol. The "
        f"{sessions:,} sessions in the summary also count logins that never ran a "
        "command, so the two numbers differ on purpose.",
        "",
        "| Protocol | Sessions | One command | Mean commands |",
        "|---|---:|---:|---:|",
        *session_depth,
        "",
        f"Sessions of {MIN_COMMANDS_FOR_VERDICT} or more commands, by verdict:",
        "",
        table(results["classification"], "protocol / classification", "sessions"),
        "",
        "Classification is by rhythm, not content: a script pastes commands at",
        "machine speed with almost no variation, a person pauses to read, mistypes",
        "and uses the line editor. Shorter sessions carry no evidence and are left",
        "out. Verdicts before 8 December 2026 came from an older classifier that",
        "left most scripted sessions `unknown`.",
        "",
        "Why the remaining long sessions stayed `unknown`:",
        "",
        table(results["undecided"], "reason", "sessions"),
        "",
        "## Decoy files taken",
        "",
        "Whoever took these credentials will use them somewhere, and that use is",
        "visible from elsewhere. Every value in them is fabricated.",
        "",
        table(results["decoys"], "decoy", "hits"),
        "",
        "## Samples captured",
        "",
    ]

    if samples:
        parts += [
            "| sha256 | size | VirusTotal label |",
            "|---|---:|---|",
        ]
        for row in samples:
            sha = facet_of(row)
            label = str(row.get("label") or "unknown to VirusTotal")
            size = int(row.get("size") or 0)
            parts.append(f"| `{sha[:16]}...` | {size:,} | {label} |")
        parts += [
            "",
            "Each one is in quarantine as `<sha256>.zip`, encrypted with the",
            "sensor's quarantine password (`capture.zip_password`, see SECURITY.md),",
            "stored read only, and never executed. A hash",
            "VirusTotal does not recognise is the most interesting outcome: nobody",
            "has seen that sample yet.",
        ]
    else:
        parts.append("_No new samples this week._")

    parts += [
        "",
        "## Refused by the honeypot's own limits",
        "",
        "### Download attempts to blocked ranges",
        "",
        "An attacker aiming the honeypot at a private range or at the cloud",
        "metadata service. The address is checked after resolution and before",
        "every connect, so none of these reached anything.",
        "",
        table(results["blocked"], "range", "attempts"),
        "",
        "### SSH channel requests refused",
        "",
        "Port forwarding and subsystem requests. Someone wanted a proxy or a file",
        "transfer, not a shell.",
        "",
        table(results["denied"], "request type", "attempts"),
        "",
        "---",
        "",
        "Generated by `tools/weekly_report.py`. Every figure comes from events this",
        "sensor recorded itself.",
        "",
    ]

    return "\n".join(parts)


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--output", default="reports", help="directory to write into")
    parser.add_argument(
        "--allow-empty",
        action="store_true",
        help="Write the report even with zero events. The default refuses.",
    )
    parser.add_argument(
        "--sensor",
        default=os.environ.get("ARAPUCA_SENSOR_NAME") or DEFAULT_SENSOR,
        help="Name of the sensor to query",
    )
    arguments = parser.parse_args()

    api = settings_from_environment()
    api["sensor"] = arguments.sensor

    today = datetime.now(UTC).date()
    monday = today - timedelta(days=today.weekday())
    completed = monday - timedelta(days=7)
    earlier = completed - timedelta(days=7)
    window = f"SINCE '{completed.isoformat()}' UNTIL '{monday.isoformat()}'"
    previous_window = f"SINCE '{earlier.isoformat()}' UNTIL '{completed.isoformat()}'"
    results = {
        name: run_nrql(query.format(window=window), **api) for name, query in QUERIES.items()
    }
    labels = {facet_of(row): row.get("label") for row in results["verdicts"]}
    for sample in results["samples"]:
        sample["label"] = labels.get(facet_of(sample))
    # The week before, for the numbers the report compares: the headline
    # totals and the two totals that are sums, not ranks (authentication
    # attempts and refused downloads). A change against last week's top 15
    # countries, techniques or decoys mostly measures which bots happened
    # to run, so those tables carry no comparison. Sample counts are not
    # compared either: the list is capped at SAMPLE_LIMIT.
    previous = {
        name: run_nrql(QUERIES[name].format(window=previous_window), **api)
        for name in ("totals", "authentication", "blocked")
    }

    # Every figure in the report hangs off this total. Zero events in a whole
    # week from a public sensor is a failed query or a stopped shipper, and a
    # report of zeros committed as that week's would read as a quiet week.
    events = int(((results.get("totals") or [{}])[0]).get("events") or 0)
    if events <= 0 and not arguments.allow_empty:
        print(
            f"refusing to publish: zero events for sensor {arguments.sensor} "
            f"between {completed.isoformat()} and {monday.isoformat()}",
            file=sys.stderr,
        )
        return 2

    completed_week = completed.isocalendar()
    week = f"{completed_week.year}-W{completed_week.week:02d}"

    directory = pathlib.Path(arguments.output)
    directory.mkdir(parents=True, exist_ok=True)

    content = build(results, previous, week, sensor=arguments.sensor)
    (directory / f"{week}.md").write_text(content, encoding="utf-8")
    (directory / "latest.md").write_text(content, encoding="utf-8")

    print(f"wrote reports/{week}.md")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
