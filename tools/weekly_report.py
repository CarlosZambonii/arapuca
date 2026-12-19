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
from live_export import mask
from nerdgraph import DEFAULT_SENSOR, run_nrql, settings_from_environment

SCOPE = "logtype = 'arapuca' AND event_type != 'honeypot.lifecycle'"

# The classifier gives no verdict below this many commands; see
# kMinimumCommandsForVerdict in include/arapuca/enrich/session_classifier.hpp.
MIN_COMMANDS_FOR_VERDICT = 3

# The samples table is capped, and the summary says so when the cap is hit.
SAMPLE_LIMIT = 25

# The country, technique and decoy tables are a top N, not every facet: a
# row missing from one week may only have ranked lower, and the comparison
# says so instead of calling it new or gone.
FACET_LIMIT = 15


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
    f"FACET geo.country LIMIT {FACET_LIMIT} {{window}}",
    techniques=f"SELECT count(*) FROM Log WHERE {SCOPE} AND mitre.technique_id IS NOT NULL "
    f"FACET mitre.technique_id, mitre.technique LIMIT {FACET_LIMIT} {{window}}",
    decoys=f"SELECT count(*) AS hits FROM Log WHERE {SCOPE} AND decoy IS NOT NULL "
    f"FACET decoy LIMIT {FACET_LIMIT} {{window}}",
    # Ordered by the first aggregate, so latest(timestamp) first makes
    # the cap keep the most recent samples; latest(size_bytes) first
    # kept the largest and the summary called them the most recent.
    samples=f"SELECT latest(timestamp) AS last_seen, latest(size_bytes) AS size "
    f"FROM Log WHERE {SCOPE} AND "
    f"event_type = 'capture.download' AND quarantined IS TRUE AND duplicate IS FALSE "
    f"FACET sha256 LIMIT {SAMPLE_LIMIT} {{window}}",
    # Only ok lookups carry a label worth printing: latest() over every
    # row let an error or duplicate row's empty label, or an older ok
    # label beside a newer error, stand as the verdict.
    # The verdict window is wider than the week (see main): a verdict
    # is cumulative, and a sample recaptured this week whose lookup ran
    # last week read as unknown to VirusTotal.
    verdicts=f"SELECT latest(vt_popular_label) AS label FROM Log WHERE {SCOPE} "
    f"AND event_type = 'capture.vt_lookup' AND vt_status = 'ok' "
    f"FACET sha256 LIMIT MAX {{window}}",
    blocked=f"SELECT count(*) AS attempts FROM Log WHERE {SCOPE} AND "
    f"outcome = 'blocked_address' FACET blocked_range LIMIT 10 {{window}}",
    # The total beside the top 10: summing the table published the
    # ten busiest ranges as every refused attempt.
    blocked_total=f"SELECT count(*) AS attempts FROM Log WHERE {SCOPE} AND "
    f"outcome = 'blocked_address' {{window}}",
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
    # The agent-compatible axis has no other consumer: without this list
    # the label is telemetry nobody reads. One row per session (or HTTP
    # connection aggregate), with the reasons, for a person to review.
    # Faceted by address as well as session: an HTTP aggregate spans
    # connections, and one row per connection listed the same address
    # again and again. The address is masked before it is printed and
    # the rows dedupe on the masked form; the limit is wider than the
    # list so the duplicates do not crowd out other sessions first.
    # Raw rows, newest first, not latest() per field: latest() mixes
    # fields from different rows, so a session could print one row's
    # score beside another row's reason. One row per session_end (or
    # HTTP aggregate); the dedupe in agent_session_lines is by the
    # address itself, not its masked /24, which dropped every other
    # attacker sharing the prefix.
    agent_sessions=f"SELECT session_id, service, src_ip, agent_score AS score, "
    f"agent_reason AS reason, command_count AS commands, "
    f"session_request_count AS requests FROM Log WHERE {SCOPE} "
    f"AND agent_compatible IS TRUE "
    f"AND event_type IN ('ssh.session_end', 'telnet.session_end', 'http.request') "
    f"{{window}} ORDER BY timestamp DESC LIMIT 100",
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


def escaped(name: str) -> str:
    """A facet name safe inside a Markdown table cell.

    Facet values are attacker-influenced (decoy names, labels, reasons):
    a pipe breaks the table, a backtick breaks the code span, a link
    or raw HTML renders as the attacker's markup in the committed
    report, and a newline breaks the row."""
    cleaned = "".join(ch if ch.isprintable() else " " for ch in name)
    return (
        cleaned.replace("\\", "\\\\")
        .replace("`", "\\`")
        .replace("|", "\\|")
        .replace("[", "\\[")
        .replace("]", "\\]")
        .replace("<", "&lt;")
        .replace(">", "&gt;")
    )


def table(
    rows: list[dict[str, Any]],
    label: str,
    value_label: str = "count",
    previous: list[dict[str, Any]] | None = None,
) -> str:
    """A facet table, with a week-before comparison per row when previous is given.

    Both weeks are a top FACET_LIMIT. While a week's list is shorter than the
    limit it holds every facet, so a row missing from it was not seen that
    week; once the list is full, a missing row may only have ranked lower,
    and the text says that instead.
    """
    prev = {facet_of(row): first_number(row) for row in previous} if previous is not None else None
    if not rows:
        text = "_Nothing recorded this week._\n"
        if prev:
            had = ", ".join(f"`{escaped(name)}` ({count:,})" for name, count in prev.items())
            text += f"\nLast week had {had}.\n"
        return text
    header = f"| {label} | {value_label} |"
    separator = "|---|---:|"
    if prev is not None:
        header += " Vs last week |"
        separator += "---|"
    lines = [header, separator]
    previous_full = prev is not None and len(prev) >= FACET_LIMIT
    for row in rows:
        name = escaped(facet_of(row)) or "(empty)"
        line = f"| `{name}` | {first_number(row):,} |"
        if prev is not None:
            if facet_of(row) not in prev and previous_full:
                line += f" not in last week's top {FACET_LIMIT} |"
            else:
                delta = change(
                    first_number(row), prev.get(facet_of(row), 0), had_previous=bool(prev)
                )
                line += f" {delta} |"
        lines.append(line)
    if prev:
        current = {facet_of(row) for row in rows}
        gone = [(name, count) for name, count in prev.items() if name not in current]
        if gone:
            heading = (
                f"In last week's top {FACET_LIMIT}, not in this week's: "
                if len(rows) >= FACET_LIMIT
                else "Not seen this week, seen last week: "
            )
            lines.append("")
            lines.append(
                heading + ", ".join(f"`{escaped(name)}` ({count:,})" for name, count in gone) + "."
            )
    return "\n".join(lines) + "\n"


def change(current: int, previous: int, *, had_previous: bool = False) -> str:
    """Describe a change without pretending to more precision than exists.

    Zero last week is only the first week with data when last week had
    no data at all; a row that is merely new says so, instead of every
    new country reading as the sensor's first week."""
    if previous == 0:
        if current == 0:
            return "about the same as the week before" if had_previous else "no comparable week"
        return "new this week" if had_previous else "first week with data"
    delta = (current - previous) / previous * 100
    if abs(delta) < 5:
        return "about the same as the week before"
    direction = "up" if delta > 0 else "down"
    return f"{direction} {abs(delta):.0f}% on the week before"


def agent_session_lines(rows: list[dict[str, Any]]) -> list[str]:
    if not rows:
        return ["_None this week._"]
    # One line per HTTP address: the aggregate spans connections, so
    # each connection's row restated the same address with a slightly
    # older count. The fullest row wins. The key is the address itself,
    # never printed; deduping on the masked /24 dropped every other
    # attacker in the prefix. Shell sessions stay one line each; their
    # session id is the identity.
    deduped: list[dict[str, Any]] = []
    http_by_address: dict[str, int] = {}

    def fields(row: dict[str, Any]) -> tuple[str, str, str]:
        facet_value = row.get("facet")
        if isinstance(facet_value, list):
            names = facet_value
            return (
                str(names[0] or "") if names else "",
                str(names[1]) if len(names) > 1 else "",
                str(names[2]) if len(names) > 2 and names[2] else "",
            )
        return (
            str(row.get("session_id") or ""),
            str(row.get("service") or ""),
            str(row.get("src_ip") or ""),
        )

    for row in rows:
        session_id, service, address = fields(row)
        if service != "http":
            deduped.append(row)
            continue
        key = address or session_id
        volume = int(row.get("commands") or row.get("requests") or 0)
        if key in http_by_address:
            kept = deduped[http_by_address[key]]
            if volume > int(kept.get("commands") or kept.get("requests") or 0):
                deduped[http_by_address[key]] = row
            continue
        http_by_address[key] = len(deduped)
        deduped.append(row)
    capped = len(deduped) > 25
    deduped = deduped[:25]
    lines = [
        "| Session | Protocol | Score | Commands/requests | Why |",
        "|---|---|---:|---:|---|",
    ]
    for row in deduped:
        session_id, service, address = fields(row)
        if service == "http" and address:
            session = escaped(mask(address) or session_id)
        else:
            session = escaped(session_id)
        score = float(row.get("score") or 0)
        volume = int(row.get("commands") or row.get("requests") or 0)
        reason = escaped(str(row.get("reason") or ""))
        lines.append(f"| `{session}` | {escaped(service)} | {score:.2f} | {volume:,} | {reason} |")
    if capped:
        lines += ["", "The list is capped at 25; there may be more."]
    return lines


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
    prev_samples = previous.get("samples") or []
    blocked = results["blocked"]
    blocked_total = int(
        ((results.get("blocked_total") or [{}])[0]).get("attempts")
        or sum(first_number(row) for row in blocked)
    )
    before_blocked = int(
        ((previous.get("blocked_total") or [{}])[0]).get("attempts")
        or sum(first_number(row) for row in previous.get("blocked") or [])
    )
    auth_total = sum(first_number(row) for row in results["authentication"])
    before_auth = sum(first_number(row) for row in previous.get("authentication") or [])

    prev_depth = {
        facet_of(row): int(row.get("sessions") or 0) for row in previous.get("session_depth") or []
    }
    session_depth = []
    for row in results["session_depth"]:
        depth_change = change(
            int(row.get("sessions") or 0),
            prev_depth.get(facet_of(row), 0),
            had_previous=bool(prev_depth),
        )
        session_depth.append(
            f"| {facet_of(row)} | {int(row.get('sessions') or 0):,} | "
            f"{int(row.get('single_command') or 0):,} | "
            f"{float(row.get('average_commands') or 0):.1f} | {depth_change} |"
        )

    # The sample list is capped at SAMPLE_LIMIT, so a count comparison is
    # only honest when neither week hit the cap.
    if len(samples) >= SAMPLE_LIMIT:
        samples_note = (
            f" (the {SAMPLE_LIMIT} most recent are listed below; the cap means "
            "the count is not comparable with last week)."
        )
    elif len(prev_samples) >= SAMPLE_LIMIT:
        samples_note = (
            f" (last week hit the {SAMPLE_LIMIT}-sample cap, so the count is not comparable "
            "with last week)."
        )
    else:
        samples_note = f" ({change(len(samples), len(prev_samples))})."

    parts = [
        f"# Arapuca weekly report, {week}",
        "",
        f"_Generated {datetime.now(tz=UTC).strftime('%Y-%m-%d %H:%M UTC')} "
        "from the sensor's own telemetry" + (f", sensor `{sensor}`._" if sensor else "._"),
        "",
        "## Summary",
        "",
        f"- **{events:,} events** "
        f"({change(events, before_events, had_previous=before_events > 0)}) from "
        f"**{attackers:,} distinct addresses** "
        f"({change(attackers, before_attackers, had_previous=before_events > 0)}) "
        f"across **{sessions:,} sessions** "
        f"({change(sessions, before_sessions, had_previous=before_events > 0)}).",
        f"- **{plural(len(samples), 'new sample')}** captured and quarantined" + samples_note,
        f"- **{blocked_total:,} download attempts refused** "
        f"by the address policy "
        f"({change(blocked_total, before_blocked, had_previous=before_events > 0)}).",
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
        f"{auth_total:,} authentication attempts in total "
        f"({change(auth_total, before_auth, had_previous=before_events > 0)}).",
        "",
        table(results["authentication"], "service", "attempts"),
        "",
        "## MITRE ATT&CK",
        "",
        table(results["techniques"], "technique", "events", previous.get("techniques") or []),
        "",
        "## Where from",
        "",
        table(results["countries"], "country", "events", previous.get("countries") or []),
        "",
        "## Sessions",
        "",
        f"Shell sessions with at least one command, grouped by protocol. The "
        f"{sessions:,} sessions in the summary also count logins that never ran a "
        "command, so the two numbers differ on purpose.",
        "",
        "| Protocol | Sessions | One command | Mean commands | Vs last week |",
        "|---|---:|---:|---:|---|",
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
        "### Agent-compatible sessions",
        "",
        "Sessions whose rhythm and narration are compatible with an LLM agent",
        "driving the shell, listed for review. Compatible is not a detection:",
        "a person pasting long commands at a deliberate pace earns the same",
        "label, and an agent that does not narrate earns none. There is no",
        "labelled ground truth behind the score, so no precision is claimed.",
        "",
        *agent_session_lines(results.get("agent_sessions") or []),
        "",
        "## Decoy files taken",
        "",
        "Whoever took these credentials will use them somewhere, and that use is",
        "visible from elsewhere. Every value in them is fabricated.",
        "",
        table(results["decoys"], "decoy", "hits", previous.get("decoys") or []),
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
            label = escaped(str(row.get("label") or "unknown to VirusTotal"))
            size = int(row.get("size") or 0)
            parts.append(f"| `{escaped(sha[:16])}...` | {size:,} | {label} |")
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
    verdict_window = (
        f"SINCE '{(completed - timedelta(days=90)).isoformat()}' UNTIL '{monday.isoformat()}'"
    )
    results = {
        name: run_nrql(query.format(window=verdict_window if name == "verdicts" else window), **api)
        for name, query in QUERIES.items()
    }
    labels = {facet_of(row): row.get("label") for row in results["verdicts"]}
    for sample in results["samples"]:
        sample["label"] = labels.get(facet_of(sample))
    # The week before, for the numbers the report compares: the headline
    # totals, the two totals that are sums rather than ranks (authentication
    # attempts and refused downloads), and the per-row tables (techniques,
    # countries, session depth, decoys). A per-row change against last
    # week's top 15 still mostly measures which bots happened to run, so
    # each row says so in plain words ("first week with data", "about the
    # same") instead of a bare percentage, and a facet that vanished is
    # named rather than dropped. Sample counts are compared only when
    # neither week hit the SAMPLE_LIMIT cap; see build().
    previous = {
        name: run_nrql(QUERIES[name].format(window=previous_window), **api)
        for name in (
            "totals",
            "authentication",
            "blocked",
            "blocked_total",
            "techniques",
            "countries",
            "session_depth",
            "decoys",
            "samples",
        )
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
