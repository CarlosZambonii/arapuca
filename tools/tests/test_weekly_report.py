import sys
from datetime import UTC, datetime

import weekly_report


def test_report_uses_completed_week_and_joins_labels_for_selected_sensor(monkeypatch, tmp_path):
    class ReportClock(datetime):
        @classmethod
        def now(cls, tz=None):
            return cls(2027, 1, 4, 12, tzinfo=UTC)

    queries = []

    def run(query, *, sensor, **settings):
        assert sensor == "arapuca-au-sydney-1"
        queries.append(query)
        if "event_type = 'capture.download'" in query:
            return [{"facet": "matching-sample", "size": 12}]
        if "event_type = 'capture.vt_lookup'" in query:
            return [{"facet": "matching-sample", "label": "fixture-label"}]
        if "AS events" in query:
            return [{"events": 10, "attackers": 2, "sessions": 1}]
        return []

    monkeypatch.setattr(weekly_report, "datetime", ReportClock)
    monkeypatch.setattr(weekly_report, "settings_from_environment", dict)
    monkeypatch.setattr(weekly_report, "run_nrql", run)
    monkeypatch.setattr(
        sys,
        "argv",
        ["weekly_report.py", "--output", str(tmp_path), "--sensor", "arapuca-au-sydney-1"],
    )

    assert weekly_report.main() == 0
    report = (tmp_path / "2026-W53.md").read_text(encoding="utf-8")
    assert "fixture-label" in report
    assert "sensor `arapuca-au-sydney-1`" in report
    assert (tmp_path / "latest.md").read_text(encoding="utf-8") == report
    # Every query covers the completed week, except the verdict join,
    # which reaches 90 days back: a verdict is cumulative.
    current = queries[:-9]
    assert all(
        "SINCE '2026-12-28' UNTIL '2027-01-04'" in query
        or "SINCE '2026-09-29' UNTIL '2027-01-04'" in query
        for query in current
    )
    assert any("capture.vt_lookup" in q and "2026-09-29" in q for q in current)
    assert all("SINCE '2026-12-21' UNTIL '2026-12-28'" in query for query in queries[-9:])


def test_report_refuses_a_week_with_zero_events(monkeypatch, tmp_path, capsys):
    monkeypatch.setattr(weekly_report, "settings_from_environment", dict)
    monkeypatch.setattr(weekly_report, "run_nrql", lambda query, **settings: [])
    monkeypatch.setattr(sys, "argv", ["weekly_report.py", "--output", str(tmp_path)])

    assert weekly_report.main() == 2
    assert list(tmp_path.iterdir()) == []
    assert "zero events" in capsys.readouterr().err


def test_report_writes_zeros_only_when_told_to(monkeypatch, tmp_path):
    monkeypatch.setattr(weekly_report, "settings_from_environment", dict)
    monkeypatch.setattr(weekly_report, "run_nrql", lambda query, **settings: [])
    monkeypatch.setattr(
        sys, "argv", ["weekly_report.py", "--output", str(tmp_path), "--allow-empty"]
    )

    assert weekly_report.main() == 0
    assert (tmp_path / "latest.md").exists()


def test_plural_says_one_sample_and_many_samples():
    assert weekly_report.plural(1, "new sample") == "1 new sample"
    assert weekly_report.plural(0, "new sample") == "0 new samples"
    assert weekly_report.plural(1200, "new sample") == "1,200 new samples"


def _results(**overrides):
    results = {
        "totals": [{"events": 110, "attackers": 11, "sessions": 55}],
        "authentication": [{"facet": "ssh", "attempts": 60}],
        "countries": [],
        "techniques": [],
        "decoys": [],
        "samples": [],
        "blocked": [{"facet": "link_local", "attempts": 10}],
        "denied": [],
        "session_depth": [],
        "classification": [],
        "undecided": [],
        "verdicts": [],
    }
    results.update(overrides)
    return results


def test_build_compares_facet_tables_with_the_week_before():
    results = _results(
        techniques=[
            {"facet": ["T1110", "Brute Force"], "count": 20},
            {"facet": ["T1078", "Valid Accounts"], "count": 5},
        ],
        countries=[
            {"facet": "China", "count": 30},
            {"facet": "Brazil", "count": 8},
        ],
        decoys=[{"facet": "id_rsa", "hits": 12}],
    )
    previous = {
        "totals": [{"events": 100, "attackers": 10, "sessions": 50}],
        "authentication": [{"facet": "ssh", "attempts": 50}],
        "blocked": [{"facet": "link_local", "attempts": 20}],
        "techniques": [
            {"facet": ["T1110", "Brute Force"], "count": 10},
            {"facet": ["T1027", "Obfuscated Files"], "count": 7},
        ],
        "countries": [{"facet": "China", "count": 30}],
        "decoys": [{"facet": "id_rsa", "hits": 6}],
        "session_depth": [],
        "samples": [],
    }

    report = weekly_report.build(results, previous, "2026-W53", sensor="arapuca-test")

    # A row present both weeks carries its own change, a new row says so,
    # and a facet that vanished is named instead of dropped silently.
    assert "| `T1110 / Brute Force` | 20 | up 100% on the week before |" in report
    assert "| `T1078 / Valid Accounts` | 5 | new this week |" in report
    assert "Not seen this week, seen last week: `T1027 / Obfuscated Files` (7)." in report
    assert "| `China` | 30 | about the same as the week before |" in report
    assert "| `Brazil` | 8 | new this week |" in report
    assert "| `id_rsa` | 12 | up 100% on the week before |" in report


def test_build_does_not_call_a_row_new_or_gone_when_a_week_filled_its_top_n():
    limit = weekly_report.FACET_LIMIT
    this_week = [{"facet": f"C{i}", "count": 100 - i} for i in range(limit)]
    last_week = [{"facet": f"C{i}", "count": 100 - i} for i in range(1, limit)]
    last_week.append({"facet": "Dropped", "count": 50})
    results = _results(countries=this_week)
    previous = {
        "totals": [{"events": 100, "attackers": 10, "sessions": 50}],
        "authentication": [{"facet": "ssh", "attempts": 50}],
        "blocked": [{"facet": "link_local", "attempts": 20}],
        "techniques": [],
        "countries": last_week,
        "decoys": [],
        "session_depth": [],
        "samples": [],
    }

    report = weekly_report.build(results, previous, "2026-W53", sensor="arapuca-test")

    # Both lists are full, so C0 may have ranked 16th last week and Dropped
    # may have ranked 16th this week: neither is new, neither is gone.
    assert f"| `C0` | 100 | not in last week's top {limit} |" in report
    assert f"In last week's top {limit}, not in this week's: `Dropped` (50)." in report
    assert "first week with data" not in report.split("## Where from")[1].split("##")[0]
    assert "Not seen this week" not in report


def test_build_compares_session_depth_and_sample_count():
    results = _results(
        session_depth=[
            {"facet": "ssh", "sessions": 40, "single_command": 5, "average_commands": 3.5},
            {"facet": "telnet", "sessions": 10, "single_command": 2, "average_commands": 1.2},
        ],
        samples=[
            {"facet": "aaa", "size": 100, "label": "unknown"},
            {"facet": "bbb", "size": 200, "label": "unknown"},
            {"facet": "ccc", "size": 300, "label": "unknown"},
        ],
    )
    previous = {
        "totals": [{"events": 100, "attackers": 10, "sessions": 50}],
        "authentication": [{"facet": "ssh", "attempts": 50}],
        "blocked": [{"facet": "link_local", "attempts": 20}],
        "techniques": [],
        "countries": [],
        "decoys": [],
        "session_depth": [
            {"facet": "ssh", "sessions": 20, "single_command": 4, "average_commands": 2.0},
        ],
        "samples": [{"facet": "old", "size": 50}],
    }

    report = weekly_report.build(results, previous, "2026-W53", sensor="arapuca-test")

    assert "| ssh | 40 | 5 | 3.5 | up 100% on the week before |" in report
    assert "| telnet | 10 | 2 | 1.2 | new this week |" in report
    assert "**3 new samples** captured and quarantined (up 200% on the week before)." in report


def test_build_does_not_compare_sample_counts_at_the_cap():
    results = _results(
        samples=[{"facet": f"sample-{n}", "size": 10} for n in range(weekly_report.SAMPLE_LIMIT)],
    )
    previous = {
        "totals": [{"events": 100, "attackers": 10, "sessions": 50}],
        "authentication": [{"facet": "ssh", "attempts": 50}],
        "blocked": [{"facet": "link_local", "attempts": 20}],
        "techniques": [],
        "countries": [],
        "decoys": [],
        "session_depth": [],
        "samples": [{"facet": "old", "size": 50}],
    }

    report = weekly_report.build(results, previous, "2026-W53", sensor="arapuca-test")

    assert (
        "**25 new samples** captured and quarantined "
        "(the 25 most recent are listed below; the cap means the count "
        "is not comparable with last week)."
    ) in report


def test_build_names_what_vanished_when_a_table_is_empty():
    results = _results(countries=[])
    previous = {
        "totals": [{"events": 100, "attackers": 10, "sessions": 50}],
        "authentication": [{"facet": "ssh", "attempts": 50}],
        "blocked": [{"facet": "link_local", "attempts": 20}],
        "techniques": [],
        "countries": [{"facet": "China", "count": 30}],
        "decoys": [],
        "session_depth": [],
        "samples": [],
    }

    report = weekly_report.build(results, previous, "2026-W53", sensor="arapuca-test")

    assert "_Nothing recorded this week._\n\nLast week had `China` (30)." in report
    results = {
        "totals": [{"events": 110, "attackers": 11, "sessions": 55}],
        "authentication": [{"facet": "ssh", "attempts": 60}],
        "countries": [],
        "techniques": [],
        "decoys": [],
        "samples": [],
        "blocked": [{"facet": "link_local", "attempts": 10}],
        "denied": [],
        "session_depth": [],
        "classification": [],
        "undecided": [],
        "verdicts": [],
    }
    previous = {
        "totals": [{"events": 100, "attackers": 10, "sessions": 50}],
        "authentication": [{"facet": "ssh", "attempts": 50}],
        "blocked": [{"facet": "link_local", "attempts": 20}],
    }

    report = weekly_report.build(results, previous, "2026-W53", sensor="arapuca-test")

    # Each change sits next to the number it was computed from: the events
    # percentage used to sit after "sessions".
    assert "**110 events** (up 10% on the week before)" in report
    assert "**11 distinct addresses** (up 10% on the week before)" in report
    assert "**55 sessions** (up 10% on the week before)" in report
    assert "60 authentication attempts in total (up 20% on the week before)" in report
    assert (
        "**10 download attempts refused** by the address policy "
        "(down 50% on the week before)" in report
    )


def test_report_lists_agent_compatible_sessions_for_review():
    results = _results(
        agent_sessions=[
            {
                "facet": ["01JBQ3ABCDEF", "ssh"],
                "score": 0.85,
                "reason": "2 narrating commands, median gap 3000ms is a deliberate pace",
                "commands": 12,
            }
        ]
    )
    report = weekly_report.build(results, _results(), "2026-W50")
    assert "Agent-compatible sessions" in report
    assert "01JBQ3ABCDEF" in report
    assert "2 narrating commands" in report
    # Compatible, never detected: the report must not claim an agent.
    assert "not a detection" in report


def test_report_says_when_no_session_was_agent_compatible():
    report = weekly_report.build(_results(agent_sessions=[]), _results(), "2026-W50")
    assert "Agent-compatible sessions" in report
    assert "None this week" in report


def test_agent_http_rows_dedupe_by_masked_address():
    rows = [
        {
            "facet": [f"session-{index}", "http", "203.0.113.7"],
            "score": 0.75,
            "reason": "2 user agents across 3 connections from one address",
            "requests": 10 + index,
        }
        for index in range(4)
    ]
    lines = weekly_report.agent_session_lines(rows)
    body = [line for line in lines if line.startswith("| `")]
    assert len(body) == 1
    assert "203.0.113.x" in body[0]
    assert "203.0.113.7" not in body[0]
    assert "| 13 |" in body[0]


def test_weekly_verdict_labels_come_from_ok_lookups_only():
    assert "vt_status = 'ok'" in weekly_report.QUERIES["verdicts"]


def test_blocked_total_is_not_the_top_ten_sum():
    results = _results(
        blocked=[{"facet": f"range{i}", "attempts": 10} for i in range(10)],
        blocked_total=[{"attempts": 4321}],
    )
    previous = _results(blocked_total=[{"attempts": 4000}])
    report = weekly_report.build(results, previous, "2026-W53")
    assert "**4,321 download attempts refused**" in report


def test_a_new_row_is_not_the_first_week_with_data():
    results = _results(countries=[{"facet": "Brazil", "count": 8}])
    previous = _results(countries=[{"facet": "China", "count": 30}])
    report = weekly_report.build(results, previous, "2026-W53")
    assert "| `Brazil` | 8 | new this week |" in report
    assert "first week with data" not in report


def test_markdown_injection_in_facet_names_is_escaped():
    results = _results(
        countries=[{"facet": "x` | [link](http://evil) <b>", "count": 3}],
        samples=[{"facet": "a" * 64, "size": 10, "label": "trojan | `x`"}],
    )
    report = weekly_report.build(results, _results(), "2026-W53")
    assert "[link](http://evil)" not in report
    assert "trojan | `x`" not in report


def test_http_agent_rows_dedupe_by_address_not_masked_prefix():
    rows = [
        {
            "facet": ["s1", "http", "198.51.100.1"],
            "score": 0.9,
            "reason": "r",
            "commands": 0,
            "requests": 10,
        },
        {
            "facet": ["s2", "http", "198.51.100.2"],
            "score": 0.8,
            "reason": "r",
            "commands": 0,
            "requests": 9,
        },
    ]
    lines = weekly_report.agent_session_lines(rows)
    body = [line for line in lines if line.startswith("| `")]
    assert len(body) == 2
