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
    assert all("SINCE '2026-12-28' UNTIL '2027-01-04'" in query for query in queries[:-1])
    assert "SINCE '2026-12-21' UNTIL '2026-12-28'" in queries[-1]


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
