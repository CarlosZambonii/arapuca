"""The IoC feed: facet extraction, timestamps, and the collectors that turn
rows into the committed indicators."""

import ioc_export


def test_facet_of_takes_the_first_value():
    assert ioc_export.facet_of({"facet": ["203.0.113.5"]}) == "203.0.113.5"
    assert ioc_export.facet_of({"facet": "abc123"}) == "abc123"
    assert ioc_export.facet_of({"facet": []}) == ""
    assert ioc_export.facet_of({}) == ""


def test_as_timestamp():
    assert ioc_export.as_timestamp(1_700_000_000_000) == "2023-11-14T22:13:20Z"
    # Whole seconds: the millis carry microseconds, the feed does not.
    assert ioc_export.as_timestamp(1_700_000_000_123) == "2023-11-14T22:13:20Z"
    assert ioc_export.as_timestamp(0) == ""
    assert ioc_export.as_timestamp(None) == ""
    assert ioc_export.as_timestamp("bad") == ""


def test_count_ips_counts_the_addresses_behind_the_feed(monkeypatch):
    monkeypatch.setattr(ioc_export, "run_nrql", lambda *a, **k: [{"total": 7}])
    assert ioc_export.count_ips("1 day ago", {"account_id": 1, "api_key": "k"}) == 7
    monkeypatch.setattr(ioc_export, "run_nrql", lambda *a, **k: [])
    assert ioc_export.count_ips("1 day ago", {"account_id": 1, "api_key": "k"}) == 0


def test_collect_ips_shapes_and_sorts(monkeypatch):
    rows = [
        {
            "facet": "198.51.100.1",
            "events": 5,
            "sessions": 2,
            "first_seen": 1_700_000_000_000,
            "last_seen": 1_700_000_100_000,
            "country": "FR",
            "network": "AS1",
        },
        {
            "facet": "203.0.113.9",
            "events": 40,
            "sessions": 9,
            "first_seen": 1_700_000_000_000,
            "last_seen": 1_700_000_100_000,
            "country": "SG",
            "network": "AS2",
        },
        {"facet": "", "events": 99},  # no address, dropped
    ]
    monkeypatch.setattr(ioc_export, "run_nrql", lambda *a, **k: rows)
    out = ioc_export.collect_ips("1 day ago", {"account_id": 1, "api_key": "k", "region": "US"})
    # Masked, and busiest first.
    assert [item["ip"] for item in out] == ["203.0.113.x", "198.51.100.x"]
    assert out[0]["events"] == 40


def test_collect_ips_never_publishes_a_full_address(monkeypatch):
    rows = [{"facet": "203.0.113.9", "events": 1}]
    monkeypatch.setattr(ioc_export, "run_nrql", lambda *a, **k: rows)
    out = ioc_export.collect_ips("1 day ago", {"account_id": 1, "api_key": "k", "region": "US"})
    assert "203.0.113.9" not in str(out)


def test_collect_ips_merges_addresses_that_share_a_masked_prefix(monkeypatch):
    rows = [
        {
            "facet": "203.0.113.9",
            "events": 2,
            "sessions": 1,
            "first_seen": 1_700_000_100_000,
            "last_seen": 1_700_000_200_000,
            "country": "FR",
            "network": "AS1",
        },
        {
            "facet": "203.0.113.77",
            "events": 5,
            "sessions": 3,
            "first_seen": 1_700_000_000_000,
            "last_seen": 1_700_000_150_000,
            "country": "DE",
            "network": "AS2",
        },
    ]
    monkeypatch.setattr(ioc_export, "run_nrql", lambda *a, **k: rows)
    out = ioc_export.collect_ips("1 day ago", {"account_id": 1, "api_key": "k", "region": "US"})
    assert len(out) == 1
    group = out[0]
    assert group["ip"] == "203.0.113.x"
    assert group["events"] == 7
    assert group["sessions"] == 4
    assert group["first_seen"] == "2023-11-14T22:13:20Z"
    assert group["last_seen"] == "2023-11-14T22:16:40Z"
    # The country and network come from the busiest address in the group.
    assert (group["country"], group["network"]) == ("DE", "AS2")


def test_collect_hashes_joins_virustotal(monkeypatch):
    samples = [
        {
            "facet": "a" * 64,
            "md5": "d" * 32,
            "size_bytes": 1024,
            "url": "http://x/y",
            "captures": 2,
            "first_seen": 1_700_000_000_000,
        }
    ]
    # NRQL hands latest() back as a float; the feed must publish integers.
    verdicts = [
        {"facet": "a" * 64, "detections": 7.0, "engines": 70.0, "label": "trojan", "status": "ok"}
    ]

    def fake_run(query, **_):
        return verdicts if "vt_lookup" in query or "vt_detections" in query else samples

    monkeypatch.setattr(ioc_export, "run_nrql", fake_run)
    out = ioc_export.collect_hashes("1 day ago", {"account_id": 1, "api_key": "k", "region": "US"})
    assert len(out) == 1
    assert out[0]["sha256"] == "a" * 64
    assert out[0]["vt_detections"] == 7
    assert isinstance(out[0]["vt_detections"], int)
    assert isinstance(out[0]["vt_total_engines"], int)
    assert out[0]["vt_label"] == "trojan"
    assert out[0]["vt_status"] == "ok"
    assert "latest(vt_status)" in ioc_export.VT_QUERY
    assert "url" not in out[0]


def test_write_csv_and_json(tmp_path):
    rows = [{"ip": "203.0.113.9", "events": 40}]
    csv_path = tmp_path / "ips.csv"
    ioc_export.write_csv(csv_path, rows, ["ip", "events"])
    text = csv_path.read_text(encoding="utf-8")
    assert "ip,events" in text
    assert "203.0.113.9,40" in text

    json_path = tmp_path / "ips.json"
    ioc_export.write_json(json_path, {"ips": rows})
    assert '"203.0.113.9"' in json_path.read_text(encoding="utf-8")


def test_main_refuses_a_day_without_any_address(monkeypatch, tmp_path, capsys):
    import sys

    monkeypatch.setattr(ioc_export, "settings_from_environment", dict)
    monkeypatch.setattr(ioc_export, "run_nrql", lambda *a, **k: [])
    monkeypatch.setattr(sys, "argv", ["ioc_export.py", "--output", str(tmp_path)])

    assert ioc_export.main() == 2
    assert list(tmp_path.iterdir()) == []
    assert "no source address" in capsys.readouterr().err


def test_main_publishes_the_address_total(monkeypatch, tmp_path):
    import json
    import sys
    from datetime import UTC, datetime

    def run(query, **settings):
        if "FACET src_ip" in query:
            return [{"facet": "203.0.113.7", "events": 3}]
        if "uniqueCount(src_ip)" in query:
            return [{"total": 5}]
        return []

    monkeypatch.setattr(ioc_export, "settings_from_environment", dict)
    monkeypatch.setattr(ioc_export, "run_nrql", run)
    monkeypatch.setattr(sys, "argv", ["ioc_export.py", "--output", str(tmp_path)])

    assert ioc_export.main() == 0
    today = datetime.now(UTC).date().isoformat()
    payload = json.loads((tmp_path / f"ips-{today}.json").read_text())
    assert payload["count"] == 1
    assert payload["total_addresses"] == 5


def test_the_json_feeds_name_their_sensor(monkeypatch, tmp_path):
    import json
    import sys

    def run(query, **settings):
        if "FACET src_ip" in query:
            return [{"facet": "203.0.113.7", "events": 3}]
        return []

    monkeypatch.setattr(ioc_export, "settings_from_environment", dict)
    monkeypatch.setattr(ioc_export, "run_nrql", run)
    monkeypatch.setattr(
        sys,
        "argv",
        ["ioc_export.py", "--output", str(tmp_path), "--sensor", "arapuca-au-sydney-1"],
    )

    assert ioc_export.main() == 0
    for path in tmp_path.glob("*.json"):
        assert json.loads(path.read_text())["sensor"] == "arapuca-au-sydney-1"
    assert len(list(tmp_path.glob("*.json"))) == 2


def test_a_capped_address_query_is_split_into_exact_parts(monkeypatch):
    calls = []

    def run(query, **settings):
        calls.append(query)
        if "LIKE" not in query:
            return [{"facet": f"10.0.{i // 250}.{i % 250}", "events": 1} for i in range(5000)]
        if "LIKE '1%'" in query:
            return [{"facet": "198.51.100.7", "events": 2}, {"facet": "10.0.0.1", "events": 3}]
        if "LIKE '2%'" in query:
            return [{"facet": "203.0.113.9", "events": 4}]
        return []

    monkeypatch.setattr(ioc_export, "run_nrql", run)
    rows = ioc_export.collect_ips("1 day ago", {})
    assert {row["ip"]: row["events"] for row in rows} == {
        "198.51.100.x": 2,
        "10.0.0.x": 3,
        "203.0.113.x": 4,
    }
    assert len(calls) == 1 + len(ioc_export.ADDRESS_FIRST_CHARACTERS)


def test_a_part_that_still_reaches_the_cap_refuses_the_feed(monkeypatch, tmp_path, capsys):
    import sys

    full = [{"facet": "10.0.0.1", "events": 1}] * 5000
    monkeypatch.setattr(ioc_export, "settings_from_environment", dict)
    monkeypatch.setattr(ioc_export, "run_nrql", lambda query, **settings: full)
    monkeypatch.setattr(sys, "argv", ["ioc_export.py", "--output", str(tmp_path)])

    assert ioc_export.main() == 2
    assert list(tmp_path.iterdir()) == []
    assert "cut feed" in capsys.readouterr().err


def test_the_ip_feed_counts_only_attack_events():
    # A visitor who only fetched the fake page, or connected and left, is
    # not an indicator; auth attempts, commands, captures, channel
    # requests and decoy takes are. A bare http.request is not: only
    # one carrying a decoy counts.
    for query in (ioc_export.IPS_QUERY, ioc_export.IPS_TOTAL_QUERY):
        assert "event_type IN" in query
        assert "event_type = 'http.request' AND decoy IS NOT NULL" in query
        assert "ssh.session_start" not in query


def test_a_duplicate_verdict_row_does_not_erase_the_real_verdict(monkeypatch):
    samples = [{"facet": "a" * 64, "md5": "", "size_bytes": 1, "captures": 2, "first_seen": 1}]
    seen_queries = []

    def fake_run(query, **_):
        seen_queries.append(query)
        if "vt_lookup" in query:
            # The query itself must not let the duplicate row (0/0, no
            # label) win latest() over the real verdict.
            assert "vt_status != 'duplicate'" in query
            return [
                {
                    "facet": "a" * 64,
                    "detections": 40.0,
                    "engines": 70.0,
                    "label": "trojan.mirai",
                    "status": "ok",
                }
            ]
        return samples

    monkeypatch.setattr(ioc_export, "run_nrql", fake_run)
    out = ioc_export.collect_hashes("1 day ago", {"account_id": 1, "api_key": "k"})
    assert out[0]["vt_detections"] == 40
    assert out[0]["vt_label"] == "trojan.mirai"
    assert out[0]["vt_status"] == "ok"
    # Verdicts are cumulative: the lookup may predate the sample window.
    vt_query = next(q for q in seen_queries if "vt_lookup" in q)
    assert "90 days ago" in vt_query


def test_the_feed_includes_pure_http_and_channel_denied_attackers():
    # A scanner that only takes decoys over HTTP, and an SSH client that
    # only asks for a proxy channel, are attackers; a page fetch is not.
    for query in (ioc_export.IPS_QUERY, ioc_export.IPS_TOTAL_QUERY):
        assert "ssh.channel_denied" in query
        assert "http.request" in query
        assert "decoy IS NOT NULL" in query
        assert "ssh.session_start" not in query


def test_an_error_verdict_does_not_borrow_counts_from_an_older_ok(monkeypatch):
    samples = [{"facet": "a" * 64, "md5": "", "size_bytes": 1, "captures": 2, "first_seen": 1}]

    def fake_run(query, **_):
        if "vt_lookup" in query:
            return [
                {
                    "facet": "a" * 64,
                    "detections": 40.0,
                    "engines": 70.0,
                    "label": "trojan.mirai",
                    "status": "error",
                    "checked_at": 1_700_000_000_000,
                }
            ]
        return samples

    monkeypatch.setattr(ioc_export, "run_nrql", fake_run)
    out = ioc_export.collect_hashes("1 day ago", {"account_id": 1, "api_key": "k"})
    assert out[0]["vt_status"] == "error"
    assert out[0]["vt_detections"] is None
    assert out[0]["vt_label"] == ""
    assert out[0]["vt_checked_at"] == "2023-11-14T22:13:20Z"


def test_the_split_counts_each_address_once_under_case_insensitive_like(monkeypatch):
    # NRQL's LIKE ignores case: emulate that, with IPv6 addresses recorded in
    # both cases, and every address must come back once with its own figures.
    addresses = {"2a01:db8::1": 5, "2A01:DB8::2": 7, "fe80::1": 1, "10.0.0.1": 3}

    def run(query, **settings):
        if "LIKE" not in query:
            return [{"facet": f"10.9.{i // 250}.{i % 250}", "events": 1} for i in range(5000)]
        first = query.split("LIKE '")[1][0]
        return [
            {"facet": address, "events": events}
            for address, events in addresses.items()
            if address[0].lower() == first.lower()
        ]

    monkeypatch.setattr(ioc_export, "run_nrql", run)
    rows = ioc_export._address_rows("1 day ago", {})
    assert sorted(ioc_export.facet_of(row) for row in rows) == sorted(addresses)
    assert sum(row["events"] for row in rows) == sum(addresses.values())


def test_a_truncated_verdict_feed_is_refused(monkeypatch):
    def fake(query, **_kwargs):
        if "vt_lookup" in query:
            return [{"facet": f"{i:064x}"} for i in range(ioc_export.MAX_FACETS)]
        return []

    monkeypatch.setattr(ioc_export, "run_nrql", fake)
    try:
        ioc_export.collect_hashes("1 day ago", {"account_id": 1, "api_key": "k"})
    except ioc_export.FeedTruncated:
        pass
    else:
        raise AssertionError("a verdict feed at the facet cap must refuse")


def test_csv_cells_cannot_carry_a_formula(tmp_path):
    path = tmp_path / "feed.csv"
    ioc_export.write_csv(
        path,
        [{"network": "=2+5", "country": "+FR"}, {"network": "@SUM(A1)", "country": "-x"}],
        ["network", "country"],
    )
    text = path.read_text()
    assert "'=2+5" in text and "'+FR" in text and "'@SUM(A1)" in text and "'-x" in text
