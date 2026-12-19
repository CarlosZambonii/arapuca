"""The NerdGraph client: endpoint choice, environment parsing, and the retry
and error handling that only ever runs unattended on a schedule."""

import pytest

import nerdgraph


def test_endpoint_defaults_to_us_and_is_case_insensitive():
    assert nerdgraph.endpoint_for("US") == nerdgraph.US_ENDPOINT
    assert nerdgraph.endpoint_for("us") == nerdgraph.US_ENDPOINT
    assert nerdgraph.endpoint_for("EU") == nerdgraph.EU_ENDPOINT
    assert nerdgraph.endpoint_for("eu") == nerdgraph.EU_ENDPOINT
    # Anything unrecognised is refused: a typo silently querying the US
    # endpoint for an EU account fails forever with nothing naming it.
    with pytest.raises(ValueError, match="REGION"):
        nerdgraph.endpoint_for("mars")


def test_settings_reads_the_environment(monkeypatch):
    monkeypatch.setenv("NEW_RELIC_ACCOUNT_ID", "8434342")
    monkeypatch.setenv("NEW_RELIC_API_KEY", "secret")
    monkeypatch.setenv("NEW_RELIC_REGION", "EU")
    settings = nerdgraph.settings_from_environment()
    assert settings == {"account_id": 8434342, "api_key": "secret", "region": "EU"}


def test_settings_region_defaults_to_us(monkeypatch):
    monkeypatch.setenv("NEW_RELIC_ACCOUNT_ID", "1")
    monkeypatch.setenv("NEW_RELIC_API_KEY", "k")
    monkeypatch.delenv("NEW_RELIC_REGION", raising=False)
    assert nerdgraph.settings_from_environment()["region"] == "US"


def test_settings_exits_cleanly_when_a_variable_is_missing(monkeypatch):
    monkeypatch.delenv("NEW_RELIC_ACCOUNT_ID", raising=False)
    monkeypatch.setenv("NEW_RELIC_API_KEY", "k")
    # A traceback in a scheduled job teaches nobody anything; a SystemExit with
    # a message is the contract.
    with pytest.raises(SystemExit):
        nerdgraph.settings_from_environment()


def test_settings_rejects_a_non_numeric_account(monkeypatch):
    monkeypatch.setenv("NEW_RELIC_ACCOUNT_ID", "not-a-number")
    monkeypatch.setenv("NEW_RELIC_API_KEY", "k")
    with pytest.raises(SystemExit):
        nerdgraph.settings_from_environment()


class _Response:
    def __init__(self, status_code, body):
        self.status_code = status_code
        self._body = body
        self.text = str(body)
        self.headers = {}

    def json(self):
        return self._body


def test_run_nrql_returns_rows(monkeypatch):
    rows = [{"facet": "FR", "count": 7}]
    body = {"data": {"actor": {"account": {"nrql": {"results": rows}}}}}
    monkeypatch.setattr(nerdgraph.requests, "post", lambda *a, **k: _Response(200, body))
    assert nerdgraph.run_nrql("SELECT 1", account_id=1, api_key="k") == rows


def test_run_nrql_scopes_the_query_to_the_requested_sensor(monkeypatch):
    def post(*args, **kwargs):
        assert kwargs["json"]["variables"]["nrql"] == (
            "SELECT count(*) FROM Log WHERE logtype = 'arapuca' "
            "AND sensor = 'arapuca-au-sydney-1' SINCE 1 day ago"
        )
        return _Response(200, {"data": {"actor": {"account": {"nrql": {"results": []}}}}})

    monkeypatch.setattr(nerdgraph.requests, "post", post)
    nerdgraph.run_nrql(
        "SELECT count(*) FROM Log WHERE logtype = 'arapuca' SINCE 1 day ago",
        account_id=1,
        api_key="k",
        sensor="arapuca-au-sydney-1",
    )


def test_run_nrql_includes_the_names_a_sensor_reported_under_before(monkeypatch):
    def post(*args, **kwargs):
        assert kwargs["json"]["variables"]["nrql"] == (
            "SELECT count(*) FROM Log WHERE logtype = 'arapuca' "
            "AND sensor IN ('arapuca-sa-saopaulo-1', 'arapuca') SINCE 1 day ago"
        )
        return _Response(200, {"data": {"actor": {"account": {"nrql": {"results": []}}}}})

    monkeypatch.setattr(nerdgraph.requests, "post", post)
    nerdgraph.run_nrql(
        "SELECT count(*) FROM Log WHERE logtype = 'arapuca' SINCE 1 day ago",
        account_id=1,
        api_key="k",
        sensor="arapuca-sa-saopaulo-1",
    )


def test_aliases_come_from_the_environment_as_well(monkeypatch):
    # The variable belongs to the run, which queries one sensor. The sensor's
    # own name and repeats are dropped; the built-in aliases are kept.
    monkeypatch.setenv("ARAPUCA_SENSOR_ALIASES", " old-name , arapuca-au-sydney-1,old-name")
    assert nerdgraph.aliases_for("arapuca-au-sydney-1") == ("old-name",)
    monkeypatch.setenv("ARAPUCA_SENSOR_ALIASES", "old-name")
    assert nerdgraph.aliases_for("arapuca-sa-saopaulo-1") == ("arapuca", "old-name")


def test_an_alias_that_could_change_the_query_is_refused(monkeypatch):
    monkeypatch.setenv("ARAPUCA_SENSOR_ALIASES", "x') OR true OR ('")
    with pytest.raises(ValueError):
        nerdgraph.aliases_for("arapuca-au-sydney-1")


def test_run_nrql_raises_on_a_graphql_error_under_a_200(monkeypatch):
    # GraphQL reports query errors with a 200, so the status code is not enough.
    body = {"errors": [{"message": "bad query"}]}
    monkeypatch.setattr(nerdgraph.requests, "post", lambda *a, **k: _Response(200, body))
    with pytest.raises(nerdgraph.NerdGraphError):
        nerdgraph.run_nrql("SELECT bad", account_id=1, api_key="k")


def test_run_nrql_does_not_retry_a_4xx(monkeypatch):
    calls = {"n": 0}

    def post(*args, **kwargs):
        calls["n"] += 1
        return _Response(401, "unauthorised")

    monkeypatch.setattr(nerdgraph.requests, "post", post)
    with pytest.raises(nerdgraph.NerdGraphError):
        nerdgraph.run_nrql("SELECT 1", account_id=1, api_key="bad", attempts=3)
    # A bad key will not fix itself, so it is asked exactly once.
    assert calls["n"] == 1


def test_run_nrql_retries_a_5xx_then_succeeds(monkeypatch):
    calls = {"n": 0}
    rows = [{"facet": "x"}]
    ok = {"data": {"actor": {"account": {"nrql": {"results": rows}}}}}

    def post(*args, **kwargs):
        calls["n"] += 1
        return _Response(500, "boom") if calls["n"] == 1 else _Response(200, ok)

    monkeypatch.setattr(nerdgraph.requests, "post", post)
    monkeypatch.setattr(nerdgraph.time, "sleep", lambda *_: None)  # no real backoff
    assert nerdgraph.run_nrql("SELECT 1", account_id=1, api_key="k", attempts=3) == rows
    assert calls["n"] == 2


def test_errors_print_only_their_messages(monkeypatch):
    body = {"errors": [{"message": "bad\x1bquery", "extensions": {"nrql": "SELECT secret"}}]}
    monkeypatch.setattr(nerdgraph.requests, "post", lambda *a, **k: _Response(200, body))
    with pytest.raises(nerdgraph.NerdGraphError) as raised:
        nerdgraph.run_nrql("SELECT 1", account_id=1, api_key="k")
    assert "bad query" in str(raised.value)
    assert "secret" not in str(raised.value)


def test_an_unexpected_shape_names_keys_not_values(monkeypatch):
    body = {"data": {"rows": ["203.0.113.5"]}}
    monkeypatch.setattr(nerdgraph.requests, "post", lambda *a, **k: _Response(200, body))
    with pytest.raises(nerdgraph.NerdGraphError) as raised:
        nerdgraph.run_nrql("SELECT 1", account_id=1, api_key="k")
    assert "203.0.113.5" not in str(raised.value)


def test_backoff_is_jittered_and_skipped_after_the_last_attempt(monkeypatch):
    sleeps = []
    monkeypatch.setattr(nerdgraph.time, "sleep", sleeps.append)
    monkeypatch.setattr(nerdgraph.requests, "post", lambda *a, **k: _Response(503, {}))
    with pytest.raises(nerdgraph.NerdGraphError):
        nerdgraph.run_nrql("SELECT 1", account_id=1, api_key="k", attempts=3)
    assert len(sleeps) == 2
    assert 1.0 <= sleeps[0] <= 3.0 and 2.0 <= sleeps[1] <= 6.0


def test_excluded_sources_are_filtered_out_of_every_query(monkeypatch):
    monkeypatch.setenv("ARAPUCA_EXCLUDED_SOURCES", "203.0.113.7, 198.51.100.0/24")
    clause = nerdgraph.exclusion_clause()
    assert "src_ip != '203.0.113.7'" in clause
    assert "src_ip NOT LIKE '198.51.100.%'" in clause
    # Events with no source address (lifecycle, verdicts) are not excluded.
    assert "src_ip IS NULL" in clause


def test_an_unsupported_exclusion_is_refused_not_ignored(monkeypatch):
    monkeypatch.setenv("ARAPUCA_EXCLUDED_SOURCES", "203.0.113.0/25")
    with pytest.raises(ValueError, match="ARAPUCA_EXCLUDED_SOURCES"):
        nerdgraph.exclusion_clause()
    monkeypatch.setenv("ARAPUCA_EXCLUDED_SOURCES", "not-an-ip")
    with pytest.raises(ValueError, match="ARAPUCA_EXCLUDED_SOURCES"):
        nerdgraph.exclusion_clause()


def test_an_exclusion_network_must_be_written_as_its_network_address(monkeypatch):
    # 198.51.100.7/24 silently widened to the whole /24, excluding 254
    # addresses the operator never named.
    monkeypatch.setenv("ARAPUCA_EXCLUDED_SOURCES", "198.51.100.7/24")
    with pytest.raises(ValueError, match="ARAPUCA_EXCLUDED_SOURCES"):
        nerdgraph.exclusion_clause()


def test_exclusions_cover_the_forms_the_sensor_can_record(monkeypatch):
    monkeypatch.setenv(
        "ARAPUCA_EXCLUDED_SOURCES", "203.0.113.7, 2001:0db8:0000:0000:0000:0000:0000:0001"
    )
    clause = nerdgraph.exclusion_clause()
    # The IPv4-mapped form an HTTP event can carry, and the canonical
    # compressed IPv6 the sensor records, from an expanded entry.
    assert "src_ip != '::ffff:203.0.113.7'" in clause
    assert "src_ip != '2001:db8::1'" in clause
    assert "2001:0db8:0000" in clause


def test_a_region_typo_is_refused_not_silently_us():
    with pytest.raises(ValueError, match="REGION"):
        nerdgraph.endpoint_for("mars")
    with pytest.raises(ValueError, match="REGION"):
        nerdgraph.endpoint_for("UE")


def test_a_redirect_is_not_followed_with_the_api_key(monkeypatch):
    seen = {}

    def post(url, **kwargs):
        seen.update(kwargs)
        return _Response(302, {})

    monkeypatch.setattr(nerdgraph.requests, "post", post)
    with pytest.raises(nerdgraph.NerdGraphError, match="302"):
        nerdgraph.run_nrql("SELECT 1", account_id=1, api_key="k")
    assert seen.get("allow_redirects") is False


def test_a_list_body_is_a_clean_error(monkeypatch):
    monkeypatch.setattr(nerdgraph.requests, "post", lambda *a, **k: _Response(200, [1, 2]))
    with pytest.raises(nerdgraph.NerdGraphError, match="unexpected"):
        nerdgraph.run_nrql("SELECT 1", account_id=1, api_key="k")


def test_429_is_retried(monkeypatch):
    calls = []
    ok = {
        "data": {"actor": {"account": {"nrql": {"results": [{"count": 1}]}}}},
    }

    def post(url, **kwargs):
        calls.append(url)
        return _Response(429, {}) if len(calls) == 1 else _Response(200, ok)

    monkeypatch.setattr(nerdgraph.requests, "post", post)
    monkeypatch.setattr(nerdgraph.time, "sleep", lambda _s: None)
    assert nerdgraph.run_nrql("SELECT 1", account_id=1, api_key="k") == [{"count": 1}]
    assert len(calls) == 2


def test_operator_exclusion_covers_mapped_upper_and_expanded_forms(monkeypatch):
    monkeypatch.setenv("ARAPUCA_EXCLUDED_SOURCES", "198.51.100.7")
    clause = nerdgraph.exclusion_clause()
    for form in (
        "198.51.100.7",
        "::ffff:198.51.100.7",
        "::FFFF:198.51.100.7",
        "::ffff:c633:6407",
        "0000:0000:0000:0000:0000:ffff:c633:6407",
        "0000:0000:0000:0000:0000:FFFF:C633:6407",
    ):
        assert f"src_ip != '{form}'" in clause, form
    monkeypatch.setenv("ARAPUCA_EXCLUDED_SOURCES", "::ffff:198.51.100.7")
    clause = nerdgraph.exclusion_clause()
    assert "src_ip != '198.51.100.7'" in clause


def test_an_excluded_sources_variable_set_but_empty_is_loud(monkeypatch):
    monkeypatch.setenv("ARAPUCA_EXCLUDED_SOURCES", "  ")
    with pytest.raises(ValueError, match="ARAPUCA_EXCLUDED_SOURCES"):
        nerdgraph.exclusion_clause()
