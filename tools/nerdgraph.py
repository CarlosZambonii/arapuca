"""Minimal New Relic NerdGraph client.

Shared by the IoC export and the weekly report. Deliberately small: one
function that runs an NRQL query and returns rows, plus the error handling
that matters when this runs unattended on a schedule.
"""

from __future__ import annotations

import ipaddress
import os
import random
import re
import sys
import time
from typing import Any, NotRequired, TypedDict

import requests

US_ENDPOINT = "https://api.newrelic.com/graphql"
DEFAULT_SENSOR = "arapuca-sa-saopaulo-1"
# Names a sensor reported under before it was given its canonical one. The
# Sao Paulo sensor sent sensor = 'arapuca' until 7 December 2026; without
# the alias every 30 day figure would restart at the rename.
SENSOR_ALIASES: dict[str, tuple[str, ...]] = {DEFAULT_SENSOR: ("arapuca",)}
# The same rule as sensor_name in the daemon's configuration. The name is
# spliced into NRQL, so nothing outside this set may reach a query.
SENSOR_NAME = re.compile(r"[A-Za-z0-9][A-Za-z0-9_-]{0,127}")


def aliases_for(sensor: str) -> tuple[str, ...]:
    """Older names the sensor reported under.

    ARAPUCA_SENSOR_ALIASES, a comma separated list, names them for a sensor
    this file does not know, such as a second one renamed after it started
    shipping. It adds to the built-in list and does not replace it.
    """
    extra = tuple(
        name.strip()
        for name in os.environ.get("ARAPUCA_SENSOR_ALIASES", "").split(",")
        if name.strip()
    )
    for name in extra:
        if not SENSOR_NAME.fullmatch(name):
            raise ValueError("invalid sensor alias in ARAPUCA_SENSOR_ALIASES")
    names = [*SENSOR_ALIASES.get(sensor, ()), *extra]
    return tuple(dict.fromkeys(name for name in names if name != sensor))


EU_ENDPOINT = "https://api.eu.newrelic.com/graphql"


def exclusion_clause() -> str:
    """NRQL keeping the operator's own addresses out of every export.

    ARAPUCA_EXCLUDED_SOURCES is a comma separated list of addresses and
    IPv4 networks on octet boundaries (/8, /16, /24): the operator testing
    from home, a researcher given the address, a monitoring probe. Without
    it those visitors are published in the IoC feed and on the live page
    as attackers, masked but with country, network and timestamps.

    Only shapes that translate exactly to NRQL are accepted; anything else
    is refused loudly rather than silently ignored, because an exclusion
    that does not exclude is worse than none. Events with no source
    address are kept: they are lifecycle and verdicts, not visitors."""
    if (
        "ARAPUCA_EXCLUDED_SOURCES" in os.environ
        and not os.environ["ARAPUCA_EXCLUDED_SOURCES"].strip()
    ):
        # Set but empty: the secret was created empty, or the workflow
        # passed an unset secret through. Either way the operator
        # believes addresses are excluded and none are, which publishes
        # the access path the list exists to hide. Unset is the only
        # spelling of "no exclusions".
        raise ValueError("ARAPUCA_EXCLUDED_SOURCES is set but empty; unset it for no exclusions")
    entries = [
        entry.strip()
        for entry in os.environ.get("ARAPUCA_EXCLUDED_SOURCES", "").split(",")
        if entry.strip()
    ]
    conditions: list[str] = []
    for entry in entries:
        try:
            # Strict: 198.51.100.7/24 written for one address silently
            # widened to the whole /24. A network must be written as
            # its network address, so the widening is a choice the
            # operator can see in what they typed.
            network = ipaddress.ip_network(entry, strict=True)
        except ValueError as error:
            raise ValueError(f"invalid entry in ARAPUCA_EXCLUDED_SOURCES: {entry!r}") from error
        if network.num_addresses == 1:
            address = network.network_address
            # Every form the sensor can record the address in: the
            # canonical text inet_ntop produces, the expanded IPv6 an
            # entry may be written in, the upper case forms, and the
            # IPv4-mapped forms an HTTP event can carry (dotted, hex
            # and expanded). Comparing one spelling excluded only the
            # events that happened to use it.
            forms = {str(address)}
            mapped = address.ipv4_mapped if isinstance(address, ipaddress.IPv6Address) else None
            v4 = (
                mapped
                if mapped is not None
                else (address if isinstance(address, ipaddress.IPv4Address) else None)
            )
            if isinstance(address, ipaddress.IPv6Address):
                forms.add(address.exploded)
                forms.add(str(address).upper())
                forms.add(address.exploded.upper())
            if v4 is not None:
                octets = [int(part) for part in str(v4).split(".")]
                hex_pair = f"{octets[0] * 256 + octets[1]:04x}:{octets[2] * 256 + octets[3]:04x}"
                forms.update(
                    {
                        str(v4),
                        f"::ffff:{v4}",
                        f"::FFFF:{v4}",
                        f"::ffff:{hex_pair}",
                        f"::FFFF:{hex_pair.upper()}",
                        f"0000:0000:0000:0000:0000:ffff:{hex_pair}",
                        f"0000:0000:0000:0000:0000:FFFF:{hex_pair.upper()}",
                    }
                )
            conditions.extend(f"src_ip != '{form}'" for form in sorted(forms))
        elif isinstance(network, ipaddress.IPv4Network) and network.prefixlen in (8, 16, 24):
            prefix_octets = str(network.network_address).split(".")[: network.prefixlen // 8]
            prefix = ".".join(prefix_octets)
            conditions.append(f"src_ip NOT LIKE '{prefix}.%'")
            conditions.append(f"src_ip NOT LIKE '::ffff:{prefix}.%'")
            conditions.append(f"src_ip NOT LIKE '::FFFF:{prefix}.%'")
        else:
            raise ValueError(
                f"unsupported entry in ARAPUCA_EXCLUDED_SOURCES: {entry!r} "
                "(use an address, or an IPv4 /8, /16 or /24 written as its "
                "network address)"
            )
    if not conditions:
        return ""
    joined = " AND ".join(conditions)
    return f" AND (src_ip IS NULL OR src_ip = '' OR ({joined}))"


_QUERY = """
query($accountId: Int!, $nrql: Nrql!) {
  actor {
    account(id: $accountId) {
      nrql(query: $nrql, timeout: 60) {
        results
      }
    }
  }
}
"""


class NerdGraphError(RuntimeError):
    """Raised when the API cannot be reached or refuses the query."""


def _printable(text: str, limit: int = 200) -> str:
    """Text safe to print in a public CI log: one line, no control bytes."""
    cleaned = "".join(ch if ch.isprintable() else " " for ch in text)
    return " ".join(cleaned.split())[:limit]


def _messages(errors: Any) -> str:
    """The `message` of each GraphQL error, and nothing else they carry.

    An error object can hold the query and its variables, which a public
    workflow log should not repeat; the message is what says what failed.
    """
    if not isinstance(errors, list):
        return "malformed error list"
    messages = [
        _printable(str(error.get("message", ""))) for error in errors if isinstance(error, dict)
    ]
    return "; ".join(message for message in messages if message) or "no message given"


def _backoff(attempt: int) -> float:
    """Exponential, with jitter, so scheduled jobs that failed together do not
    retry together."""
    return float(2**attempt) * random.uniform(0.5, 1.5)


class ApiSettings(TypedDict):
    """Everything run_nrql needs to reach the account.

    A TypedDict rather than three loose values, so `run_nrql(query, **api)`
    is checked rather than taking whatever the caller happened to assemble.
    """

    account_id: int
    api_key: str
    region: str
    sensor: NotRequired[str]


def endpoint_for(region: str) -> str:
    """The endpoint for a region, refusing anything unrecognised.

    A typo used to fall back to US, so an EU account queried the wrong
    endpoint forever and the export failed (or worse, read another
    account's shape) with nothing naming the cause."""
    normalised = region.strip().upper()
    if normalised == "EU":
        return EU_ENDPOINT
    if normalised == "US":
        return US_ENDPOINT
    raise ValueError(f"unknown NEW_RELIC_REGION {region!r}: expected US or EU")


def run_nrql(
    nrql: str,
    *,
    account_id: int,
    api_key: str,
    region: str = "US",
    attempts: int = 3,
    sensor: str | None = None,
) -> list[dict[str, Any]]:
    """Run one NRQL query and return its rows.

    Retries on transport errors, on 429 and on 5xx, because this runs on a
    schedule with nobody watching and a transient failure should not
    produce an empty feed. Other 4xx are not retried: a bad key or a bad
    query will not fix itself. Redirects are not followed: requests
    resends the API-Key header to the redirect target, so a moved or
    spoofed endpoint would collect the key.
    """
    if sensor is not None:
        if not SENSOR_NAME.fullmatch(sensor):
            raise ValueError("invalid sensor name")
        scope = "logtype = 'arapuca'"
        if scope not in nrql:
            raise ValueError("sensor filtering requires an Arapuca query")
        names = (sensor, *aliases_for(sensor))
        if len(names) == 1:
            condition = f"sensor = '{sensor}'"
        else:
            condition = "sensor IN (" + ", ".join(f"'{name}'" for name in names) + ")"
        nrql = nrql.replace(scope, f"{scope} AND {condition}", 1)
    clause = exclusion_clause()
    if clause:
        scope = "logtype = 'arapuca'"
        if scope not in nrql:
            raise ValueError("source exclusion requires an Arapuca query")
        nrql = nrql.replace(scope, scope + clause, 1)
    payload = {"query": _QUERY, "variables": {"accountId": account_id, "nrql": nrql}}
    headers = {"API-Key": api_key, "Content-Type": "application/json"}

    last_error: Exception | None = None
    for attempt in range(1, attempts + 1):
        try:
            response = requests.post(
                endpoint_for(region),
                json=payload,
                headers=headers,
                timeout=90,
                allow_redirects=False,
            )
        except requests.RequestException as error:  # network level
            last_error = error
            if attempt < attempts:
                time.sleep(_backoff(attempt))
            continue

        if response.status_code == 429:
            last_error = NerdGraphError("NerdGraph returned 429 (rate limited)")
            if attempt < attempts:
                retry_after = response.headers.get("Retry-After", "")
                delay = float(retry_after) if retry_after.isdigit() else _backoff(attempt)
                time.sleep(min(delay, 60.0))
            continue
        if 300 <= response.status_code < 400:
            raise NerdGraphError(
                f"NerdGraph answered with a redirect ({response.status_code}), "
                "which is not followed with the API key"
            )
        if 400 <= response.status_code < 500:
            try:
                detail = _messages(response.json().get("errors"))
            except (ValueError, AttributeError):
                detail = _printable(response.text)
            raise NerdGraphError(
                f"NerdGraph refused the request ({response.status_code}): {detail}"
            )
        if response.status_code >= 500:
            last_error = NerdGraphError(f"NerdGraph returned {response.status_code}")
            if attempt < attempts:
                time.sleep(_backoff(attempt))
            continue

        try:
            body = response.json()
        except ValueError as error:
            raise NerdGraphError("NerdGraph answered with something that is not JSON") from error

        if not isinstance(body, dict):
            raise NerdGraphError(f"unexpected response shape, top level: {type(body).__name__}")
        # GraphQL reports query errors with a 200, so the status code alone
        # is not enough to know the query worked.
        if body.get("errors"):
            raise NerdGraphError(f"NerdGraph query failed: {_messages(body['errors'])}")

        try:
            return body["data"]["actor"]["account"]["nrql"]["results"] or []
        except (KeyError, TypeError, AttributeError) as error:
            # The keys only: the body could hold results, and this is a log.
            keys = sorted(body) if isinstance(body, dict) else type(body).__name__
            raise NerdGraphError(f"unexpected response shape, top level: {keys}") from error

    raise NerdGraphError(f"NerdGraph unreachable after {attempts} attempts: {last_error}")


def settings_from_environment() -> ApiSettings:
    """Read account, key and region from the environment.

    Exits with a clear message rather than a traceback: this runs in CI and
    a traceback in a scheduled job teaches nobody anything.
    """
    account = os.environ.get("NEW_RELIC_ACCOUNT_ID", "")
    key = os.environ.get("NEW_RELIC_API_KEY", "")
    region = os.environ.get("NEW_RELIC_REGION", "US")

    missing = [
        name
        for name, value in (
            ("NEW_RELIC_ACCOUNT_ID", account),
            ("NEW_RELIC_API_KEY", key),
        )
        if not value
    ]
    if missing:
        print(f"missing required environment: {', '.join(missing)}", file=sys.stderr)
        raise SystemExit(2)

    try:
        endpoint_for(region)
    except ValueError as error:
        print(str(error), file=sys.stderr)
        raise SystemExit(2) from None
    try:
        return {"account_id": int(account), "api_key": key, "region": region}
    except ValueError:
        print("NEW_RELIC_ACCOUNT_ID must be a number", file=sys.stderr)
        raise SystemExit(2) from None
