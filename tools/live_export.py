#!/usr/bin/env python3
"""Export the public live view of the honeypot.

Reads the sensor's own telemetry back out of New Relic through NerdGraph and
writes web/data/live.json, which the public page renders. The New Relic key
stays here, in CI, and never reaches a browser: a page that queried the API
directly would hand every visitor read access to the whole account.

The page is a public invitation to attack the sensor, so what it publishes is
aggregated and filtered:

  * Source addresses are shown with the last octet masked. An attacker can
    still recognise their own attempt, and a bystander is not named.
  * A common password is shown only once MIN_SOURCES_FOR_PASSWORD distinct
    addresses have sent it. A password one visitor tried is that visitor's guess, and it
    is not published as the sensor's finding until it is part of a spray.
  * A command is rebuilt from fixed lists of names, flags and system paths.
    Anything else an attacker typed becomes a placeholder such as <url>.
  * Uncommon usernames are withheld.
  * Nothing identifies the operator's own access path.
"""

from __future__ import annotations

import argparse
import ipaddress
import json
import math
import os
import pathlib
import re
import sys
import time
from collections.abc import Callable
from concurrent.futures import ThreadPoolExecutor
from datetime import UTC, datetime
from typing import Any

sys.path.insert(0, str(pathlib.Path(__file__).parent))
from nerdgraph import DEFAULT_SENSOR, ApiSettings, run_nrql, settings_from_environment

SCOPE = "logtype = 'arapuca' AND event_type != 'honeypot.lifecycle'"

# The events that make an address an attacker rather than a visitor. A
# session start or an HTTP page fetch is a visit, and the showcase page
# invites visits; an auth attempt, a command, a login attempt or a capture
# is the attack. The IoC feed and the origin map count only these. The
# operator's own addresses are excluded from every query by
# ARAPUCA_EXCLUDED_SOURCES (see nerdgraph.exclusion_clause).
ATTACK_EVENTS = (
    "'ssh.auth_attempt', 'telnet.auth_attempt', 'ssh.command', "
    "'telnet.command', 'http.login_attempt', 'capture.download'"
)
# The whole attack test, not only the event list: an SSH client that
# only asks for a proxy channel, and an HTTP scanner that only takes
# decoy files, never produce an event in the list above and used to
# vanish from the feed and the map. A plain http.request stays out:
# fetching the fake page is the visit the showcase invites, and the
# decoy detail is what separates taking the bait from looking at it.
ATTACK_CLAUSE = (
    f"(event_type IN ({ATTACK_EVENTS}) OR event_type = 'ssh.channel_denied' "
    "OR (event_type = 'http.request' AND decoy IS NOT NULL))"
)

# Distinct source addresses that must have tried a password before the page
# shows it. One address is one visitor's guess; several is a spray.
MIN_SOURCES_FOR_PASSWORD = 5
PUBLIC_PASSWORDS = frozenset(
    {
        "1234",
        "12345",
        "123456",
        "123456789",
        "admin",
        "admin123",
        "guest",
        "password",
        "qwerty",
        "root",
        "support",
        "toor",
        "user",
    }
)

# The names the honeypot's own fake shells answer: the vocabulary
# of src/ssh/command_registry.cpp, src/telnet/busybox_applets.cpp and
# src/telnet/device_applets.cpp, plus the bare words a Telnet bot types
# while finding a shell (enable, system, shell). A name outside it is shown
# as <program>: it is either an attacker's own binary or a typo, and neither
# belongs on a public page.
PUBLIC_COMMANDS = frozenset(
    {
        "apt",
        "apt-get",
        "awk",
        "basename",
        "busybox",
        "cat",
        "cd",
        "chattr",
        "chmod",
        "chown",
        "cp",
        "crontab",
        "curl",
        "cxt",
        "date",
        "df",
        "dir",
        "dirname",
        "du",
        "echo",
        "egrep",
        "enable",
        "env",
        "exit",
        "export",
        "expr",
        "fgrep",
        "find",
        "free",
        "ftpget",
        "grep",
        "head",
        "history",
        "hostname",
        "htop",
        "id",
        "ifconfig",
        "init",
        "ip",
        "ln",
        "logout",
        "ls",
        "lsattr",
        "lscpu",
        "md5sum",
        "mkdir",
        "mount",
        "mv",
        "netstat",
        "nproc",
        "printenv",
        "ps",
        "pwd",
        "rm",
        "rmdir",
        "sed",
        "seq",
        "service",
        "sh",
        "sha256sum",
        "shell",
        "ss",
        "su",
        "sudo",
        "system",
        "systemctl",
        "tail",
        "tar",
        "tee",
        "telnetd",
        "tftp",
        "top",
        "touch",
        "tr",
        "uname",
        "uname -a",
        "uname -m",
        "uniq",
        "uptime",
        "v",
        "w",
        "wget",
        "whereis",
        "which",
        "who",
        "whoami",
    }
)
PUBLIC_USERNAMES = frozenset({"admin", "guest", "root", "support", "user"})


# What may follow a command, word for word. Everything here is generic: a flag,
# a mode or a path every Linux system has. A word that is not on one of these
# lists never reaches the page, whatever it looks like.
PUBLIC_FLAGS = frozenset(
    [
        "-a",
        "-al",
        "-aux",
        "-c",
        "-d",
        "-e",
        "-ef",
        "-en",
        "-f",
        "-fr",
        "-g",
        "-h",
        "-i",
        "-k",
        "-l",
        "-la",
        "-lh",
        "-L",
        "-m",
        "-maxdepth",
        "-n",
        "-name",
        "-ne",
        "-o",
        "-O",
        "-O-",
        "-p",
        "-perm",
        "-q",
        "-qO-",
        "-r",
        "-R",
        "-rf",
        "-s",
        "-sS",
        "-t",
        "-T",
        "-type",
        "-u",
        "-v",
        "-x",
        "-xzf",
        "--help",
        "--version",
    ]
)
PUBLIC_WORDS = frozenset(
    [
        "+x",
        "f",
        "d",
        "644",
        "700",
        "755",
        "777",
        "0755",
        "0777",
        "a+x",
        "u+x",
        "aux",
        "start",
        "stop",
        "restart",
        "status",
        "enable",
        "disable",
    ]
)
PUBLIC_PATHS = frozenset(
    [
        "/",
        ".",
        "..",
        "~",
        "~/.ssh",
        "/bin",
        "/bin/bash",
        "/bin/busybox",
        "/bin/sh",
        "/boot",
        "/data",
        "/data/local/tmp",
        "/dev",
        "/dev/null",
        "/dev/shm",
        "/etc",
        "/etc/crontab",
        "/etc/hosts",
        "/etc/init.d",
        "/etc/issue",
        "/etc/os-release",
        "/etc/passwd",
        "/etc/resolv.conf",
        "/etc/shadow",
        "/home",
        "/lib",
        "/media",
        "/mnt",
        "/opt",
        "/proc",
        "/proc/cpuinfo",
        "/proc/meminfo",
        "/proc/mounts",
        "/proc/net/tcp",
        "/proc/self/exe",
        "/proc/self/maps",
        "/proc/version",
        "/root",
        "/root/.ssh",
        "/run",
        "/sbin",
        "/sys",
        "/tmp",
        "/usr",
        "/usr/bin",
        "/usr/local/bin",
        "/usr/sbin",
        "/var",
        "/var/log",
        "/var/run",
        "/var/spool/cron",
        "/var/tmp",
    ]
)
# After one of these the next word is a command again.
SHELL_BREAKS = frozenset(
    [
        ";",
        "&&",
        "||",
        "|",
        "&",
        "(",
        ")",
        "{",
        "}",
        "!",
        "if",
        "then",
        "else",
        "elif",
        "do",
        "while",
        "until",
    ]
)
SHELL_WORDS = SHELL_BREAKS | frozenset([">", ">>", "<", "<<", "fi", "done", "for", "in"])
COMMAND_PREFIXES = frozenset({"busybox", "sudo"})
# A bare word after one of these is the name of a file.
FILE_COMMANDS = frozenset(
    [
        "cat",
        "cd",
        "chattr",
        "chmod",
        "chown",
        "cp",
        "head",
        "ln",
        "ls",
        "md5sum",
        "mkdir",
        "mv",
        "rm",
        "rmdir",
        "sh",
        "tail",
        "tar",
        "touch",
    ]
)

# Bounds on one line: what is read of it, and how many words are shown.
MAX_COMMAND_READ = 4096
MAX_COMMAND_WORDS = 24

_PLACEHOLDER = re.compile(r"<(?:program|url|ip|number|variable|path|file|text)>")
_WORD = re.compile(
    r"""&&|\|\||>>|<<|[;|&<>()\n]|(?:"(?:\\.|[^"\\])*"|'[^']*'|\\.|[^\s;|&<>()"'\\]|["'\\])+""",
    re.DOTALL,
)


def _public_argument(word: str, names_a_file: bool) -> str:
    """One word after a command: itself if it is on a list, or what it was."""
    if word in PUBLIC_FLAGS or word in PUBLIC_WORDS or word in PUBLIC_PATHS:
        return word
    if len(word) > 1 and word.rstrip("/") in PUBLIC_PATHS:
        return word.rstrip("/")
    if re.match(r"[A-Za-z][A-Za-z0-9+.-]*://", word):
        return "<url>"
    if re.fullmatch(r"\d{1,3}(?:\.\d{1,3}){3}(?::\d+)?", word):
        return "<ip>"
    if re.fullmatch(r"\d+", word):
        return "<number>"
    if re.fullmatch(r"/proc/(?:\d+|\$\w+|\$\{\w+\})/exe", word):
        return "/proc/<number>/exe"
    if re.fullmatch(r"\$\{?\w+\}?", word):
        return "<variable>"
    if word[0] in "\"'" or "=" in word:
        return "<text>"
    if "/" in word:
        return "<path>"
    return "<file>" if names_a_file or "." in word else "<text>"


def public_command(value: str) -> str:
    """The command as the page may show it.

    Built up from the lists above rather than cut down from what was typed:
    a word is published only when it equals one of ours, so a password, an
    address or a file name an attacker sent has no way through.
    """
    if not value or value == "(empty)":
        return value
    shown: list[str] = []
    expects_command = True
    command = ""
    for word in _WORD.findall(value[:MAX_COMMAND_READ]):
        if word == "\n":
            word = ";"
        if word in SHELL_WORDS:
            item = word
            expects_command = word in SHELL_BREAKS
        elif expects_command:
            name = word.rsplit("/", 1)[-1]
            known = name in PUBLIC_COMMANDS
            item = name if known else "<program>"
            expects_command = known and name in COMMAND_PREFIXES
            command = item
        else:
            after = shown[-1]
            names_a_file = after in ("-O", ">", ">>") or command in FILE_COMMANDS
            item = _public_argument(word, names_a_file)
        # A run of the same placeholder says it once.
        if shown and shown[-1] == item and _PLACEHOLDER.fullmatch(item):
            continue
        if len(shown) == MAX_COMMAND_WORDS:
            shown.append("...")
            break
        shown.append(item)
    return " ".join(shown).replace(" ;", ";") or "[command withheld]"


def public_username(value: str) -> str:
    if value == "(empty)":
        return value
    if value in ("", "None"):
        return ""
    return value if value in PUBLIC_USERNAMES else "[username withheld]"


# ISO 3166-1 alpha-2 to numeric, packed as fixed five character blocks.
# The world map's geometry is keyed on the numeric code, and the honeypot
# records the alpha-2 one, so something has to bridge them. Generated once
# from the iso-codes package rather than fetched at runtime, so the export has
# no dependency that can disappear.
_ISO_PACKED = (
    "AD020AE784AF004AG028AI660AL008AM051AO024AQ010AR032AS016AT040"
    "AU036AW533AX248AZ031BA070BB052BD050BE056BF854BG100BH048BI108"
    "BJ204BL652BM060BN096BO068BQ535BR076BS044BT064BV074BW072BY112"
    "BZ084CA124CC166CD180CF140CG178CH756CI384CK184CL152CM120CN156"
    "CO170CR188CU192CV132CW531CX162CY196CZ203DE276DJ262DK208DM212"
    "DO214DZ012EC218EE233EG818EH732ER232ES724ET231FI246FJ242FK238"
    "FM583FO234FR250GA266GB826GD308GE268GF254GG831GH288GI292GL304"
    "GM270GN324GP312GQ226GR300GS239GT320GU316GW624GY328HK344HM334"
    "HN340HR191HT332HU348ID360IE372IL376IM833IN356IO086IQ368IR364"
    "IS352IT380JE832JM388JO400JP392KE404KG417KH116KI296KM174KN659"
    "KP408KR410KW414KY136KZ398LA418LB422LC662LI438LK144LR430LS426"
    "LT440LU442LV428LY434MA504MC492MD498ME499MF663MG450MH584MK807"
    "ML466MM104MN496MO446MP580MQ474MR478MS500MT470MU480MV462MW454"
    "MX484MY458MZ508NA516NC540NE562NF574NG566NI558NL528NO578NP524"
    "NR520NU570NZ554OM512PA591PE604PF258PG598PH608PK586PL616PM666"
    "PN612PR630PS275PT620PW585PY600QA634RE638RO642RS688RU643RW646"
    "SA682SB090SC690SD729SE752SG702SH654SI705SJ744SK703SL694SM674"
    "SN686SO706SR740SS728ST678SV222SX534SY760SZ748TC796TD148TF260"
    "TG768TH764TJ762TK772TL626TM795TN788TO776TR792TT780TV798TW158"
    "TZ834UA804UG800UM581US840UY858UZ860VA336VC670VE862VG092VI850"
    "VN704VU548WF876WS882YE887YT175ZA710ZM894ZW716"
)

ISO_NUMERIC = {
    _ISO_PACKED[i : i + 2]: _ISO_PACKED[i + 2 : i + 5] for i in range(0, len(_ISO_PACKED), 5)
}

QUERIES = {
    # events is every event, labelled as such; attackers and
    # attack_events count only the attack clause, like the map, so a
    # visitor who fetched the page is not an address in the headline.
    "totals": f"SELECT count(*) AS events, "
    f"filter(uniqueCount(src_ip), WHERE {ATTACK_CLAUSE}) AS attackers, "
    f"filter(count(*), WHERE {ATTACK_CLAUSE}) AS attack_events, "
    f"filter(uniqueCount(session_id), WHERE service IN ('ssh', 'telnet')) AS sessions "
    f"FROM Log WHERE {SCOPE} SINCE 30 days ago",
    "captures": f"SELECT uniqueCount(sha256) AS samples FROM Log WHERE {SCOPE} "
    f"AND event_type = 'capture.download' AND quarantined IS TRUE SINCE 30 days ago",
    # count(*) is events, every auth attempt, command and request, not
    # attacks: one session is many events. The field and the page say
    # events, so the number is not read as a count of intrusions.
    # Faceted by the ISO code alone, the name latest(): faceting by both
    # split one country across name variants ("France", "French
    # Republic") into duplicate rows whose attacker counts then summed
    # unique counts that overlap.
    "countries": f"SELECT count(*) AS events, uniqueCount(src_ip) AS attackers, "
    f"latest(geo.country) AS country "
    f"FROM Log WHERE {SCOPE} AND {ATTACK_CLAUSE} AND geo.country_iso IS NOT NULL "
    f"FACET geo.country_iso LIMIT MAX SINCE 30 days ago",
    # The total beside the list above. A FACET query is LIMIT MAX and says
    # nothing when it cuts, so without this the page cannot tell a whole
    # list from a cut one.
    "countries_total": f"SELECT uniqueCount(geo.country_iso) AS total "
    f"FROM Log WHERE {SCOPE} AND {ATTACK_CLAUSE} AND geo.country_iso IS NOT NULL "
    f"SINCE 30 days ago",
    # Not the HTTP form: the sensor records its password as [redacted], which
    # would otherwise rank as a password everyone tries.
    "passwords": f"SELECT count(*) AS tries, uniqueCount(src_ip) AS sources FROM Log "
    f"WHERE {SCOPE} AND event_type "
    f"IN ('ssh.auth_attempt', 'telnet.auth_attempt') "
    f"FACET password LIMIT 12 SINCE 30 days ago",
    "usernames": f"SELECT count(*) AS tries FROM Log WHERE {SCOPE} AND event_type "
    f"IN ('ssh.auth_attempt', 'telnet.auth_attempt', 'http.login_attempt') "
    f"FACET username LIMIT 12 SINCE 30 days ago",
    # Faceted by the technique as well, so the page can group the commands by
    # what the sensor decided they were for. The classification is the
    # sensor's own, out of config/mitre.yaml, rather than a second set of
    # rules living in the page and drifting from it.
    "commands": f"SELECT count(*) AS seen FROM Log WHERE {SCOPE} AND "
    f"event_type IN ('ssh.command', 'telnet.command') "
    f"FACET command, mitre.technique_id, mitre.technique LIMIT 14 SINCE 30 days ago",
    # The pair, not two lists. A bot tries root/123456, and the username and
    # the password on their own are each half of what it actually sent.
    "pairs": f"SELECT count(*) AS tries FROM Log WHERE {SCOPE} AND event_type "
    f"IN ('ssh.auth_attempt', 'telnet.auth_attempt') "
    f"FACET username, password LIMIT 14 SINCE 30 days ago",
    "techniques": f"SELECT count(*) AS events FROM Log WHERE {SCOPE} AND "
    f"mitre.technique_id IS NOT NULL FACET mitre.technique_id, mitre.technique "
    f"LIMIT 10 SINCE 30 days ago",
    # The classified total beside the list above. The techniques query is
    # LIMIT 10, and the rest of the window is events with no technique at
    # all (logins, session starts and ends), not a hole in the list: the
    # page states the gap with this number instead of deriving it.
    "classified": f"SELECT count(*) AS classified FROM Log WHERE {SCOPE} AND "
    f"mitre.technique_id IS NOT NULL SINCE 30 days ago",
    # Two queries, logins and commands, so the feed shows both. One query
    # over all five types returned whatever came first, and under a brute
    # force burst that was forty logins and not one command.
    "recent": f"SELECT timestamp, src_ip, geo.country_iso, event_type, username, "
    f"password, command FROM Log WHERE {SCOPE} AND event_type "
    f"IN ('ssh.auth_attempt', 'telnet.auth_attempt', 'http.login_attempt') "
    f"ORDER BY timestamp DESC LIMIT 20 SINCE 2 days ago",
    "recent_commands": f"SELECT timestamp, src_ip, geo.country_iso, event_type, username, "
    f"password, command FROM Log WHERE {SCOPE} AND event_type "
    f"IN ('ssh.command', 'telnet.command') "
    f"ORDER BY timestamp DESC LIMIT 20 SINCE 2 days ago",
    "daily": f"SELECT count(*) FROM Log WHERE {SCOPE} TIMESERIES 1 day SINCE 30 days ago",
    # By the hour as well. A sensor that has been public for two days has
    # twenty eight empty columns in a thirty day chart, which reads as a
    # broken chart rather than a young one; the page draws this one instead
    # until there are enough days to be worth a column each.
    "hourly": f"SELECT count(*) FROM Log WHERE {SCOPE} TIMESERIES 1 hour SINCE 48 hours ago",
    # The attack map needs a point, not a country: the city facet carries the
    # coordinates, and latest() is enough because every event from one city
    # resolves to the same place.
    "origins": f"SELECT count(*) AS events, uniqueCount(src_ip) AS attackers, "
    f"latest(geo.latitude) AS lat, latest(geo.longitude) AS lon, "
    f"latest(geo.country) AS country "
    f"FROM Log WHERE {SCOPE} AND {ATTACK_CLAUSE} "
    f"AND geo.city IS NOT NULL AND geo.city != '' "
    f"FACET geo.city, geo.country_iso LIMIT 60 SINCE 30 days ago",
    # How many events the map can actually draw. The page states the gap
    # rather than letting the counters and the map quietly disagree.
    "located": f"SELECT count(*) AS located FROM Log WHERE {SCOPE} "
    f"AND {ATTACK_CLAUSE} AND geo.country_iso IS NOT NULL SINCE 30 days ago",
    # When the sensor first spoke. A wide window so a sensor up longer than
    # the map's 30 days is still dated from its real start, not clipped to it.
    "first_event": f"SELECT min(timestamp) AS first FROM Log WHERE {SCOPE} SINCE 180 days ago",
    # The candidates for the replay picker. A facet is ordered by its first
    # aggregate, descending, so the first rows are the sessions that typed the
    # most different commands. Ordering by volume instead found, on 17
    # December 2026, forty bots each looping one withheld line, and the
    # picker came out empty. collect_sessions still filters on readable lines
    # and on the command count.
    "top_sessions": f"SELECT uniqueCount(command) AS distinct_commands, count(*) AS commands "
    f"FROM Log WHERE {SCOPE} AND "
    f"event_type IN ('ssh.command', 'telnet.command') AND since_prev_ms IS NOT NULL "
    f"FACET session_id LIMIT 40 SINCE 30 days ago",
}


# How many sessions the page offers in its replay picker. A visitor is there
# to watch an attack, not to browse a list, so this is a handful rather than
# everything the sensor holds.
REPLAY_SESSIONS = 5

# How many different readable lines a session needs before it is offered as a
# replay. On 17 December 2026 every session the picker offered was a bot
# looping one line 200 times ("[command withheld]", "busybox [arguments
# withheld]"), so the terminal scrolled with nothing a visitor could read.
MIN_READABLE_LINES = 3


# The number of different lines in a session that say something: a line of
# nothing but placeholders says nothing, and a repeated line says it once.
def readable_lines(session: dict[str, Any]) -> int:
    lines = {item.get("command", "") for item in session.get("commands", [])}
    lines.discard("[command withheld]")
    return sum(1 for line in lines if re.search(r"\w", _PLACEHOLDER.sub("", line)))


# The sessions worth replaying, busiest first, then reordered by start time.
# Separate from QUERIES because it depends on which sessions
# QUERIES['top_sessions'] found: there is nothing to ask until the first
# query has answered.
def collect_sessions(
    api: ApiSettings,
    results: dict[str, list[dict[str, Any]]],
    now_ms: int | None = None,
) -> list[dict[str, Any]]:
    candidates: list[dict[str, Any]] = []
    seen: set[frozenset[str]] = set()
    for row in results.get("top_sessions") or []:
        # A bot is worth replaying; a human's three commands are not, and a
        # single command is not a session. Skipped rather than ending the
        # list, so the picker does not depend on the facet's order.
        if int(row.get("commands") or 0) < 4:
            continue

        names = facet(row)
        if not names or not names[0] or names[0] == "None":
            continue

        session = collect_session(api, names[0], now_ms=now_ms)
        if session:
            # One script run five times is one replay, not five: the picker
            # is for different attacks, so a session that shows the same
            # lines as one already picked is skipped and the next busiest
            # takes its place. The lines as a set, from any address: on 17
            # December 2026 three bots ran one telnet script, each looping
            # it a different number of times, and filled three of the four
            # replays with the same thing.
            signature = frozenset(item.get("command", "") for item in session.get("commands", []))
            if signature in seen:
                continue
            seen.add(signature)
            # A loop of one withheld line is not shown at all: an empty
            # picker hides the section, which reads better than a terminal
            # full of "[command withheld]".
            if readable_lines(session) < MIN_READABLE_LINES:
                continue
            candidates.append(session)

    # The most readable first, busiest breaking a tie (the sort is stable and
    # the candidates arrived busiest first).
    candidates.sort(key=readable_lines, reverse=True)

    # Different bots run the same 54-command script, so the busiest sessions
    # alone are five copies of one attack. Take at most two per
    # (country, service) first, then fill what is left with the busiest
    # sessions still unpicked, whatever they are.
    picked: list[dict[str, Any]] = []
    per_place: dict[tuple[str, str], int] = {}
    for session in candidates:
        if len(picked) >= REPLAY_SESSIONS:
            break
        place = (str(session.get("country") or ""), str(session.get("service") or ""))
        if per_place.get(place, 0) >= 2:
            continue
        per_place[place] = per_place.get(place, 0) + 1
        picked.append(session)
    if len(picked) < REPLAY_SESSIONS:
        for session in candidates:
            if len(picked) >= REPLAY_SESSIONS:
                break
            if session not in picked:
                picked.append(session)
    # The picker offers a story in the order the attacks happened, not in
    # the order of how busy they were.
    picked.sort(key=lambda item: str(item.get("started_at") or ""))
    return picked


# One session's commands, in order, for a replay on the page.
def collect_session(
    api: ApiSettings, session_id: str, now_ms: int | None = None
) -> dict[str, Any] | None:
    # The id is interpolated, not parameterised, so it is constrained to the
    # shape the id generator produces (Crockford base32) before it reaches the
    # query. An id from the telemetry that is not that shape is not trusted
    # into an NRQL string.
    if not re.fullmatch(r"[0-9A-HJKMNP-TV-Za-hjkmnp-tv-z]{1,64}", session_id):
        return None

    # The same pinned window as every other query of the export: a
    # relative SINCE here drifted against the top_sessions facet that
    # named the session, so a session could be picked and then read
    # from a different window than the one that ranked it. Ordered, so
    # the LIMIT keeps the start of the session rather than an arbitrary
    # 200 rows of it, and the cut is declared in the payload.
    window = "SINCE 30 days ago"
    if now_ms is not None:
        window = pin_window("SINCE 30 days ago", now_ms)
    rows = run_nrql(
        f"SELECT command, seq, since_prev_ms, src_ip, event_type, geo.country_iso, "
        f"mitre.technique_id, mitre.technique, timestamp FROM Log WHERE {SCOPE} "
        f"AND event_type IN ('ssh.command', 'telnet.command') "
        f"AND session_id = '{session_id}' {window} ORDER BY timestamp ASC LIMIT 200",
        **api,
    )
    commands = []
    for row in rows:
        text = (row.get("command") or "").strip()
        if not text:
            continue
        entry: dict[str, Any] = {
            "seq": int(row.get("seq") or 0),
            "command": public_command(text),
            "since_prev_ms": max(0, int(row.get("since_prev_ms") or 0)),
            "at": iso_timestamp(row.get("timestamp")),
        }
        # What the sensor decided this command was for. The page builds its
        # playbook out of these, so the stages are the sensor's reading of the
        # session rather than a second guess made in the browser.
        technique = row.get("mitre.technique_id")
        if technique and technique != "None":
            entry["technique_id"] = str(technique)
            name = row.get("mitre.technique")
            entry["technique"] = str(name) if name and name != "None" else str(technique)
        commands.append(entry)
    if len(commands) < 4:
        return None
    commands.sort(key=lambda item: item["seq"])
    first = commands[0]

    # Which honeypot the attacker was typing into. The picker labels a session
    # with it, because an Ubuntu bash session and a BusyBox one read as two
    # different attacks and a visitor should be able to pick between them.
    kind = str(rows[0].get("event_type") or "")
    return {
        "country": rows[0].get("geo.country_iso") or "",
        "ip": mask(str(rows[0].get("src_ip") or "")),
        "service": kind.split(".")[0] if "." in kind else "",
        "started_at": first.get("at", ""),
        "commands": commands,
        "truncated": len(rows) >= 200,
    }


def facet(row: dict[str, Any]) -> list[str]:
    value = row.get("facet")
    if isinstance(value, list):
        return [str(item) for item in value]
    return [str(value)] if value is not None else []


def mask(address: str) -> str:
    """Mask the host part of an address, or return "" for one that is not.

    An attacker still recognises their own attempt on the map; a bystander
    sharing a carrier grade NAT pool is not named on a public page. IPv4 keeps
    its /24. IPv6 keeps its /32, the size of a provider's allocation: a /48 is
    usually one customer's site, which names the customer.

    Anything that does not parse as an address gives "", and callers drop it.
    It used to give "unknown", which every malformed value shared, so they
    were merged into one row that looked like a single busy attacker.
    """
    try:
        parsed = ipaddress.ip_address(address.strip())
    except ValueError:
        return ""
    if isinstance(parsed, ipaddress.IPv6Address):
        if parsed.ipv4_mapped is not None:
            return mask(str(parsed.ipv4_mapped))
        hextets = parsed.exploded.split(":")[:2]
        return ":".join(part.lstrip("0") or "0" for part in hextets) + ":...."
    return ".".join(str(parsed).split(".")[:3]) + ".x"


def iso_timestamp(value: Any) -> str:
    """Milliseconds since the epoch to an ISO 8601 string, whole seconds.

    The millis carry microseconds from the event clock; the rest of the
    export is second precision, and a reader comparing strings should not
    have to parse fractions to see two times are the same second.
    """
    try:
        return (
            datetime.fromtimestamp(float(value) / 1000.0, tz=UTC)
            .replace(microsecond=0)
            .isoformat()
            .replace("+00:00", "Z")
        )
    except (TypeError, ValueError, OSError):
        return ""


def _aggregate(
    rows: list[dict[str, Any]], key: Callable[[dict[str, Any]], Any], value_field: str
) -> list[dict[str, Any]]:
    """Sum rows that read identically on the page, keeping the total.

    The facet queries split one public label across several rows (one per
    hidden value behind it: a withheld username is a different facet row
    for every real name), so the page showed the same line again and again
    with no way to tell them apart. Rows that differ in a field the page
    shows stay apart; only rows identical in every shown field merge, so
    the summed totals do not change.
    """
    merged: dict[Any, dict[str, Any]] = {}
    for row in rows:
        group = key(row)
        if group in merged:
            merged[group][value_field] += int(row.get(value_field) or 0)
        else:
            merged[group] = dict(row)
    out = list(merged.values())
    out.sort(key=lambda item: int(item.get(value_field) or 0), reverse=True)
    return out


def build(
    results: dict[str, list[dict[str, Any]]],
    sensor: dict[str, Any] | None,
    sessions: list[dict[str, Any]] | None = None,
    sensor_name: str = "",
    collecting_since: str = "",
    now: datetime | None = None,
) -> dict[str, Any]:
    generated = now or datetime.now(tz=UTC)
    totals = (results["totals"] or [{}])[0]
    captures = (results["captures"] or [{}])[0]

    countries: list[dict[str, Any]] = []
    by_iso2: dict[str, dict[str, Any]] = {}
    for row in results["countries"]:
        names = facet(row)
        if not names or not names[0] or names[0] == "None":
            continue
        iso2 = names[0].upper()
        # Older rows facet by (iso, name); the query facets by iso alone
        # now. Either way one country is one row: events add, attacker
        # unique counts do not, so a merged row claims none.
        name = row.get("country") or (names[1] if len(names) > 1 else iso2)
        existing = by_iso2.get(iso2)
        if existing is None:
            country_entry: dict[str, Any] = {
                "iso2": iso2,
                "id": ISO_NUMERIC.get(iso2, ""),
                "name": name,
                "events": int(row.get("events") or 0),
                "attackers": int(row.get("attackers") or 0),
            }
            by_iso2[iso2] = country_entry
            countries.append(country_entry)
        else:
            existing["events"] += int(row.get("events") or 0)
            existing["attackers"] = None
    countries.sort(key=lambda item: item["events"], reverse=True)

    # How many countries there are in the window, beside how many rows the
    # LIMIT MAX query returned. The two agree while the list is whole; when
    # fewer rows came back than there are countries, the list was cut.
    countries_total = int(((results.get("countries_total") or [{}])[0].get("total")) or 0)

    def simple(key: str, value_field: str) -> list[dict[str, Any]]:
        out = []
        for row in results[key]:
            names = facet(row)
            label = names[0] if names else ""
            if label in ("", "None"):
                label = "(empty)"
            out.append({"label": label, "value": int(row.get(value_field) or 0)})
        return out

    techniques = []
    for row in results["techniques"]:
        names = facet(row)
        if not names:
            continue
        techniques.append(
            {
                "id": names[0],
                "name": names[1] if len(names) > 1 else "",
                "events": int(row.get("events") or 0),
            }
        )

    # Which passwords may be published: only those several addresses have sent.
    # A password missing from the sources count is withheld, so an export that
    # lost the count fails closed rather than open.
    shown_passwords = {
        facet(row)[0]
        for row in results["passwords"]
        if facet(row)
        and facet(row)[0] in PUBLIC_PASSWORDS
        and int(row.get("sources") or 0) >= MIN_SOURCES_FOR_PASSWORD
    }

    def password_or_blank(value: Any) -> str:
        text = str(value) if value is not None else ""
        return text if text in shown_passwords else ""

    passwords: list[dict[str, Any]] = []
    for row in results["passwords"]:
        names = facet(row)
        label = names[0] if names else ""
        if label in ("", "None"):
            label = "(empty)"
        elif label not in shown_passwords:
            label = "(withheld)"
        passwords.append({"label": label, "value": int(row.get("tries") or 0)})
    # Several withheld passwords are one line on the page, not several.
    passwords = _aggregate(passwords, lambda row: row["label"], "value")

    recent = []
    for row in [*results["recent"], *results.get("recent_commands", [])]:
        address = mask(str(row.get("src_ip") or ""))
        if not address:
            continue
        # Minute precision: a second-exact timestamp confirms a visitor's
        # own attempt almost in real time, and the feed reads the same
        # without it.
        at = iso_timestamp(row.get("timestamp"))
        recent.append(
            {
                "at": at[:16] + ":00Z" if len(at) == 20 else at,
                "ip": address,
                "country": row.get("geo.country_iso") or "",
                "kind": row.get("event_type") or "",
                "username": public_username(row.get("username") or ""),
                "password": password_or_blank(row.get("password")),
                "command": public_command((row.get("command") or "").strip()),
            }
        )
    recent.sort(key=lambda item: item["at"], reverse=True)

    origins: list[dict[str, Any]] = []
    for row in results["origins"]:
        names = facet(row)
        if len(names) < 2:
            continue
        lat, lon = row.get("lat"), row.get("lon")
        if lat is None or lon is None:
            continue
        attackers = int(row.get("attackers") or 0)
        # One attacker in a city: the city and its coordinates narrow that
        # address well past its masked /24, so only the country is
        # published and the map does not draw the point.
        single = attackers < 2
        origins.append(
            {
                "city": "" if single else names[0],
                "iso2": names[1].upper(),
                "country": row.get("country") or (names[2] if len(names) > 2 else names[1]),
                "lat": None if single else float(lat),
                "lon": None if single else float(lon),
                "events": int(row.get("events") or 0),
                "attackers": attackers,
            }
        )
    # Single-attacker origins carry no city, so several cities in one
    # country published as several identical country lines in the list.
    # They merge into one country row; drawn origins stay per city.
    merged: list[dict[str, Any]] = []
    single_by_country: dict[str, dict[str, Any]] = {}
    for origin in origins:
        if origin["city"]:
            merged.append(origin)
            continue
        existing = single_by_country.get(origin["iso2"])
        if existing is None:
            single_by_country[origin["iso2"]] = origin
            merged.append(origin)
        else:
            existing["events"] += origin["events"]
            # Per-city unique attacker counts do not sum to a country
            # unique count (one address can resolve to two cities), so
            # the merged row claims no attacker count rather than a
            # wrong one.
            existing["attackers"] = None
    origins = merged
    origins.sort(key=lambda item: item["events"], reverse=True)

    located = int((results["located"] or [{}])[0].get("located") or 0)
    # Zero attack events is a real answer (visits only); the fallback to
    # all events is only for a totals row from before the field existed.
    attack_events = int(
        totals["attack_events"]
        if totals.get("attack_events") is not None
        else totals.get("events") or 0
    )
    classified = int((results.get("classified") or [{}])[0].get("classified") or 0)
    first = (results["first_event"] or [{}])[0].get("first")
    # The earliest retained event is a lower bound, not the start: telemetry
    # retention clips it, and a sensor collecting since November read as
    # "30 days" forever. The operator's configured date, when given, is
    # the truth; otherwise the bound is labelled as one.
    if collecting_since:
        try:
            parsed_since = datetime.fromisoformat(collecting_since.replace("Z", "+00:00"))
        except ValueError:
            collecting_since = ""
        else:
            if parsed_since.tzinfo is None:
                parsed_since = parsed_since.replace(tzinfo=UTC)
            if parsed_since > generated:
                # A start date in the future is a typo, and publishing
                # it dates the sensor from a day that has not happened.
                collecting_since = ""
    collecting_exact = bool(collecting_since)
    if not collecting_since:
        collecting_since = iso_timestamp(first) if first else ""

    # A command carries the technique the sensor mapped it to, when it mapped
    # one. The facet is [command, id, name], and a command the rules did not
    # match comes back with "None" in the last two.
    commands: list[dict[str, Any]] = []
    for row in results["commands"]:
        names = facet(row)
        label = names[0] if names else ""
        if label in ("", "None"):
            label = "(empty)"
        entry: dict[str, Any] = {
            "label": public_command(label.strip()),
            "value": int(row.get("seen") or 0),
        }
        if len(names) > 2 and names[1] not in ("", "None"):
            entry["technique_id"] = names[1]
            entry["technique"] = names[2] if names[2] != "None" else names[1]
        commands.append(entry)
    # A command no rule matched comes back once per hidden technique slot,
    # so the same "<program>" line repeated with nothing to tell
    # the copies apart. Rows with no technique merge; rows with one stay
    # split by it, because the technique is shown.
    commands = _aggregate(commands, lambda row: (row["label"], row.get("technique_id")), "value")

    # A blank password in a pair meant two things, an empty password and one
    # that is withheld, and the page drew both as "(empty)". The withheld
    # case now says so.
    pairs: list[dict[str, Any]] = []
    for row in results["pairs"]:
        names = facet(row)
        if not names:
            continue
        sent = names[1] if len(names) > 1 and names[1] != "None" else ""
        shown = password_or_blank(sent)
        pair: dict[str, Any] = {
            "username": public_username(names[0]),
            "password": shown,
            "tries": int(row.get("tries") or 0),
        }
        if sent and not shown:
            pair["password_withheld"] = True
        pairs.append(pair)
    # Pairs that differ only in a withheld username or password are the
    # same line on the page; they merge, keeping the withheld flag.
    pairs = _aggregate(
        pairs,
        lambda row: (
            row["username"],
            row["password"],
            bool(row.get("password_withheld")),
        ),
        "tries",
    )

    def series(key: str, bucket_seconds: int) -> list[dict[str, Any]]:
        # Buckets are calendar aligned (see pin_window), so the last one is
        # today, or this hour, and still filling: marked partial instead of
        # reading as a quiet day.
        out = []
        for row in results[key]:
            if not row.get("beginTimeSeconds"):
                continue
            begin = int(row["beginTimeSeconds"])
            out.append(
                {
                    "at": iso_timestamp(begin * 1000),
                    "count": int(row.get("count") or 0),
                    "partial": begin + bucket_seconds > generated.timestamp(),
                }
            )
        return out

    daily = series("daily", 86_400)
    hourly = series("hourly", 3_600)

    return {
        "generated_at": generated.replace(microsecond=0).isoformat().replace("+00:00", "Z"),
        "window": "30 days",
        # Which sensor these figures are from, so a second sensor's file can
        # never be mistaken for this one's.
        "sensor": sensor_name,
        # The public host is not in this file. Pages writes it beside the
        # page at deploy time (web/data/host.json), so the repository never
        # holds the sensor's address, as CONTRIBUTING requires.
        "sensor_location": sensor,
        "totals": {
            "events": int(totals.get("events") or 0),
            "attack_events": attack_events,
            "attackers": int(totals.get("attackers") or 0),
            "sessions": int(totals.get("sessions") or 0),
            "samples": int(captures.get("samples") or 0),
            "countries": len(countries),
            "countries_total": countries_total,
            "countries_truncated": len(countries) < countries_total,
            # Attack events with no country at all, so the map cannot
            # draw them: the gap between attack_events and
            # located_events, which count the same clause, stated
            # outright instead of left for the page to derive from
            # the all-events total.
            "unlocated_events": attack_events - located,
            # Events the classifier mapped to a MITRE technique. The rest
            # are logins and session starts and ends, which carry none.
            "classified_events": classified,
        },
        "countries": countries,
        "origins": origins,
        "located_events": located,
        "collecting_since": collecting_since,
        "collecting_since_exact": collecting_exact,
        "passwords": passwords,
        "usernames": _aggregate(
            [
                {**row, "label": public_username(row["label"])}
                for row in simple("usernames", "tries")
            ],
            lambda row: row["label"],
            "value",
        ),
        "commands": commands,
        "pairs": pairs,
        "techniques": techniques,
        "recent": recent[:30],
        # Which top-N lists hit their cap and may be cut. A facet query
        # says nothing when it truncates, so the export says it: a list
        # at its limit is declared, not silently partial.
        "truncated": {
            "passwords": len(results["passwords"]) >= 12,
            "usernames": len(results["usernames"]) >= 12,
            "commands": len(results["commands"]) >= 14,
            "pairs": len(results["pairs"]) >= 14,
            "techniques": len(results["techniques"]) >= 10,
            "origins": len(results["origins"]) >= 60,
            "recent": len(results["recent"]) >= 20 or len(results.get("recent_commands", [])) >= 20,
            "top_sessions": len(results.get("top_sessions", [])) >= 40,
        },
        "daily": daily,
        "hourly": hourly,
        "sessions": sessions or [],
        # The busiest one on its own as well. The page and this file deploy
        # together, but the data does not: a freshly deployed page can be read
        # against a live.json the hourly job has not rewritten yet, and the
        # older page reads this key.
        "session": sessions[0] if sessions else None,
    }


# Every result key build() reads. Kept beside the queries so the two drift
# loudly rather than quietly.
REQUIRED_RESULTS = (
    "totals",
    "captures",
    "countries",
    "countries_total",
    "origins",
    "located",
    "passwords",
    "usernames",
    "commands",
    "pairs",
    "techniques",
    "classified",
    "recent",
    "daily",
    "hourly",
    "top_sessions",
    "first_event",
)


def parse_location(text: str) -> dict[str, Any] | None:
    """'lat,lon[,city[,country]]' to the map marker, or None.

    The value comes from a repository variable and ends up on the public
    page, so it is checked rather than trusted: coordinates must be finite
    and on the globe, and the names short letters only.
    """
    parts = [piece.strip() for piece in text.split(",")] if text else []
    if not 2 <= len(parts) <= 4:
        return None
    try:
        lat, lon = float(parts[0]), float(parts[1])
    except ValueError:
        return None
    if not (math.isfinite(lat) and math.isfinite(lon) and -90 <= lat <= 90 and -180 <= lon <= 180):
        return None
    city = parts[2] if len(parts) > 2 else ""
    country = parts[3] if len(parts) > 3 else ""
    for name in (city, country):
        if len(name) > 64 or any(not (ch.isalpha() or ch in " .'-") for ch in name):
            return None
    return {"lat": lat, "lon": lon, "city": city, "country": country}


def sanity_problems(payload: dict[str, Any]) -> list[str]:
    """Why this snapshot must not be published, or nothing when it may be.

    build() turns every missing figure into a zero, so an empty or failed
    answer from New Relic looks exactly like a sensor nobody attacked. That
    is how an all zero live.json reached the public page on 7 December 2026.

    The checks are consistency, not presence alone: a visits-only
    snapshot (events, no attacks) legitimately has no countries,
    origins or recent attempts, and refusing it kept the page on stale
    data; while a partial snapshot whose figures contradict each other
    (more located events than attack events, attacks with no attacker)
    used to pass because its sections were non-empty."""
    totals = payload.get("totals", {})
    events = int(totals.get("events") or 0)
    if events <= 0:
        return [
            "the export holds zero events: New Relic returned nothing for the "
            "sensor, the log shipper is down, or the sensor name is wrong"
        ]
    attack_events = int(totals.get("attack_events") or 0)
    attackers = int(totals.get("attackers") or 0)
    located = int(payload.get("located_events") or 0)
    problems: list[str] = []
    if attack_events > events:
        problems.append(f"partial export: {attack_events} attack events inside {events} events")
    if located > attack_events:
        problems.append(
            f"partial export: {located} located events inside {attack_events} attack events"
        )
    if attack_events > 0 and attackers <= 0:
        problems.append(f"partial export: {attack_events} attack events from no attacker")
    if located > 0 and not payload.get("countries"):
        problems.append(
            f"partial export: countries is empty although {located} events were located"
        )
    if attack_events > 0 and located > 0 and not payload.get("origins"):
        problems.append("partial export: origins is empty although attack events were located")
    countries_events = sum(int(row.get("events") or 0) for row in payload.get("countries", []))
    if countries_events > located:
        problems.append(
            f"partial export: countries sum to {countries_events} events inside {located} located"
        )
    return problems


_RELATIVE_SINCE = re.compile(r"SINCE (\d+) (day|days|hour|hours) ago")


def pin_window(query: str, now_ms: int) -> str:
    """Turn a relative SINCE into fixed, calendar-aligned bounds.

    Every query of one export then covers the same instant, and the
    chart covers the same window as the totals: relative windows were
    evaluated when each query ran, and the TIMESERIES buckets were
    calendar aligned while the totals ran from the export minute, so
    the daily columns summed to more than the headline total by up to
    a day. Now a "30 days" window is the 30 calendar days ending
    today (partial), for totals and chart alike, and "48 hours" the
    48 calendar hours ending this hour."""

    def fixed(match: re.Match[str]) -> str:
        amount = int(match.group(1))
        unit_ms = 86_400_000 if match.group(2).startswith("day") else 3_600_000
        bucket_start = now_ms - now_ms % unit_ms
        start = bucket_start - (amount - 1) * unit_ms
        return f"SINCE {start} UNTIL {now_ms}"

    return _RELATIVE_SINCE.sub(fixed, query)


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--output", default="web/data/live.json")
    parser.add_argument(
        "--allow-empty",
        action="store_true",
        help="Publish a snapshot with zero events or empty sections. Only for a "
        "sensor that is genuinely new; the default refuses, and writes nothing.",
    )
    parser.add_argument(
        "--sensor-location",
        default="",
        help="Where the sensor itself sits, as 'lat,lon,city,country'. Drawn as the "
        "centre of the attack map. Empty leaves the marker off.",
    )
    parser.add_argument(
        "--sensor",
        default=os.environ.get("ARAPUCA_SENSOR_NAME") or DEFAULT_SENSOR,
        help="Name of the sensor to query",
    )
    arguments = parser.parse_args()

    api = settings_from_environment()
    api["sensor"] = arguments.sensor

    now_ms = int(time.time() * 1000)
    # The queries are independent reads over the same pinned window, so they
    # run together instead of one after another: fifteen round trips on a
    # schedule, each with its own retry, was the slow part of the export.
    # run_nrql is one POST per call with no shared state, so threads are
    # enough; the results are collected in QUERIES order either way.
    with ThreadPoolExecutor(max_workers=8) as pool:
        results = dict(
            pool.map(
                lambda item: (item[0], run_nrql(pin_window(item[1], now_ms), **api)),
                QUERIES.items(),
            )
        )

    # A key that build() reads but QUERIES never asked for is a KeyError after
    # every query has already been paid for. It has happened once; the check
    # costs nothing and names the key.
    missing = [name for name in REQUIRED_RESULTS if name not in results]
    if missing:
        raise SystemExit("QUERIES is missing: " + ", ".join(missing))

    sensor = parse_location(arguments.sensor_location)
    if arguments.sensor_location and sensor is None:
        print("ignoring an invalid sensor location", file=sys.stderr)

    sessions = collect_sessions(api, results, now_ms=now_ms)
    # The true start of collection, when the operator knows it: the
    # earliest retained event only bounds it (see build()).
    collecting_since = os.environ.get("ARAPUCA_COLLECTING_SINCE", "").strip()
    if collecting_since:
        try:
            parsed = datetime.fromisoformat(collecting_since.replace("Z", "+00:00"))
        except ValueError:
            print(
                f"ignoring an invalid ARAPUCA_COLLECTING_SINCE: {collecting_since!r}",
                file=sys.stderr,
            )
            collecting_since = ""
        else:
            if parsed.tzinfo is None:
                parsed = parsed.replace(tzinfo=UTC)
            collecting_since = (
                parsed.astimezone(UTC).replace(microsecond=0).isoformat().replace("+00:00", "Z")
            )
    payload = build(
        results,
        sensor,
        sessions,
        sensor_name=arguments.sensor,
        collecting_since=collecting_since,
    )

    problems = sanity_problems(payload)
    if problems and not arguments.allow_empty:
        for problem in problems:
            print(f"refusing to publish: {problem}", file=sys.stderr)
        print(f"{arguments.output} was left as it was", file=sys.stderr)
        return 2

    path = pathlib.Path(arguments.output)
    path.parent.mkdir(parents=True, exist_ok=True)
    # The payload only ever carries passwords from the PUBLIC_PASSWORDS
    # allowlist seen from at least MIN_SOURCES_FOR_PASSWORD sources;
    # password_or_blank() blanks everything else before it reaches the
    # payload, and the pairs merge keeps only that shown value. The file
    # written here is the public live.json, so that allowlist gate is the
    # whole point of the export.
    # codeql[py/clear-text-storage-sensitive-data]: false positive by design, see above.
    path.write_text(json.dumps(payload, indent=2) + "\n", encoding="utf-8")

    print(
        f"wrote {path}: {payload['totals']['events']} events, "
        f"{payload['located_events']} located, {len(payload['countries'])} countries, "
        f"{len(payload['origins'])} origin cities"
    )
    for session in sessions:
        print(
            f"replay session: {len(session['commands'])} commands, "
            f"{session['service'] or '?'} from {session['country'] or '?'}"
        )
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
