# Event schema

Arapuca writes one JSON object per line to `events.jsonl`. The New Relic
Infrastructure Agent parses each line, so every field below is queryable in
NRQL without a parsing rule.

This document is the contract. The dashboards in
`deploy/terraform/newrelic/`, the IoC export in `tools/`, and the C++ writer
all agree on these names, and a rename breaks all three at once. That is why
`schema_version` exists and why `tests/unit/test_event.cpp` pins the wire
names with a test.

**Current version: 1.**

## Envelope

Present in every event, whatever its type.

| Field | Type | Notes |
|-------|------|-------|
| `schema_version` | integer | Bumped only on a breaking change |
| `event_id` | string | ULID, 26 characters. Sorts chronologically, so a raw `sort` over the log file produces time order without parsing timestamps |
| `event_type` | string | See the table below |
| `timestamp` | string | RFC 3339, UTC, millisecond precision, for example `2026-11-02T14:31:07.482Z` |
| `service` | string | `ssh`, `telnet`, `http`, `capture` or `honeypot`. Derived from `event_type` rather than stored, so the two cannot disagree |
| `sensor` | string | Which honeypot produced this. Set from `sensor_name` or `ARAPUCA_SENSOR_NAME` |
| `src_ip` | string | Attacker address. Empty when not applicable |
| `src_port` | integer | Attacker source port. `0` on `honeypot.lifecycle`, which belongs to no connection, and on `capture.*` before 8 December 2026 |
| `dst_port` | integer | Port on the honeypot that was reached. `0` on `honeypot.lifecycle`, which belongs to no connection, and on `capture.*` before 8 December 2026 |
| `session_id` | string | ULID. Present on everything that belongs to a session, absent otherwise |
| `geo` | object | Absent when no GeoIP database is installed or the address has no entry |
| `mitre` | object | Absent when no rule matched, which is normal |

### `geo`

Absent entirely rather than present and empty: it appears only when the
database had a country, a city, a coordinate or an ASN entry for the
address. A honeypot with no database still collects everything else. The
databases are DB-IP Lite by default (`dbip-city.mmdb`, `dbip-asn.mmdb`)
and MaxMind GeoLite2 when an account is configured
(`GeoLite2-City.mmdb`, `GeoLite2-ASN.mmdb`); the playbook points
`geo.city_db` and `geo.asn_db` at whichever it installed. Inside a
present `geo`, a name field is omitted when the database had no name for
it, so an ASN-only hit carries `asn` and `as_org` and no empty country
fields.

| Field | Type |
|-------|------|
| `geo.country_iso` | string, two letters |
| `geo.country` | string |
| `geo.city` | string |
| `geo.latitude` | number, optional |
| `geo.longitude` | number, optional |
| `geo.asn` | integer, optional |
| `geo.as_org` | string, optional |

### `mitre`

Populated by the first matching rule in `config/mitre.yaml`. Each rule
names event types and a pattern, and the pattern is tested against one
field of the event, its subject:

| Event type | Subject |
|------------|---------|
| `ssh.auth_attempt`, `telnet.auth_attempt` | `username` |
| `ssh.command`, `telnet.command` | `command`, the whole line |
| `ssh.channel_denied` | `request_type` |
| `http.request` | `path`, then `query`, then the body as sent, then `user_agent`: the first that a rule matches. The body is matched before redaction, so a JSON exploit gets a technique although its text is never stored |
| `http.login_attempt` | `username` |
| `capture.download` | `url` |

The session start and end events and `honeypot.lifecycle` are not mapped.
`capture.vt_lookup` is not matched against the rules either: it carries the
technique of the download that produced the sample, when that download had
one (see below).

The rule file is checked at startup: a `technique_id` must be `T` and four
digits with an optional `.` and three, every rule needs a `tactic`, and two
rules may not share an `id`. A subject longer than 1024 characters is
matched on its first 1024 characters (`kMaxSubject`).

| Field | Type | Example |
|-------|------|---------|
| `mitre.technique_id` | string | `T1110` |
| `mitre.technique` | string | `Brute Force` |
| `mitre.tactic` | string | `Credential Access` |

## Event types

| `event_type` | When |
|--------------|------|
| `ssh.auth_attempt` | Every login attempt, accepted or not |
| `ssh.session_start` | Key exchange completed |
| `ssh.command` | One command line typed or sent by exec |
| `ssh.channel_denied` | A channel or global request the policy refuses |
| `ssh.session_end` | Session finished, with its classification |
| `telnet.auth_attempt` | Every Telnet login attempt, accepted or not |
| `telnet.session_start` | A Telnet connection was accepted |
| `telnet.command` | One command line typed in the BusyBox shell |
| `telnet.session_end` | Telnet session finished, with its classification |
| `http.request` | Every HTTP request, including 404s |
| `http.login_attempt` | Credentials posted to the fake admin panel |
| `capture.download` | A download was attempted, whatever the outcome |
| `capture.vt_lookup` | A hash was looked up on VirusTotal |
| `honeypot.lifecycle` | Start, stop and periodic process counters |

## Per type fields

### `ssh.auth_attempt`

| Field | Type | Notes |
|-------|------|-------|
| `username` | string | As sent, sanitized and capped |
| `password` | string | Recorded as sent, not redacted: this is the product. Control bytes escaped and capped at `kMaxPassword` (512) bytes like every attacker string, so "in full" means unredacted, not unbounded |
| `auth_method` | string | `password`, `publickey`, `keyboard-interactive`, `hostbased`, `gssapi-with-mic` or `none`. Before 8 December 2026 keyboard interactive was recorded as `none` |
| `key_type` | string | Present for `publickey`: the offered key's type, as `ssh-ed25519` |
| `key_fingerprint` | string | Present for `publickey`: `SHA256:` and the base64 digest, as `ssh-keygen -l` prints it. The key identifies an operator across addresses |
| `accepted` | boolean | Whether the session reached the fake shell |
| `rule` | string | Which rule decided: `exact`, `any_password`, `any_username`, `after_failures`, `no_match`, `method_not_offered`, `publickey_query` (the unsigned key offer, answered "sign it" as OpenSSH does; not a failure), `publickey_not_authorized` (the signed attempt, always refused), `keyboard_interactive` (the answer to the PAM-style password prompt, always refused; libssh cannot read the answer back, so it is not recorded) |
| `client_version` | string | The attacker's SSH client banner, a good fingerprint of their tooling |

### `ssh.session_start`

| Field | Type |
|-------|------|
| `client_version` | string |

### `ssh.command`

| Field | Type | Notes |
|-------|------|-------|
| `command` | string | The line as typed |
| `command_argv0` | string | First token, for grouping without parsing in NRQL |
| `seq` | integer | Position in the session, starting at 1 |
| `since_prev_ms` | integer | Milliseconds from the arrival of the previous command to the arrival of this one, on the monotonic clock, never negative. `0` on the first command and on lines that arrived together. The signal the classifier reads. Before 8 December 2026 it was taken after the shell ran, and included the shell's own time |
| `response_bytes` | integer | Size of what the fake shell answered on standard output (on a terminal, standard error too) |
| `stderr_bytes` | integer | Size of what a one shot `exec` command wrote to standard error, which goes on the channel's own stream |
| `stdin` | string | Optional. What the client sent on standard input to a one shot command, as in `ssh host sh < script`, redacted and truncated like `command` |
| `stdin_bytes` | integer | Optional. Full size of that input before truncation |
| `status` | integer | Exit status the fake shell reported |
| `unknown` | boolean | True when no handler claimed the command. High signal: automated traffic repeats itself |
| `segments` | integer | Commands on the line, so `a; b && c` is three |
| `output_truncated` | boolean | Present, `true`, when the answer was cut at the 64 KiB per line cap. The attacker's terminal shows no marker |
| `error_truncated` | boolean | Present, `true`, when a one shot command's standard error was cut at the same cap, again with no marker. From 9 December 2026; Telnet never has it, as its errors join the output |

### `ssh.channel_denied`

Safety invariant S10. Each refusal is its own event, because an attacker
probing for a SOCKS proxy is telling you what they wanted the machine for.

| Field | Type | Notes |
|-------|------|-------|
| `request_type` | string | Channel opens: `direct-tcpip` (a forward, as `ssh -L` and SOCKS do), `forwarded-tcpip`, `x11`, or `channel-open` for any other kind. Global requests: `tcpip-forward` (`ssh -R`), or `global-request` for any other. Requests on the session channel: `subsystem` (SFTP among them), `x11-req`, or `channel-request` for any other. `unknown` should never appear. Recorded whether the request came before or after the session channel opened; before 8 December 2026 the ones after it were refused without an event |
| `target_host` | string | Where a forward was aimed, when the request carried one |
| `target_port` | integer | |

### `ssh.session_end`

| Field | Type | Notes |
|-------|------|-------|
| `duration_ms` | integer | |
| `command_count` | integer | |
| `username` | string | The account that got in, when one did |
| `classification` | string | `bot`, `likely_human` or `unknown` |
| `classification_score` | number | Negative leans bot, positive leans human, clamped to [-1, 1] |
| `classification_reason` | string | Which signals fired, in words |
| `agent_compatible` | boolean | From 18 December 2026. The session's shape (deliberate pauses, narrating or long commands, no line editing) is compatible with an LLM agent driving the shell. Compatible, not detected: a person pasting long commands at a deliberate pace can earn it, and an agent that leaks none of these signals does not. A triage hint for reading the transcript, beside the classification, never instead of it |
| `agent_score` | number | The compatibility score behind the label, 0 to 1. Not a probability |
| `agent_reason` | string | Which agent compatible signals fired, in words, including a cap that held the label off |
| `channel_mode` | string | From 18 December 2026. `shell` for an interactive shell, `exec` for a one shot exec request, `none` when no shell or exec request arrived |
| `pty_requested` | boolean | From 18 December 2026. The client asked for a pty before the shell or exec request |
| `session_end_reason` | string | From 18 December 2026. `shell_exit`, `exec_complete`, `auth_failed`, `no_channel`, `idle_timeout`, `session_timeout`, `command_limit` or `disconnect` |
| `command_limit_reached` | boolean | Present, `true`, when the session was ended at the 2000 command cap. Until 8 December 2026 an SSH session went on answering past the cap with nothing recorded |

`username` is `""` when no login succeeded.

### `telnet.*`

The Telnet events carry the fields of their SSH counterparts, with these
differences:

* `telnet.auth_attempt` has `username`, `password`, `auth_method` (always
  `password`), `accepted` and `rule`, and no `client_version`: Telnet has no
  client banner. A forced login is `after_failures`, as on SSH; before
  8 December 2026 the Telnet service wrote `accept_after_failures`.
* `telnet.command` has `command`, `command_argv0`, `seq`, `since_prev_ms`,
  `response_bytes`, `stderr_bytes` (always `0`, since a Telnet session is
  interactive and its errors reach the terminal with the rest, present from
  8 December 2026), `status`, `unknown`, `segments` and `output_truncated`.
  There is no `stdin`.
* `telnet.session_end` has `duration_ms`, `command_count`, `username`, the
  classification fields, the agent compatible fields, `channel_mode`
  (`shell` once a login reached the device shell, `none` before that),
  `session_end_reason` (the SSH values without `exec_complete` and
  `no_channel`) and `command_limit_reached`. There is no `pty_requested`:
  Telnet has no pty request to record.

The MITRE mapping asks with the Telnet event types. A rule that lists an
`ssh.*` type also covers its `telnet.*` counterpart, since a technique like
brute force or ingress tool transfer is the same whatever the transport, and
a rule that lists only a `telnet.*` type fires on Telnet alone. Before
8 December 2026 Telnet was mapped with the SSH types, and a Telnet only rule
loaded but never fired.

### `http.request`

The `session_id` of an HTTP event names the TCP connection: the requests of
one keep-alive connection, and the `http.login_attempt` one of them carried,
share it. Before 8 December 2026 every request had a new id, so an HTTP
"session" was one request and could not be joined to its login.

| Field | Type | Notes |
|-------|------|-------|
| `method` | string | |
| `path` | string | The request path with credentials in it redacted (`redact_url`) and control bytes escaped (`sanitize`). Traversal sequences are kept; nothing resolves the path |
| `query` | string | The query string from the request line, sensitive keys redacted. Present when the URL had one. Until 8 December 2026 it was rebuilt from the parsed parameters and also held the fields of a url-encoded POST body |
| `status` | integer | What the honeypot answered. 405 for a method the server does not allow (TRACE, PROPFIND, CONNECT, and anything but GET and POST on a login page) |
| `user_agent` | string | Pulled out of the headers for convenience. Always present, `""` when the client sent none |
| `headers` | object | Name to value. `Authorization`, `Proxy-Authorization`, `Cookie` and `Set-Cookie` are replaced with `[redacted]` |
| `headers_dropped` | integer | Present when the header count was capped |
| `body_bytes` | integer | Full size, even when the stored copy was cut |
| `body` | string | Present when the request had a body. Up to `http.max_body_recorded` bytes of it, except that a JSON, multipart or XML body is stored as `[redacted]` as a whole: those carry credentials and tokens in places the redaction cannot find reliably |
| `body_truncated` | boolean | Present with `body` |
| `session_request_count` | integer | From 18 December 2026. Requests on this connection so far, this one included |
| `session_distinct_user_agents` | integer | From 18 December 2026. Distinct user agents on this connection so far, counted by hash and capped at 16 |
| `session_distinct_paths` | integer | From 18 December 2026. Distinct paths on this connection so far, counted by hash and capped at 64 |
| `agent_compatible` | boolean | From 18 December 2026. The connection so far (user agents switched mid connection, enumeration across paths, a deliberate pace) is compatible with an agent. The same honesty rule as the shell label: compatible, not detected, and a person changing tools mid hunt can earn it. HTTP has no session end, so the connection's final word is its last request event |
| `agent_score` | number | The compatibility score behind the label, 0 to 1 |
| `agent_reason` | string | Which signals fired, in words |
| `decoy` | string | Present when a decoy answered: `env`, `git-config`, `config-php`, `backup-sql`, `aws-credentials`, `docker-compose`, `server-status`, `login-form`, `tomcat-manager`. A file in `http.decoy_dir` with no built in counterpart adds its own name up to the first dot |

### `http.login_attempt`

| Field | Type | Notes |
|-------|------|-------|
| `username` | string | From the first of `username`, `user`, `log`, `login`, `pma_username`, `email`, `uname`, `user_login`, `j_username` in the form, the top level of a JSON body, or an HTTP Basic header. `""` when none was sent |
| `password` | string | `[redacted]` when a password was supplied, `""` when none was. HTTP passwords are never recorded, unlike SSH and Telnet ones |
| `credential_source` | string | `form`, `json`, `basic` or `none` |
| `path` | string | |
| `accepted` | boolean | Always false |

### `capture.download`

Emitted whatever the outcome, because a refused download is often more
interesting than a successful one. Since 8 December 2026 the envelope
carries the `src_port`, `dst_port` and `geo` of the session that asked for the
download; before, `src_port` and `dst_port` were `0` and `geo` was absent.

The `mitre` envelope field is present only when the download succeeded
(`outcome` is `ok`): a blocked or failed download transferred nothing, so
it is not an ingress tool transfer, even though the rule matches any URL.

| Field | Type | Notes |
|-------|------|-------|
| `url` | string | What the attacker asked for |
| `outcome` | string | `ok`, `bad_scheme`, `blocked_address`, `too_large`, `timeout`, `cancelled`, `connect_failed`, `http_error`, `empty`, `internal_error` |
| `http_status` | integer | Always present. `0` when no HTTP response arrived: a refused or blocked address, a timeout, a connection failure, a bad scheme |
| `content_type` | string | When supplied by the server |
| `tls_unverified` | boolean | True when certificate verification failed and the download was retried without it |
| `final_url` | string | Present when redirects moved it |
| `blocked_range` | string | Present when `outcome` is `blocked_address`: `loopback`, `private`, `link_local`, `carrier_grade_nat`, `multicast`, `reserved`, `unspecified`, `benchmark`, `unique_local`, `unsupported_family` |
| `size_bytes` | integer | Present after a download, including a failed one, where it is the size of the partial body received; absent only for a blocked address, which has no body to measure |
| `sha256` | string | Present after a successful download, when the quarantine is enabled |
| `md5` | string | Same condition as `sha256` |
| `quarantined` | boolean | Present after a successful download. `false` when the quarantine is disabled or the store failed |
| `duplicate` | boolean | Same condition as `sha256`. True when this exact sample was already held |
| `stored_bytes` | integer | Same condition as `sha256`. Size of the encrypted archive, `0` when nothing was written |
| `evicted` | integer | Present when samples were removed to stay within the retention caps |
| `quarantine_path` | string | Archive file name, present when a new sample was quarantined |
| `error` | string | Present when something failed and said why: always with `blocked_address`, usually with the other failures. Absent for `empty`, which is its own explanation, and for `ok` unless the store failed |

### `capture.vt_lookup`

Emitted once for every sample that reached the quarantine, so each stored
`capture.download` has one. Before 8 December 2026 none was emitted for a
duplicate or with VirusTotal disabled. Lookups run on their own worker, so
the event can come well after its download; join the two by `sha256`.

The envelope carries the `mitre` technique of the download that produced
the sample (T1105, Ingress Tool Transfer), when the download event had one.

| Field | Type | Notes |
|-------|------|-------|
| `sha256` | string | |
| `vt_status` | string | `ok`; `not_found` (VirusTotal has never seen the hash); `pending` (known, no analysis yet, the counts are 0 and mean nothing); `disabled` (no key, nothing asked); `duplicate` (already held and looked up then, nothing asked); `rate_limited` (over the VirusTotal budget, or more than 64 hashes already waiting, which `error` says); `error` (including a lookup the shutdown cut, which `error` says) |
| `vt_detections` | integer | Always present. Malicious plus suspicious. Meaningful only with `ok`; `0` otherwise |
| `vt_total_engines` | integer | Always present. Meaningful only with `ok`; `0` otherwise |
| `vt_popular_label` | string | Present when VirusTotal gave one, so only with `ok`. For example `trojan.mirai/gafgyt` |
| `vt_first_seen` | string | Present when VirusTotal gave one, with `ok` or `pending` |
| `error` | string | Present with `error` and `rate_limited` when there is a reason to give |

`not_found` is the interesting outcome: nobody has seen that sample yet.

### `honeypot.lifecycle`

| Field | Type | Notes |
|-------|------|-------|
| `phase` | string | `start`, `heartbeat` (every 30 seconds) or `stop` |
| `version` | string | |
| `dropped_events` | integer | Events refused or evicted by the bounded bus |
| `dropped_capture_jobs` | integer | Jobs refused because the capture queue was full |
| `http_rate_limited` | integer | HTTP requests answered 429 and not recorded |
| `http_refused_connections` | integer | HTTP connections closed unanswered: per-address cap or full worker queue |
| `http_listen_failed` | boolean | Present, `true`, once the HTTP listener has stopped on its own |
| `ssh_refused_connections` | integer | SSH connections turned away by the per address rate, the per address cap or the session cap |
| `telnet_refused_connections` | integer | The same for Telnet |
| `written_events` | integer | |
| `write_failures` | integer | Short writes, usually a full disk |

## Worked examples

A refused login:

```json
{"schema_version":1,"event_id":"01JBQ3...","event_type":"ssh.auth_attempt",
 "timestamp":"2026-11-02T14:31:07.482Z","service":"ssh","sensor":"arapuca-sa-saopaulo-1",
 "src_ip":"203.0.113.45","src_port":54122,"dst_port":2222,"session_id":"01JBQ3...",
 "geo":{"country_iso":"CN","country":"China","city":"Hangzhou","asn":37963,
        "as_org":"Alibaba"},
 "mitre":{"technique_id":"T1110","technique":"Brute Force",
          "tactic":"Credential Access"},
 "username":"root","password":"123456","auth_method":"password",
 "accepted":false,"rule":"no_match","client_version":"SSH-2.0-libssh2_1.9.0"}
```

A download refused because it aimed at the cloud metadata service:

```json
{"schema_version":1,"event_id":"01JBQ4...","event_type":"capture.download",
 "timestamp":"2026-11-02T14:32:10.004Z","service":"capture","sensor":"arapuca-sa-saopaulo-1",
 "src_ip":"203.0.113.45","src_port":54122,"dst_port":2222,"session_id":"01JBQ3...",
 "url":"http://169.254.169.254/opc/v2/instance/","outcome":"blocked_address",
 "blocked_range":"link_local","http_status":0,
 "error":"refused to connect to a link_local address",
 "mitre":{"technique_id":"T1105","technique":"Ingress Tool Transfer",
          "tactic":"Command and Control"}}
```

## Useful NRQL

```sql
-- Passwords being sprayed right now, on SSH and Telnet (HTTP passwords
-- are never recorded)
SELECT count(*) FROM Log
WHERE logtype = 'arapuca' AND event_type IN ('ssh.auth_attempt', 'telnet.auth_attempt')
FACET service, password SINCE 7 days ago

-- Sessions that got in, and what they did, on either shell
SELECT timestamp, service, src_ip, command FROM Log
WHERE logtype = 'arapuca' AND event_type IN ('ssh.command', 'telnet.command')
AND session_id IN (
  SELECT uniques(session_id) FROM Log
  WHERE logtype = 'arapuca' AND event_type IN ('ssh.auth_attempt', 'telnet.auth_attempt')
  AND accepted IS TRUE
) SINCE 1 day ago

-- Everything, split by door
SELECT count(*) FROM Log WHERE logtype = 'arapuca'
FACET service SINCE 1 day ago

-- Attackers who tried to use the honeypot as a proxy
SELECT count(*) FROM Log
WHERE logtype = 'arapuca' AND event_type = 'ssh.channel_denied'
FACET src_ip, request_type, target_host SINCE 30 days ago

-- Samples nobody has seen before
SELECT sha256, url FROM Log
WHERE logtype = 'arapuca' AND event_type = 'capture.vt_lookup' AND vt_status = 'not_found'
SINCE 30 days ago

-- Telemetry gaps, which are worth knowing about
SELECT latest(dropped_events), latest(write_failures) FROM Log
WHERE logtype = 'arapuca' AND event_type = 'honeypot.lifecycle'
FACET sensor SINCE 7 days ago
```

## Handling of attacker text

Every string an attacker controls passes through `util::sanitize` before it
reaches an event:

* Invalid UTF-8 becomes a readable `\xNN` escape. `nlohmann::json` throws on
  invalid UTF-8, and a throw on a session thread would be a remote denial of
  service. The exact bytes sent are evidence, so they are escaped rather than
  dropped.
* Control characters become the same escape. A terminal escape sequence
  reaching an operator's screen through a transcript would let an attacker
  write to that screen.
* Overlong encodings, surrogate halves and out of range code points are
  rejected, so an overlong encoded slash cannot smuggle a path separator.
* Every field is length capped, and truncation never splits a UTF-8 sequence
  or a half written escape.

SSH and Telnet passwords go through the same sanitizing and the same cap,
`kMaxPassword` (512 bytes), as every other attacker string. What sets them
apart is that they are not redacted: the password an attacker tries is what
the honeypot is for. HTTP passwords are the opposite, never recorded, since
a person can type a real one into a login form by mistake.
