# Changelog

Notable changes to Arapuca. The format follows
[Keep a Changelog](https://keepachangelog.com/en/1.1.0/), and the project
follows [Semantic Versioning](https://semver.org/spec/v2.0.0.html).

The event schema has its own version, `schema_version` in every event, which
is bumped only on a breaking change to the envelope and is documented in
[`docs/EVENT_SCHEMA.md`](docs/EVENT_SCHEMA.md).

## [Unreleased]

### Removed

- The page's green CRT mode.

### Fixed

- The SSH shell's `netstat` lines up like net-tools: padded State and
  PID/Program name columns, `:::22` under `-n`, numeric owners, no UNIX
  table under `-ant`, and the "Not all processes" notice on standard
  error. `wget` quotes names as its UTF-8 locale does, says "written to
  stdout" for `-O -`, and answers `--spider` like the real one.
- The public page: pressing a city on the globe did nothing, the
  address search matched other networks (`1.2.3` also found
  `1.2.30.x`), the password check answered "tried" for the
  `(withheld)` label, and figures ignored the page language. Lists
  and charts now work from the keyboard, small text meets contrast,
  and the globe stops drawing when it is off screen.
- An awk program with `break`, `continue` or `next` outside the
  place mawk allows them (for example `END {break}`) aborted the
  process instead of reporting an error. Found by the fuzz nightly
  on 18 December 2026; the crashing input is kept in
  `tests/fuzz/crashes/shell/`, and the nightly now opens a tracking
  issue when a campaign fails instead of leaving the crash in an
  artifact nobody is told about.
- A collection sensor could start with the example persona values
  from `config/arapuca.collection.example.yaml` unchanged. The
  daemon now refuses and names the field; the showcase defaults
  still pass. The guard covers the whole template identity, not
  only the persona block: the sensor name, hostnames, banners,
  device address and server-status counters are refused too.
- The Azul sync could lose a journaled sample: a new sample that
  sorted first overwrote the pending journal, and an ambiguous
  dispatcher answer or a journal write failure after acceptance
  erased it and resent under a new timestamp. The pending sample
  now resumes first and the journal survives anything that does
  not prove refusal. A 401, 403 or 404 aborts the push instead of
  setting the whole backlog aside in silence; only 413 and 422 set
  a sample aside.
- A pure HTTP attacker who only took decoy files, and an SSH client
  who only asked for a proxy channel, never reached the IoC feed
  or the origin map. Both count as attacks now; a plain page fetch
  still does not. The map totals count the same attack clause as
  the origins they sit beside.

### Added

- The public page: a section bar, an activity chart by day or by
  hour with its values on the axis, four readings of the totals, the
  latest attempts under the globe, countries that turn the globe to
  themselves, and links from each technique to MITRE ATT&CK.
  The globe has a tour of the busiest origins, a card for the place
  in focus and momentum, and volume is drawn on one heat scale.
- The public export shows the shape of a command: known names, flags
  and system paths as typed, and a marker such as `<url>` or `<file>`
  for everything else, instead of `[arguments withheld]`.
- The personas live in time. Each persona's boot epoch, the HTTP access
  counter, the last SSH logins and a curated handful of `/tmp` files
  (16 files, 4 KiB each, 32 KiB total across both personas) persist in
  `persona-state.txt` beside the SSH host key (mode 0600, written by
  rename), so uptime, `/proc/uptime`, load averages, `server-status`
  accesses, the MOTD last login and `/var/log/auth.log` keep moving
  forward across restarts instead of resetting, and a mark left in
  `/tmp` is still there next login. Remembered content is data only:
  it is put back into the fake filesystem and never executed.
- `ping`, `find`, `stat`, `file`, `clear` and `tty` on the SSH host
  (ping is staged: the neighbours in the story answer, the empty LAN
  does not; no socket is opened), and `ping`, `stat`, `clear` and
  `tty` as BusyBox applets on the camera. A populated `/sys` and
  `/dev` on both personas, and a `ps`/`top`/`/proc` that list systemd,
  nginx, postgres, cron and the app the listening ports imply.

### Changed

- cpp-httplib moved from v0.70.0 to v0.72.0, with the admission patch
  rebased. A `Range` on a decoy file is now answered with 206, as Apache
  does, instead of the whole file.
- The SSH wire looks like OpenSSH 8.9 on Ubuntu 22.04: its KEXINIT
  algorithm lists in its order, RSA and ECDSA host keys beside the
  ed25519 one, `publickey` and `keyboard-interactive` offered beside
  `password` (a key query is answered "sign it", the signed attempt
  refused and recorded by fingerprint; keyboard-interactive prompts
  `Password: ` with echo off and refuses the answer, which libssh
  0.10 cannot read back, so it is not recorded), and MaxAuthTries 6
  with a disconnect after the sixth failure (libssh does not deliver the disconnect message text to the client, measured with OpenSSH).
- Failed logins take the time the real programs take: 200-300 ms on
  SSH, 0.9-1.4 s on Telnet, with variation; command answers carry a
  small bounded jitter, different per persona.
- Identity is one story: `id`, `$UID` and `/proc/self/status` agree
  (mdias is 1001 everywhere), ubuntu has uid 1002, a home and sudo,
  `/etc/shadow` and `/root` are closed to non-root through every tool
  that reads a file, sudo follows the sudo group (prompt, then the
  command runs), files a user creates belong to them and date from
  now, `db-internal` is the database host, and on the camera `admin`
  is in passwd/group with no sudo group, ps names admin, and Sofia
  fits the partition `df`, `/proc/mtd` and the kernel command line
  describe.


* A per-sensor persona in the configuration (`persona.machine_id`, the
  SSH and Telnet MAC addresses, the decoy secrets and the server-status
  counters) and `http.external_port` for the port error pages announce.
  The defaults are the public showcase sensor's face, so the shipped
  configuration behaves as before; a collection sensor sets its own
  values and keeps them out of the repository. The separation checklist
  is `docs/SHOWCASE-AND-COLLECTION.md`, with
  `config/arapuca.collection.example.yaml` as the template.
- Telnet camera persona with BusyBox ash and simulated processes, `/proc`, and network state.

* The public map zooms and pans: a wheel or a pinch over it magnifies the map
  rather than the page, a drag moves it, the arrow keys and `+`, `-` and `0`
  work when it has focus, and a control in the corner resets the view.
* A link preview image. `web/card.html` is rendered to `web/og.png` by
  `scripts/render_social_card.sh`, so sharing the page shows the map rather
  than an empty rectangle.
* A session replay on the public page: the busiest captured session is
  exported with each command's `seq` and `since_prev_ms`, and a terminal
  panel plays it back at the attacker's own rhythm, with play, pause and
  restart, a static render under reduced motion, and the panel hidden until a
  session is worth showing.
* ThreadSanitizer runs in CI and in `scripts/verify.sh`. The preset existed
  from the first commit and nothing ever ran it, on a daemon that is threaded
  throughout.
* Coverage measurement: a `coverage` preset, `scripts/coverage.sh`, and a CI
  job that publishes the HTML report as an artifact and fails under a floor.
* CodeQL analysis for C++ and Python, on every push and weekly.
* Trivy scanning of the container image, with the findings uploaded to the
  security tab and a CycloneDX bill of materials kept as an artifact.
* A nightly fuzzing campaign, ten minutes per target with a corpus that
  accumulates between runs, separate from the sixty second smoke test on
  pull requests.
* A Telnet honeypot on port 23 with a BusyBox persona, for the IoT botnets
  that only knock on 23. It has its own Mirai-style credential list and an
  embedded device filesystem, answers the `/bin/busybox` applet probe the
  bots fingerprint with, and feeds `wget` and `tftp` downloads into the same
  capture engine. New `telnet.*` events, which the public page and the IoC
  feed now include.
* The HTTP honeypot is now exposed on 8080 as well as 80, for the scanners
  that only ever probe the alt-HTTP port.
* Tests for the Python in `tools/`, which had ruff and mypy but no tests,
  wired into the CI job and the contributing gate.
* `ruff` and `mypy --strict` over `tools/`, which previously had no checks at
  all and only ever runs unattended on a schedule.
* Keyless cosign signatures on every published container image, so a pull
  can be checked against the workflow and repository that built it.
* A release workflow: a `v*` tag is verified against the version in
  `CMakeLists.txt` and this changelog, built and tested, and turned into a
  GitHub release whose notes are the changelog section for that version.
* `SECURITY.md`, `CONTRIBUTING.md`, this changelog, issue forms and a pull
  request template.
* The session replay is now a picker: the export ships the five busiest
  sessions rather than only the busiest one, each labelled with its country,
  its masked address and which honeypot it typed into, and the panel plays
  back whichever one the visitor chooses.
* The replay panel is a terminal window: a title bar carrying the shell and
  host the attacker actually saw, the prompt the honeypot itself printed
  (bash on SSH, BusyBox ash on Telnet), a status line with where the session
  came from, and a progress bar through its commands.
* The invitation on the public page names all four doors and offers a
  `telnet` command with the factory default those bots spray, after three of
  the four surfaces had gone unmentioned since the Telnet honeypot landed.
* The attack map is a globe: an orthographic projection that spins on its own
  and turns under the pointer, at the top of the page beside the headline
  rather than a thousand pixels below it.
* Phosphor mode, a boot sequence typed out before the page appears, and the
  passwords attackers tried falling behind the headline.
* "What they try" is no longer three tables. The credential pairs are shown
  as pairs, because a bot sends `root` and `123456` together; the passwords
  are a treemap, because one address repeating a dozen words looks nothing
  like a dozen words shared out; the commands are grouped under the ATT&CK
  technique the sensor mapped them to; and the stages of an attack are laid
  out in the order the sensor saw them, playable one step at a time. There is
  also a box to type a password into, which says whether this sensor has
  already been offered it and what shape it is. The comparison runs in the
  browser and nothing typed is sent anywhere.
* A terminal on the public page. A visitor types `ls -la` or
  `cat /opt/app/.env` and gets the answer the honeypot itself would give: the
  filesystem under it is generated from `config/filesystem.yaml` by
  `tools/shell_export.py`, and a test fails the build if the two drift. The
  page fetches nothing, so `wget` says what the sensor would do rather than
  doing it from a reader's browser.

### Changed

* `arapucad --health-check` is the container health check in the image and in
  Compose, so neither needs a shell. The alert policy has six conditions: a
  pipeline losing events and a dead HTTP listener were added.
* Telnet commands and logins are mapped to ATT&CK with the Telnet event types.
  A rule written for an SSH type covers Telnet too, and the rule file is
  checked for technique id format, a tactic and repeated ids.
* `live.json`, the IoC JSON files and the weekly report name their sensor.
  `ARAPUCA_SENSOR_ALIASES` adds older names of a sensor to its queries.
* The 0.1.0 entry below said the alert policy had eight conditions. It had
  four.
* The public page moved from Netlify to GitHub Pages. Netlify's credit based
  pricing charges 15 credits per production deploy out of 300 a month, which
  is 20 deploys, and the hourly live map refresh alone wants 720. Pages has no
  per deploy cost, and its ten builds an hour ceiling does not apply to a
  workflow that uploads the artifact itself.
* The response headers `netlify.toml` set are gone with it. The content
  security policy moved into a `<meta>` element; `frame-ancestors` is ignored
  there, and `X-Content-Type-Options`, `X-Frame-Options` and
  `Permissions-Policy` have no meta equivalent.
* cpp-httplib moved from v0.64.0 to v0.70.0, with the admission patch rebased.
* Quarantine samples are now stored with WinZip AES-256 instead of legacy
  PKWARE ZipCrypto. minizip-ng 4.2.2 is fetched by CMake and pinned by tag and
  commit hash, since noble ships no minizip-ng package; the system libminizip
  is no longer used, in the build or in the image. Samples stored before the
  switch still read: minizip-ng decrypts both ciphers with the same password.

### Fixed

* The HTTP wire now reads as the Apache it impersonates: a Date header
  first and Content-Type last on every response, Keep-Alive only when
  the client asks and counting down from 100, errors that keep the
  connection, OPTIONS answered 200 with Allow, an unknown method 501
  where a known unrouted one is 405, HTTP/1.1 without Host a 400,
  paths normalised as Apache maps them (//.env is the decoy), and
  /index.html answering with the panel. The 429 carries the Apache
  error page, Server and Retry-After instead of an empty body with
  Connection: close twice. Decoys refuse write methods, the fabricated
  bcrypt hashes and AWS pair have valid shapes (the AWS pair is no
  longer the documentation example), /favicon.ico and /robots.txt
  answer, the login page varies by path, and server-status counters
  derive from the clock so they never go backwards across a restart.
  Golden tests pin the raw response shape.
* Second audit, 7 December 2026: connection rate and password caps per
  address, a hard session deadline, private host key permissions, bidi and C1
  controls escaped in recorded text, HTTP logins read from the fields real
  products use, a 405 with `Allow` for unsupported methods, a session id per
  HTTP connection, decoys that refuse links and oversized files, unknown
  configuration keys reported, the shell history capped in bytes, `kill`
  that ends only a fatal signal's job, and `grep` long options read whole.
  Each has a regression test.
* Intermittent `ctest --preset dev` failures in the shell parity tests. The
  unoptimised build kept the release time budget per line and ran out of it
  under parallel load; it now gets ten times the budget.
* The service filter chips on the public page did nothing. They set `hidden`
  on a feed row, but the row's own `display: grid` beat the user agent's
  `[hidden]` rule, so every row stayed on screen.
* A release tag built a container image and then threw it away: the publish
  job was triggered by `v*` tags but its condition only ever allowed `main`.
  Tags now publish `:v1.2.3`, `:1.2.3` and `:latest`.
* The README showed two broken images where the dashboard screenshots will
  go. It now describes what the dashboards contain, which is true today.

## [0.1.0] - 2026-11-02

First public release: the sensor is live on a public address and collecting.

### Added

* **SSH honeypot** on libssh, accepting only credentials from a list of the
  weak ones real brute forcers try, with every attempt recorded whether it
  worked or not. Port forwarding, X11, agent forwarding and every subsystem
  are refused at the callback level.
* **Fake shell** with more than forty commands over an in memory filesystem,
  and a line editor that records the keystrokes rather than the result.
* **HTTP honeypot** with an admin panel on the paths scanners actually
  request and decoy files holding fabricated credentials.
* **Capture engine**: an attacker's `wget` or `curl` is fetched on a worker
  thread with hard timeouts and a size cap, validated against an address
  policy that rejects private ranges, loopback and the cloud metadata service
  on the resolved address at every redirect hop, quarantined as an encrypted
  read only `<sha256>.zip`, and looked up on VirusTotal by hash alone.
* **Enrichment**: GeoIP from DB-IP Lite, MITRE ATT&CK mapping from rules in
  YAML, and a session classifier that reads typing rhythm.
* **Observability**: one JSON object per line on a documented schema, shipped
  by the New Relic Infrastructure Agent, with two dashboards and an alert
  policy of four conditions defined in Terraform.
* **Infrastructure**: Terraform for Oracle Cloud, Ansible that moves the real
  SSH daemon before it opens port 22, a multi architecture container that
  runs unprivileged on a read only filesystem with no capabilities.
* **The public page**: a bilingual live map of attack origins, deployed on
  Netlify from data a scheduled job exports, so the New Relic key never
  reaches a browser.
* **Gates**: a four way build matrix, ASan and UBSan, libFuzzer targets with
  a committed corpus, clang-tidy, and a CI check that fails the build if a
  process spawning primitive appears anywhere in the sources.

<!-- No tag has been cut yet, so the version headings above carry no
     compare or release links: the links that used to sit here pointed
     at a v0.1.0 tag and release that do not exist. Add the links back
     in the commit that cuts the first tag. -->
