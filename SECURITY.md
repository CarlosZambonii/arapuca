# Security policy

## What is in scope

Arapuca is a honeypot. It is **meant** to be attacked, and most of what looks
like a vulnerability in it is the product working: weak passwords are accepted
on purpose, the shell hands out credentials that open nothing, and the decoy
files at `/.env` and `/.git/config` contain fabricated secrets.

A report is in scope if it describes a way to make the honeypot do something
outside its own sandbox. Concretely, any of these is a defect, not a feature:

* Executing anything an attacker sends. Nothing is ever executed; every shell
  response is fabricated or read from an in memory filesystem.
* Reaching a real service through the honeypot: port forwarding, tunnelling,
  a subsystem, or a download aimed at a private range, at loopback, or at the
  cloud metadata service on `169.254.169.254`.
* Reading or writing anything on the host outside the paths the container is
  given, including a path traversal out of the virtual filesystem.
* Filling the disk, exhausting memory, or keeping the process down, from a
  single connection or a cheap sequence of them.
* Uploading a captured sample anywhere, or any path that sends a file rather
  than a hash to a third party. `tools/azul_sync.py` is not such a path: it
  runs off the sensor, pulls the encrypted archives over SSH, and sends them
  only to an Azul instance the operator runs. A way to make it send elsewhere,
  or to make the sensor send at all, is in scope.
* A secret reaching the repository, a log, the public page or a build log.

## What is not in scope

* Guessing a password and getting a shell. That is the invitation.
* The fabricated credentials in the decoy files.
* Findings against `carloszambonii.github.io/arapuca` that amount to it
  being a static page with no backend.
* Denial of service against the live sensor by volume. It is a single always
  free instance; flooding it proves nothing and takes the sensor off the air
  for everyone else.

## Reporting

Use GitHub's private vulnerability reporting:
**[Report a vulnerability](https://github.com/CarlosZambonii/arapuca/security/advisories/new)**.

Please include the version or commit, the configuration, and the smallest
input that reproduces it. A crashing input from the fuzzers is ideal: drop it
in as a file and say which target found it.

Expect a first reply within seven days. There is no bounty programme: this is
a portfolio project run by one person, and a credit in the advisory and in the
changelog is what is on offer.

## Supported versions

`main` only. Each release is a tag and a container image on GHCR; fixes land
on `main` and go out in the next tag rather than being backported.

## Quarantine encryption

Captured samples are stored as `<sha256>.zip`, encrypted with
`capture.zip_password`. That password is the public malware sharing
convention and is published in `config/arapuca.yaml` on purpose: it is not a
secret and is not meant to be one. The encryption has two jobs only, to keep
antivirus on an analyst's machine from deleting a sample on sight and to stop
an accidental double click. An operator who wants a private password sets
`ARAPUCA_QUARANTINE_PASSWORD`, which overrides the file and keeps the value
out of the image.

New samples are written with WinZip AES-256 (minizip-ng, fetched and pinned
in `cmake/Dependencies.cmake`). The password is still the shared convention,
not a per-sample secret: AES-256 raises the cost of recovering a sample from
the archive alone, but anyone who knows the published password opens it, so
it is still not a confidentiality control. Treat the quarantine as sensitive
storage and restrict access to the host and to the quarantine mount. Samples
stored before the switch use legacy PKWARE ZipCrypto and remain readable:
minizip-ng decrypts both ciphers, and a ZipCrypto fixture is covered by a
regression test.

On startup, Arapuca removes legacy passwords from canonical quarantine
sidecars and the historical password comment from canonical ZIP archives.
It replaces each artifact atomically and preserves the encrypted ZIP entries
and their archive's modification time.

## GeoIP database downloads

The DB-IP Lite databases are downloaded over HTTPS only and checked for a
valid gzip CRC, a plausible size (>= 1 MB), and the MaxMind DB metadata
marker; a file that fails any check is not installed and the previous
database stays (`deploy/ansible/site.yml`, the `arapuca-geoip-update`
script). DB-IP publishes no checksum or signature for the Lite files, so the
download cannot be verified against the publisher. The residual risk (a
compromised db-ip.com serving a well-formed but wrong database) is
accepted: the honeypot only reads the database to label events. A
deployment with MaxMind credentials uses the `geoipupdate` path in the same
playbook instead.
