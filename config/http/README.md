# Decoy files

Files in this directory are served by the HTTP honeypot in place of the built
in set. The built in decoys live in `src/http/decoys.cpp` and are used when
this directory is empty or missing, so a bare checkout is still a working trap.

## Naming

A file name here maps to the request paths it answers, because some of those
paths cannot be file names in a repository checkout:

| File name | Request paths |
|-----------|---------------|
| `dot-env` | `/.env`, `/.env.local`, `/.env.production`, `/api/.env` |
| `git-config` | `/.git/config` (`/.git/HEAD` stays the built in ref line) |
| `backup.sql` | `/backup.sql`, `/dump.sql`, `/db.sql`, `/database.sql` |
| `config.php` | `/config.php`, `/wp-config.php`, `/configuration.php` |
| `aws-credentials` | `/.aws/credentials`, `/credentials` |
| `docker-compose.yml` | `/docker-compose.yml`, `/docker-compose.yaml` |
| `favicon.ico` | `/favicon.ico` |
| `robots.txt` | `/robots.txt` |
| anything else | `/<file name>` |

A file that replaces a built in decoy keeps that decoy's label and content
type. Any other file is labelled with its name up to the first dot and served
with the content type of its extension (`text/plain` when there is none).
An empty or unreadable file, a file over 1 MiB, and a symbolic link are not
served; each is logged at startup. At most 64 files are loaded.

A file whose name starts with `README` is never served, even though it
would otherwise map to `/README...`. This directory is operator material:
its README describes the server, so serving it would hand a scanner a page
that says what the machine is. Keep the notes here and the decoys apart.

## Writing a decoy

A scanner that asks for `/.env` and gets a 404 learns nothing and moves on.
One that gets a plausible `.env` takes the credentials away, and whatever it
does with them next is visible from somewhere else. That makes a decoy hit one
of the highest signal events this honeypot produces, so the content is worth
getting right:

* Shape the values like the real thing, including key lengths and prefixes.
  An AWS key that is the wrong length is noticed.
* Keep the file internally consistent with the rest of the fake machine. The
  database host in `.env` should be the host that appears in `/etc/hosts` in
  the fake filesystem.
* Never use a real credential, a real internal hostname, or a real public
  address. Everything here is published in a public repository.
* Use reserved ranges (`10.0.0.0/8`, `198.51.100.0/24`) and the `.invalid`
  top level domain for anything that looks like an address.

Every value in the built in set is fabricated and opens nothing. The
database password, the application key and the AWS pair in the built in
set come from the `persona` section of the configuration, whose defaults
are the showcase sensor's published values; a collection sensor sets its
own there, or replaces the files here. See
`docs/SHOWCASE-AND-COLLECTION.md`.
