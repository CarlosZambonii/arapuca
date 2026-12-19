# Scheduling the Azul sync

`tools/azul_sync.py` only moves samples when it runs. These two example
units run it hourly on the machine that hosts Azul, so the link does not
depend on remembering.

The service runs `%h/arapuca/.venv/bin/python`, so create that
environment first, from the repository root:

```bash
python3 -m venv .venv
.venv/bin/pip install --require-hashes -r tools/requirements-azul.lock
```

The environment file holds `ARAPUCA_QUARANTINE_PASSWORD` and
`ARAPUCA_SSH_HOST` (see the service example). Nothing here is
active: copy the `.example` files to
`~/.config/systemd/user/` without the suffix, fill in the paths, the
dispatcher and the environment file, record the VPS host key in
`~/.ssh/known_hosts` once by hand (the sync checks it strictly), and
create the state directory the unit's `ReadWritePaths=` names, which
systemd refuses to start without (a different `--local-dir` needs
its path in `ReadWritePaths=` too, or `ProtectSystem=strict` makes
it read-only):

```bash
mkdir -p ~/.local/share/arapuca ~/.config/arapuca
```

Then:

```bash
systemctl --user daemon-reload
systemctl --user enable --now arapuca-azul-sync.timer
systemctl --user start arapuca-azul-sync.service   # one run now, to check
journalctl --user -u arapuca-azul-sync.service
```

A failed run exits nonzero. Wire `OnFailure=` in the service to whatever
alerts the operator; without it, a broken sync fails silently in the
journal. Samples the dispatcher refuses for their own sake (413, 422) are
set aside in the dead-letter file and named in the run summary instead of
failing every run, so check the summary after fixing a dispatcher-side
cause and run `push --retry-dead` once. A refusal of the run itself
(401, 403, 404) aborts the push and fails the unit, which is the alert.
