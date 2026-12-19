# Deployment

The sensor runs on a single Oracle Cloud Always Free instance. Everything below
was exercised on a real tenancy, and the failure modes documented here were all
hit for real while bringing the first sensor up.

## Instance

| Property | Value |
|----------|-------|
| Shape | `VM.Standard.E2.1.Micro` (Always Free) |
| Resources | 1 OCPU, 1 GB RAM, 50 GB boot volume |
| Image | Canonical Ubuntu 24.04 LTS, x86_64 |
| Region | the tenancy home region (Always Free resources exist only there) |
| Public address | a reserved public IP, so the sensor keeps its address across rebuilds |

The Ampere A1 shape (up to 4 OCPU and 24 GB) is the better machine and the code
runs on arm64 as well, but A1 capacity is frequently exhausted in some regions
and a launch fails with `Out of host capacity`. The micro shape is what is
reliably obtainable, so it is what the deployment targets. 1 GB of RAM is tight
once Docker and the New Relic agent are resident, which is why cloud-init
creates a 2 GB swap file.

Use `arapuca-sa-saopaulo-1` for the São Paulo deployment and reserve
`arapuca-au-sydney-1` for Sydney. Set `ARAPUCA_SENSOR_NAME` consistently
on the sensor and its scheduled export jobs. The export tools also accept
`--sensor`.

OCI Always Free compute is available only in the tenancy's home region.
A Sydney deployment needs a tenancy with home region `ap-sydney-1` or
a VPS in Sydney.

Initialize each Terraform root with an existing remote state bucket, its
region and a distinct key. Use `terraform init -backend-config=bucket=<STATE_BUCKET>
-backend-config=region=<STATE_REGION> -backend-config=key=<STATE_KEY>` after
substituting your values. For an existing local deployment, use
`terraform init -migrate-state` with those same backend settings.

## A second sensor

Nothing here creates the Sydney infrastructure; this is what a second
sensor needs from the code, which is ready for it.

A sensor run to collect, rather than as the declared showcase, also
needs its own persona: the defaults are the showcase sensor's published
face. `docs/SHOWCASE-AND-COLLECTION.md` is the separation checklist, and
`config/arapuca.collection.example.yaml` is the template to fill in and
keep out of the repository.

- **Name.** `sensor_name` (or `ARAPUCA_SENSOR_NAME`) must be a letter or
  digit followed by letters, digits, `-` or `_`, at most 128 characters.
  The daemon refuses anything else at startup, because the export tools
  splice the name into NRQL and refuse it there too.
- **One source for the name.** Compose passes `ARAPUCA_SENSOR_NAME` only
  when the host's `.env` sets it, which Ansible does from `sensor_name`.
  Otherwise the configuration file's `sensor_name` applies. Set the same
  value as the `ARAPUCA_SENSOR_NAME` repository variable, or pass
  `--sensor`, for the export jobs of that sensor.
- **Renames.** A sensor that shipped under an older name keeps its history
  when the run sets `ARAPUCA_SENSOR_ALIASES` to the old names, comma
  separated. The built-in alias of the São Paulo sensor stays.
- **Outputs.** `live.json`, the IoC JSON files and the weekly report all
  name the sensor they describe. They are still written to the same paths;
  give a second sensor its own with `--output`.
- **VirusTotal.** `capture.virustotal.requests_per_day` is a budget per
  sensor, but VirusTotal counts per key. Two sensors on one key must split
  the key's quota between them.
- **Health.** The image, Compose and Ansible use the same check,
  `arapucad --health-check`, and Ansible waits for every published port.

## Network

The VCN carries one public subnet and a single security list. Ports are opened
in the order the honeypot can safely accept them:

| Port | When it opens | Why |
|------|---------------|-----|
| operator SSH (high, non standard) | at provisioning | the only management path |
| 22 | only once the honeypot container is running | this is the trap, never the real sshd |
| 23 | only once the honeypot container is running | the Telnet trap, a BusyBox camera |
| 80 | only once the honeypot container is running | the fake admin panel |
| 8080 | only once the honeypot container is running | the same HTTP trap, for scanners that only probe the alt-HTTP port |

Safety invariant S6: the real sshd is moved off port 22 before port 22 is ever
reachable. The security list does not open 22 at provisioning time at all, so
there is no window in which a real sshd is exposed there.

## cloud-init

`deploy/cloud-init/bootstrap.yaml.tmpl` carries the real port as
`__REAL_SSH_PORT__` and is rendered at apply time. The literal port is not
committed, because this repository is public.

The template only writes configuration and then reboots. That shape is not a
stylistic choice, it is the result of three failed provisioning attempts:

1. **A synchronous `systemctl restart ssh.socket` from inside cloud-init
   deadlocks the boot.** `ssh.socket` is ordered after `cloud-init.service`, so
   systemd waits for cloud-init to finish before touching the socket, while
   cloud-init waits for the restart to return. The boot stops dead. The
   instance still answers TCP, because the kernel and the network came up
   first, but there is no sshd, no snapd and therefore no Oracle Cloud Agent,
   which leaves it completely unmanageable.
2. **`--no-block` avoids the hang but not the problem.** The boot completed in
   119 seconds, cleanly, and the port still did not move. A plain reboot of
   that instance did not fix it either, which ruled out the configuration files
   themselves.
3. **Writing configuration and rebooting works.** No service is restarted
   underneath a running cloud-init, socket activation is disabled in favour of
   the plain `ssh.service`, and the second boot starts sshd from the final
   configuration with no ordering question to get wrong.

The template also pre-answers the debconf questions for `iptables-persistent`.
Without that the package install blocks forever on a non interactive boot,
holding the dpkg lock, which in turn blocks snapd and the Oracle Cloud Agent.

## Diagnosing an instance you cannot reach

When the management port is the thing that is broken, the usual tools are gone.
Two channels still work and neither needs an open port:

**Serial console history.** Read only, and it shows the whole boot including
every line cloud-init printed:

```bash
oci compute console-history capture --instance-id "$INSTANCE"
oci compute console-history get-content \
    --instance-console-history-id "$HISTORY" --length 400000 --file console.txt
```

This is what identified the systemd deadlock: the log simply stops at
`systemctl restart ssh.socket` and nothing follows it.

**Oracle Cloud Agent run command.** Executes a script inside the instance with
no network path from the operator:

```bash
oci instance-agent command create --compartment-id "$COMPARTMENT" \
    --timeout-in-seconds 120 --target "{\"instanceId\":\"$INSTANCE\"}" \
    --content file://command.json --display-name diag
```

It only works when the instance is healthy enough to run the agent, so it is
the second thing to try, not the first. A command that stays in `ACCEPTED` with
delivery `VISIBLE` for several minutes is itself a strong signal that the
instance is wedged.

Every boot also writes the listening sockets to the serial console through
`arapuca-console-report.service`, so the console history answers the question
"where is sshd listening" without any access at all.

## Telling a closed port from a blocked one

Three outcomes, three different causes, and confusing them wastes hours:

| Result | Meaning |
|--------|---------|
| Connection timed out | the OCI security list is dropping the packet |
| No route to host | the packet reached the host and a local `iptables REJECT` refused it |
| Connection refused | the packet reached a listening stack and nothing was bound to that port |

Comparing a port that is open in the security list against one that is not
isolates the layer immediately.

## Remaining hardening, handled by Ansible in phase 7

* Remove `rpcbind`, which the stock image leaves listening on port 111.
* fail2ban on the operator SSH port.
* Unattended upgrades, already enabled by cloud-init.
* Docker, the New Relic Infrastructure Agent, and the compose stack.

## Moving the quarantine to the host mount

The quarantine used to be a named Docker volume, `arapuca_arapuca-quarantine`.
It is now the host directory `/var/lib/arapuca/quarantine`, mounted `noexec` by
`arapuca-quarantine-mount.service`, because Docker's volume driver does not
apply `noexec`. The playbook refuses to start the honeypot unless the host and
the container both see the mount as `noexec`.

On an instance that already has samples in the old volume, copy them before
running the playbook. Stop the honeypot first so nothing is written during the
copy:

```bash
docker compose -f /opt/arapuca/docker-compose.yml stop
docker run --rm \
  -v arapuca_arapuca-quarantine:/from:ro \
  -v /var/lib/arapuca/quarantine:/to \
  ubuntu:24.04 sh -c 'cp -a /from/. /to/ && chown -R 10001:10001 /to'
```

Then run the playbook. Check the copy first: `ls /var/lib/arapuca/quarantine`
should list the same `.zip` files as the old volume, and
`docker run --rm -v arapuca_arapuca-quarantine:/from:ro ubuntu:24.04 ls /from`
should match. Only then remove the old volume with
`docker volume rm arapuca_arapuca-quarantine`. A fresh instance has no old
volume and needs none of this.

To confirm the mount on the host:

```bash
findmnt -no OPTIONS --target /var/lib/arapuca/quarantine   # must contain noexec
```

### Diagnosing missing samples

On the sensor, summarize the current capture log without printing source
addresses or requested URLs:

```bash
docker exec arapuca tail -n 10000 /var/log/arapuca/events.jsonl |
  jq -r 'select(.event_type == "capture.download") |
    [.outcome, (.quarantined | tostring), ((.error // "") != "" | tostring)] |
    @tsv' | sort | uniq -c
```

The columns after the count are download outcome, quarantine result and
whether an error was recorded. A quarantine result of `null` means the event
has no such field.

- `bad_scheme` means the downloader refused the protocol. Telnet can record
  FTP and TFTP requests, but the downloader accepts HTTP and HTTPS only.
- `timeout`, `connect_failed` and `http_error` indicate download failures.
- `cancelled` means the sensor stopped before or during the transfer. It is
  not a download failure.
- `ok` with `quarantined=false` and an error calls for checking the stored
  error locally, along with the quarantine mount and write access for UID
  10001. Run `docker exec --user 10001:10001 arapuca test -w /var/lib/arapuca/quarantine`
  to check access as the daemon user. If there is no error, check the running
  capture configuration.
- An empty summary only covers the selected log window. Check rotated logs
  or New Relic before drawing conclusions about earlier activity. If the
  window includes commands requesting downloads but no capture events, check
  whether capture is enabled and whether requests were refused before queuing.

### Health check

The daemon writes a lifecycle heartbeat every 30 seconds. Compose checks
that the event log was updated within the last two minutes. Deploy the Compose
file with a signed image that includes the heartbeat. Update the pinned digest
after the image publishing workflow succeeds. The check covers local event
writes. Check New Relic separately for ingestion.

The New Relic silence condition monitors non-lifecycle events for the
configured sensor. New Relic starts tracking loss of signal after the first
matching event. In a staging deployment, send an HTTP request to the sensor
and verify that its event reaches New Relic. Then leave the sensor running
without matching traffic for an hour and confirm that an incident opens
while lifecycle heartbeats continue arriving. A new matching event restores
the signal.

[New Relic loss-of-signal documentation](https://docs.newrelic.com/docs/alerts/create-alert/create-alert-condition/create-nrql-alert-conditions/#loss-of-signal)

## Verifying the image before it runs

The published image carries three attestations, tied to the
`docker.yml` workflow on `main` or on a release tag. Two are checked
on the host before the sensor starts; the third is checked by CI
and by hand, not on the host:

* the cosign signature, checked by the Ansible playbook on the host
  and by CI against the digest pinned in the playbook;
* the CycloneDX SBOM attestations, one per architecture, checked in
  the same two places;
* the GitHub build provenance attestation, checked by CI against
  the pinned digest (`gh attestation verify`, anchored to this
  repository, the `docker.yml` signer workflow and the SLSA
  provenance predicate; `--owner` alone would accept any
  attestation from any of the owner's repositories). The playbook
  does not check it. By hand, with the ref the image was built from
  (`refs/heads/main`, or `refs/tags/v<version>` for a release):

```bash
gh attestation verify oci://ghcr.io/carloszambonii/arapuca@<digest> \
  --repo CarlosZambonii/arapuca \
  --signer-workflow CarlosZambonii/arapuca/.github/workflows/docker.yml \
  --source-ref refs/heads/main \
  --predicate-type https://slsa.dev/provenance/v1
```

Each SBOM describes one architecture of the image, meaning the
Ubuntu packages in that variant; the release attaches both.
The libraries CMake fetches and compiles into the binary
(nlohmann/json, spdlog, cpp-httplib, minizip-ng) are not packages
in the image and are not in the SBOM; their record is the exact
tag and commit hash pinned in `cmake/Dependencies.cmake` and
listed in [`DEPENDENCIES.md`](DEPENDENCIES.md). Read the two
together and nothing compiled into the daemon is unaccounted for,
but neither one alone is the whole list.
