# The showcase sensor and a collection sensor

Arapuca has a public face on purpose. The showcase sensor is declared,
linked from the project page, and anyone is invited to probe it. That is
not a leak to plug: it is how the project shows its work.

The problem is only that a second sensor, run to collect, must not wear
the same face. Everything the showcase serves is published in this
repository: the hostnames, the banners, the login page, the decoy files
and their fabricated secrets, the machine-id, the MAC addresses and the
server-status counters. A collection sensor with the defaults is
recognisable by hash, by string search, and by anyone who read the
showcase first. So the showcase keeps a disposable, public identity, and
a collection sensor gets its own, generated per sensor and kept out of
the repository.

## What is configurable per sensor

The defaults in the code are the showcase identity, so the shipped
configuration and a bare checkout behave exactly as before. A collection
sensor overrides them in its own configuration file, which is not
committed. `config/arapuca.collection.example.yaml` is the template:
copy it, generate fresh values for every identity field (the persona
block, and the sensor name, hostnames, banners and device address
around it), and keep the filled copy with the deployment, not in
git. The daemon enforces the identity fields: it refuses to start
while any of them still holds the template's example value, and
names the field. The showcase defaults are a different set and are
not refused. That enforcement covers the identity values, not the
whole template: ports (`http.external_port` and the listeners), the
shipped decoy files and the shipped filesystem are the operator's
to review against the checklist below, and a collection sensor that
keeps them keeps a published tell.

| Surface | Keys |
|---------|------|
| Sensor name in events | `sensor_name` |
| SSH host | `ssh.hostname`, `ssh.banner`, `persona.machine_id`, `persona.ssh_mac_address` |
| Telnet camera | `telnet.hostname`, `telnet.device_ip`, `persona.telnet_mac_address` |
| HTTP server | `http.server_header`, `http.external_port` |
| Decoy secrets | `persona.decoy_db_password`, `persona.decoy_app_key`, `persona.decoy_aws_access_key_id`, `persona.decoy_aws_secret_access_key` |
| server-status counters | `persona.server_status_started_at`, `persona.server_status_base_accesses`, `persona.server_status_base_kbytes` |
| Whole decoy files | files in `http.decoy_dir`, see `config/http/README.md` |

The decoy secrets are fabricated and open nothing. Never put a real
credential in them: whatever is configured there is served to anyone who
asks for `/.env`.

## Checklist for a collection sensor

- [ ] Its own `sensor_name`, and no link from the public page, the
      repository, or the showcase sensor to its address.
- [ ] Every `persona` value generated for this sensor, and the filled
      configuration kept out of git.
- [ ] `ssh.hostname`, `ssh.banner`, `telnet.hostname`,
      `telnet.device_ip` and `http.server_header` chosen for this
      sensor, and consistent with each other (an Ubuntu banner with an
      Apache header of the same release era, a camera address on a
      plausible LAN).
- [ ] `http.external_port` set to the port the outside world dials, so
      error pages name that port and not the container port. One
      listener published on two ports can only announce one of them;
      announce the primary one.
- [ ] Its own SSH host key (the state volume), never copied from the
      showcase.
- [ ] Its own credential and filesystem files if they were customised
      for the showcase, or at least a review of what they name: the
      shipped filesystem names the showcase host in its logs, and
      `ssh.hostname` renames it, but other fabricated details in those
      files are still the published ones.
- [ ] Decoy files reviewed or replaced through `http.decoy_dir` when
      the built-in set is too recognisable for the purpose.
- [ ] Separate event storage, quarantine and export targets, so
      collection data never lands in the public feed.

## What still gives a sensor away

Per-sensor identity removes the shared fingerprint, not every tell. The
login page is generic by design (it does not impersonate a product), the
SSH key exchange is libssh under an OpenSSH banner, and the three
personas share one process and one address. Those are known limits,
tracked with the rest of the realism work; identity separation is what
stops the showcase from being a map of the collection sensor.
