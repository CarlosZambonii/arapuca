# Alerts as code.
#
# Each condition is chosen because it means something different and is
# actionable: three on the character of the attacks, five on the health of
# the sensor itself. A honeypot generates constant noise by design, so
# an alert that fires on "attack detected" is useless: everything here is an
# attack. These fire on changes in character, not on volume.

resource "newrelic_alert_policy" "arapuca" {
  name                = "Arapuca"
  incident_preference = "PER_CONDITION"
}

# --- 1. a spike in login attempts -----------------------------------------
#
# Baseline rather than a fixed threshold. The normal rate depends on the
# address, the time of year and whichever botnet is currently sweeping, so a
# number chosen today is wrong next month. What matters is a departure from
# this sensor's own normal.

resource "newrelic_nrql_alert_condition" "login_spike" {
  policy_id = newrelic_alert_policy.arapuca.id
  type      = "baseline"
  name      = "Login attempt spike"
  enabled   = true

  description = <<-EOT
    Login attempts departed from this sensor's own baseline.

    Usually a new botnet campaign discovering the address. Worth looking at
    the top usernames and passwords for the window: a campaign with a new
    credential list is the interesting case.
  EOT

  baseline_direction = "UPPER_ONLY"

  nrql {
    query = "SELECT count(*) FROM Log WHERE logtype = 'arapuca' AND ${local.sensor_filter} AND event_type IN ('ssh.auth_attempt', 'telnet.auth_attempt', 'http.login_attempt')"
  }

  critical {
    operator              = "above"
    threshold             = 4 # standard deviations
    threshold_duration    = 600
    threshold_occurrences = "ALL"
  }

  aggregation_window           = 300
  aggregation_method           = "event_flow"
  aggregation_delay            = 120
  violation_time_limit_seconds = 86400
  fill_option                  = "none"
}

# --- 2. a command nobody has typed before ---------------------------------
#
# The highest signal condition of the three. Automated traffic repeats
# itself, so a command this honeypot has never seen usually means a person,
# a new toolkit, or a new campaign.

resource "newrelic_nrql_alert_condition" "unseen_command" {
  policy_id = newrelic_alert_policy.arapuca.id
  type      = "static"
  name      = "Command never seen before"
  enabled   = true

  description = <<-EOT
    The fake shell was given a command it does not implement.

    Automated traffic repeats itself, so this usually means a person at a
    keyboard or a toolkit that has not been seen here yet. Read the session
    transcript: filter the Sessions dashboard by the session_id on the
    incident.

    If the command is one a real server would have, consider implementing it
    in config and the command registry. A honeypot that answers more
    convincingly keeps attackers longer.
  EOT

  nrql {
    query = "SELECT count(*) FROM Log WHERE logtype = 'arapuca' AND ${local.sensor_filter} AND event_type IN ('ssh.command', 'telnet.command') AND unknown IS TRUE"
  }

  critical {
    operator              = "above"
    threshold             = 0
    threshold_duration    = 60
    threshold_occurrences = "AT_LEAST_ONCE"
  }

  aggregation_window           = 60
  aggregation_method           = "event_flow"
  aggregation_delay            = 120
  violation_time_limit_seconds = 86400
}

# --- 3. a sample was captured ---------------------------------------------
#
# Not an emergency, but the thing the honeypot exists to produce. Worth
# knowing the same day rather than the same week.

resource "newrelic_nrql_alert_condition" "malware_captured" {
  policy_id = newrelic_alert_policy.arapuca.id
  type      = "static"
  name      = "Malware captured"
  enabled   = true

  description = <<-EOT
    A sample was downloaded and quarantined.

    The file is at /var/lib/arapuca/quarantine/
    named <sha256>.zip, encrypted with the quarantine password set in
    capture.zip_password or ARAPUCA_QUARANTINE_PASSWORD (see SECURITY.md).
    It is stored read only and was never executed.

    Check the VirusTotal verdict on the overview dashboard. A hash VirusTotal
    does not know is the most interesting outcome: nobody has seen that
    sample yet.
  EOT

  nrql {
    query = "SELECT count(*) FROM Log WHERE logtype = 'arapuca' AND ${local.sensor_filter} AND event_type = 'capture.download' AND quarantined IS TRUE AND duplicate IS FALSE"
  }

  critical {
    operator              = "above"
    threshold             = 0
    threshold_duration    = 60
    threshold_occurrences = "AT_LEAST_ONCE"
  }

  aggregation_window           = 60
  aggregation_method           = "event_flow"
  aggregation_delay            = 120
  violation_time_limit_seconds = 86400
}

# --- 4. the honeypot stopped reporting ------------------------------------
#
# Not in the original three, but a honeypot that silently stopped collecting
# is the one failure that costs data rather than producing it.

resource "newrelic_nrql_alert_condition" "sensor_silent" {
  policy_id = newrelic_alert_policy.arapuca.id
  type      = "static"
  name      = "Sensor stopped reporting"
  enabled   = true

  description = <<-EOT
    No non-lifecycle events for an hour after the sensor has reported traffic.

    On a public address this means the sensor is down, the log shipper
    stopped, or the disk filled. A quiet honeypot is almost always a broken
    honeypot.
  EOT

  nrql {
    query = "SELECT count(*) FROM Log WHERE logtype = 'arapuca' AND ${local.sensor_filter} AND event_type != 'honeypot.lifecycle'"
  }

  critical {
    operator              = "below"
    threshold             = 1
    threshold_duration    = 3600
    threshold_occurrences = "ALL"
  }

  aggregation_window             = 300
  aggregation_method             = "event_flow"
  aggregation_delay              = 120
  violation_time_limit_seconds   = 86400
  fill_option                    = "none"
  expiration_duration            = 3600
  open_violation_on_expiration   = true
  close_violations_on_expiration = true
}

resource "newrelic_nrql_alert_condition" "pipeline_losing_events" {
  policy_id = newrelic_alert_policy.arapuca.id
  type      = "static"
  name      = "Sensor is losing events"
  enabled   = true

  description = <<-EOT
    The heartbeat counters for dropped or unwritten events went up.

    dropped_events counts events the bounded bus refused or evicted, and
    write_failures counts short writes to the event log, usually a full disk.
    Both are cumulative since the process started, so the condition looks at
    how much they grew inside the window, not at their value. Either growing
    means the dashboards undercount what happened.
  EOT

  nrql {
    query = "SELECT (max(dropped_events) - min(dropped_events)) + (max(write_failures) - min(write_failures)) FROM Log WHERE ${local.scope} AND event_type = 'honeypot.lifecycle' AND phase = 'heartbeat'"
  }

  critical {
    operator              = "above"
    threshold             = 0
    threshold_duration    = 300
    threshold_occurrences = "AT_LEAST_ONCE"
  }

  aggregation_window = 300
  aggregation_method = "event_flow"
  aggregation_delay  = 120
}

resource "newrelic_nrql_alert_condition" "http_listener_down" {
  policy_id = newrelic_alert_policy.arapuca.id
  type      = "static"
  name      = "HTTP trap stopped listening"
  enabled   = true

  description = <<-EOT
    A heartbeat says the HTTP listener stopped on its own (http_listen_failed).
    The process and the SSH and Telnet traps are still up, so the sensor
    silent condition does not fire; the HTTP decoys are simply gone.
  EOT

  nrql {
    query = "SELECT count(*) FROM Log WHERE ${local.scope} AND event_type = 'honeypot.lifecycle' AND http_listen_failed IS TRUE"
  }

  critical {
    operator              = "above"
    threshold             = 0
    threshold_duration    = 300
    threshold_occurrences = "AT_LEAST_ONCE"
  }

  aggregation_window = 300
  aggregation_method = "event_flow"
  aggregation_delay  = 120
}

resource "newrelic_nrql_alert_condition" "disk_filling" {
  policy_id = newrelic_alert_policy.arapuca.id
  type      = "static"
  name      = "Sensor disk filling"
  enabled   = true

  description = <<-EOT
    The root filesystem of a sensor host is over 85 percent used.

    The event log, the quarantine and the Docker images share it. A full
    disk shows first as write_failures, then as silence; this fires before
    either, while there is still room to rotate or prune.
  EOT

  # project is a custom attribute the Ansible template gives the agent, so
  # every sensor host is in scope, whatever its name.
  nrql {
    query = "SELECT max(diskUsedPercent) FROM StorageSample WHERE project = 'arapuca' AND mountPoint = '/' FACET entityName"
  }

  critical {
    operator              = "above"
    threshold             = 85
    threshold_duration    = 900
    threshold_occurrences = "ALL"
  }

  aggregation_window = 300
  aggregation_method = "event_flow"
  aggregation_delay  = 120
}

resource "newrelic_nrql_alert_condition" "virustotal_failing" {
  policy_id = newrelic_alert_policy.arapuca.id
  type      = "static"
  name      = "VirusTotal lookups failing"
  enabled   = true

  description = <<-EOT
    Captured samples are not getting a VirusTotal verdict.

    vt_status error or rate_limited: a revoked or expired key, the free
    quota spent, or more samples than the lookup queue holds. The samples
    are still quarantined; only the verdict is missing, and the weekly
    report and the IoC feed will show them as unknown.
  EOT

  nrql {
    query = "SELECT count(*) FROM Log WHERE ${local.scope} AND event_type = 'capture.vt_lookup' AND vt_status IN ('error', 'rate_limited')"
  }

  critical {
    operator              = "above"
    threshold             = 0
    threshold_duration    = 3600
    threshold_occurrences = "AT_LEAST_ONCE"
  }

  aggregation_window = 3600
  aggregation_method = "event_flow"
  aggregation_delay  = 120
}

# --- notification ----------------------------------------------------------

# Without an address the conditions still open incidents, but nobody hears
# of them. That is allowed, for a first apply, and said out loud on every plan.
check "alerts_reach_someone" {
  assert {
    condition     = var.alert_email != ""
    error_message = "alert_email is empty: the alert conditions open incidents that notify nobody. Set TF_VAR_alert_email."
  }
}

resource "newrelic_notification_destination" "email" {
  count = var.alert_email == "" ? 0 : 1

  name = "Arapuca email"
  type = "EMAIL"

  property {
    key   = "email"
    value = var.alert_email
  }
}

resource "newrelic_notification_channel" "email" {
  count = var.alert_email == "" ? 0 : 1

  name           = "Arapuca email"
  type           = "EMAIL"
  destination_id = newrelic_notification_destination.email[0].id
  product        = "IINT"

  property {
    key   = "subject"
    value = "Arapuca: {{ issueTitle }}"
  }
}

resource "newrelic_workflow" "arapuca" {
  count = var.alert_email == "" ? 0 : 1

  name                  = "Arapuca"
  muting_rules_handling = "NOTIFY_ALL_ISSUES"

  issues_filter {
    name = "Arapuca policy"
    type = "FILTER"

    predicate {
      attribute = "labels.policyIds"
      operator  = "EXACTLY_MATCHES"
      values    = [newrelic_alert_policy.arapuca.id]
    }
  }

  destination {
    channel_id = newrelic_notification_channel.email[0].id
  }
}
