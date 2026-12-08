# None of these is sensitive: dashboard permalinks and the policy id need a
# logged in New Relic user to be of any use, and the operator reads them after
# every apply.
output "overview_dashboard_url" {
  description = "Permalink to the overview dashboard."
  value       = newrelic_one_dashboard.overview.permalink
}

output "sessions_dashboard_url" {
  description = "Permalink to the session drilldown dashboard."
  value       = newrelic_one_dashboard.sessions.permalink
}

output "alert_policy_id" {
  description = "Alert policy id, for attaching further notification channels."
  value       = newrelic_alert_policy.arapuca.id
}
