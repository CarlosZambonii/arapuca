# Shared by dashboards.tf and alerts.tf. It lived in dashboards.tf, where
# alerts.tf used it without a visible definition.

locals {
  # Repeated in every query. Written once so adding a second sensor later is
  # a variable change rather than an edit to twenty queries.
  sensor_names  = concat([var.sensor_name], var.sensor_aliases)
  sensor_filter = "sensor IN (${join(", ", formatlist("'%s'", local.sensor_names))})"
  scope         = "logtype = 'arapuca' AND ${local.sensor_filter}"
  traffic_scope = "${local.scope} AND event_type != 'honeypot.lifecycle'"
}
