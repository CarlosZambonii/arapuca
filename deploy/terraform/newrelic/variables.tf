variable "account_id" {
  description = "New Relic account id."
  type        = number
}

variable "api_key" {
  description = "New Relic user API key. Comes from the environment as NEW_RELIC_API_KEY, never from a file here."
  type        = string
  sensitive   = true
}

variable "region" {
  description = "New Relic data region, US or EU. Must match where the account lives."
  type        = string
  default     = "US"

  validation {
    condition     = contains(["US", "EU"], var.region)
    error_message = "Region must be US or EU."
  }
}

variable "sensor_name" {
  description = "Sensor to scope every query to. Matches sensor_name in arapuca.yaml."
  type        = string
  default     = "arapuca-sa-saopaulo-1"
}

variable "sensor_aliases" {
  description = "Names this sensor reported under before sensor_name. The Sao Paulo sensor sent 'arapuca' until 7 December 2026, so its history and alert baselines stay in scope."
  type        = list(string)
  default     = ["arapuca"]

  validation {
    # An empty list silently drops the sensor's history from every query:
    # locals.tf builds sensor_filter from sensor_name plus these aliases.
    # An alias that was never a sensor name matches nothing, which reads as
    # a quiet week. The only name this sensor is known to have reported
    # under is "arapuca"; tools/nerdgraph.py keeps the same pair in
    # SENSOR_ALIASES, and a new alias belongs there first. An alias equal to
    # sensor_name would only repeat it in the filter.
    condition = (length(var.sensor_aliases) > 0
      && length(var.sensor_aliases) == length(distinct(var.sensor_aliases))
      && alltrue([for alias in var.sensor_aliases : contains(["arapuca"], alias)])
    && !contains(var.sensor_aliases, var.sensor_name))
    error_message = "sensor_aliases must be a non-empty list of unique names this sensor reported under before sensor_name. The only known alias is \"arapuca\" (SENSOR_ALIASES in tools/nerdgraph.py); it must not repeat sensor_name."
  }
}

variable "alert_email" {
  description = "Where alerts go. Empty disables notifications, leaving the conditions in place."
  type        = string
  default     = ""
}
