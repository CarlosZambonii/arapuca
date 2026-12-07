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
}

variable "alert_email" {
  description = "Where alerts go. Empty disables notifications, leaving the conditions in place."
  type        = string
  default     = ""
}
