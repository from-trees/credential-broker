terraform {
  required_version = ">= 1.10, < 2.0"

  required_providers {
    cloudflare = {
      source  = "cloudflare/cloudflare"
      version = "~> 5.24.0"
    }
  }
}

provider "cloudflare" {}

variable "cloudflare_account_id" {
  type      = string
  sensitive = true
}

variable "broker_host" {
  type = string
}

variable "owner_email" {
  type      = string
  sensitive = true

  validation {
    condition     = can(regex("^[^@*\\s]+@[^@*\\s]+\\.[^@*\\s]+$", var.owner_email))
    error_message = "Supply one exact owner email address."
  }
}

resource "cloudflare_zero_trust_access_application" "broker" {
  account_id           = var.cloudflare_account_id
  name                 = "Credential Broker"
  domain               = var.broker_host
  type                 = "self_hosted"
  session_duration     = "1h"
  app_launcher_visible = false

  destinations = [{
    type = "public"
    uri  = var.broker_host
  }]

  policies = [{
    name       = "Credential Broker owner"
    precedence = 1
    decision   = "allow"
    include = [{
      email = { email = var.owner_email }
    }]
  }]

  lifecycle {
    prevent_destroy = true
  }
}

output "access_audience" {
  value = cloudflare_zero_trust_access_application.broker.aud
}
