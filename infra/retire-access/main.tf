# The release imports this exact legacy app and applies only a checked destroy
# plan. Normal Worker releases do not manage an Access application.
terraform {
  required_version = ">= 1.10, < 2.0"
  required_providers {
    cloudflare = {
      source  = "cloudflare/cloudflare"
      version = "~> 5.24.0"
    }
  }
}

variable "account_id" {
  type      = string
  sensitive = true
}

resource "cloudflare_zero_trust_access_application" "legacy" {
  account_id = var.account_id
  name       = "Credential Broker"
  type       = "self_hosted"
  domain     = "credentials.from-trees.com"
}
