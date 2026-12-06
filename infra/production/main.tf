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

# The account-level connector and its client secret are enrolled separately.
# Only its opaque ID is needed to select a login method for this application.
variable "custos_idp_id" {
  type = string
  validation {
    condition     = can(regex("^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$", var.custos_idp_id))
    error_message = "Supply the enrolled Custos Access identity provider ID."
  }
}

locals {
  custos = "https://signin.from-trees.com"
}

data "cloudflare_zero_trust_access_identity_provider" "custos" {
  account_id           = var.cloudflare_account_id
  identity_provider_id = var.custos_idp_id

  lifecycle {
    postcondition {
      condition = try(
        self.type == "oidc" &&
        self.config.auth_url == "${local.custos}/authorize" &&
        self.config.token_url == "${local.custos}/token" &&
        self.config.certs_url == "${local.custos}/jwks" &&
        self.config.pkce_enabled == true &&
        length(trimspace(self.config.client_id)) > 0 &&
        contains(["", "email"], self.config.email_claim_name == null ? "" : self.config.email_claim_name) &&
        toset(self.config.scopes) == toset(["openid", "email"]),
        false
      )
      error_message = "The selected connector must use the Custos authorization, token and JWKS endpoints, S256 PKCE, and openid/email scopes."
    }
  }
}

resource "cloudflare_zero_trust_access_application" "broker" {
  account_id                = var.cloudflare_account_id
  name                      = "Credential Broker"
  domain                    = var.broker_host
  type                      = "self_hosted"
  session_duration          = "1h"
  app_launcher_visible      = false
  allowed_idps              = [data.cloudflare_zero_trust_access_identity_provider.custos.id]
  auto_redirect_to_identity = true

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
    require = [{
      login_method = { id = data.cloudflare_zero_trust_access_identity_provider.custos.id }
    }]
  }]

  lifecycle {
    prevent_destroy = true
  }
}

output "access_audience" {
  value = cloudflare_zero_trust_access_application.broker.aud
}
