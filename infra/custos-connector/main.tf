# Enroll this connector once in the private identity infrastructure. The broker
# release references its ID without holding the OIDC client secret.
terraform {
  required_providers {
    cloudflare = {
      source  = "cloudflare/cloudflare"
      version = "~> 5.24.0"
    }
  }
}

variable "account_id" {
  type = string
}
variable "access_issuer" {
  type = string
  validation {
    condition     = can(regex("^https://[a-z0-9-]+\\.cloudflareaccess\\.com$", var.access_issuer))
    error_message = "Use the HTTPS Access team origin, without a trailing slash."
  }
}
variable "client_id" {
  type = string
  validation {
    condition     = length(trimspace(var.client_id)) > 0
    error_message = "Supply the identifier for this Credentials web client."
  }
}
variable "client_secret" {
  type      = string
  sensitive = true
  validation {
    condition     = length(var.client_secret) >= 43
    error_message = "Use a client secret generated from at least 32 random bytes."
  }
}

resource "cloudflare_zero_trust_access_identity_provider" "custos" {
  account_id = var.account_id
  name       = "Custos"
  type       = "oidc"
  config = {
    client_id        = var.client_id
    client_secret    = var.client_secret
    auth_url         = "https://signin.from-trees.com/authorize"
    token_url        = "https://signin.from-trees.com/token"
    certs_url        = "https://signin.from-trees.com/jwks"
    email_claim_name = "email"
    scopes           = ["openid", "email"]
    pkce_enabled     = true
  }
}

output "idp_id" {
  value = cloudflare_zero_trust_access_identity_provider.custos.id
}

# Append this single entry to Custos's private registry, preserving its other
# clients and resources. Only the digest is needed to verify client_secret_basic.
output "custos_client" {
  sensitive = true
  value = {
    id           = var.client_id
    name         = "Credentials"
    identity     = true
    resources    = []
    redirectUris = ["${var.access_issuer}/cdn-cgi/access/callback"]
    secretHash   = trimsuffix(replace(replace(base64sha256(var.client_secret), "+", "-"), "/", "_"), "=")
  }
}
