mock_provider "cloudflare" {
  mock_data "cloudflare_zero_trust_access_identity_provider" {
    defaults = {
      id   = "12345678-1234-4321-8123-123456789abc"
      type = "oidc"
      config = {
        client_id        = "fixture-client"
        auth_url         = "https://signin.from-trees.com/authorize"
        certs_url        = "https://signin.from-trees.com/jwks"
        token_url        = "https://signin.from-trees.com/token"
        email_claim_name = "email"
        pkce_enabled     = true
        scopes           = ["openid", "email"]
      }
    }
  }
}

variables {
  cloudflare_account_id = "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa"
  broker_host           = "credentials.example"
  owner_email           = "owner@example.test"
  custos_idp_id         = "12345678-1234-4321-8123-123456789abc"
}

run "only_custos_and_the_existing_owner" {
  command = plan
  assert {
    condition = (
      cloudflare_zero_trust_access_application.broker.auto_redirect_to_identity &&
      cloudflare_zero_trust_access_application.broker.allowed_idps == toset([var.custos_idp_id]) &&
      length(cloudflare_zero_trust_access_application.broker.policies) == 1 &&
      one(cloudflare_zero_trust_access_application.broker.policies).decision == "allow" &&
      one(one(cloudflare_zero_trust_access_application.broker.policies).include).email.email == var.owner_email &&
      one(one(cloudflare_zero_trust_access_application.broker.policies).require).login_method.id == var.custos_idp_id
    )
    error_message = "Owner access requires both the exact existing owner email and the Custos login method."
  }
}

run "reject_an_unrelated_connector" {
  command = plan
  override_data {
    target = data.cloudflare_zero_trust_access_identity_provider.custos
    values = { type = "onetimepin" }
  }
  expect_failures = [data.cloudflare_zero_trust_access_identity_provider.custos]
}
