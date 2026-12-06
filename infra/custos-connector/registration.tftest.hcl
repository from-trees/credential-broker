mock_provider "cloudflare" {}

variables {
  account_id    = "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa"
  access_issuer = "https://fixture.cloudflareaccess.com"
  client_id     = "synthetic-owner-client"
  client_secret = "fixture-not-a-secret-xxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxx"
}

run "matching_custos_and_access_clients" {
  command = plan
  assert {
    condition = (
      output.custos_client.id == cloudflare_zero_trust_access_identity_provider.custos.config.client_id &&
      output.custos_client.secretHash == "GNT7zug1gVF6mYRTsmvtCRxP2cDan_qD1nNwj2teDAY" &&
      output.custos_client.redirectUris == ["https://fixture.cloudflareaccess.com/cdn-cgi/access/callback"] &&
      output.custos_client.identity && length(output.custos_client.resources) == 0 &&
      cloudflare_zero_trust_access_identity_provider.custos.config.pkce_enabled
    )
    error_message = "The private registry entry must match the Access OIDC client."
  }
}
