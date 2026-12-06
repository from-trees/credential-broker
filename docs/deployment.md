# Deployment

Terraform manages the Cloudflare Access application and its Custos-only, exact-email allow policy. Wrangler owns the Worker, custom domain, Durable Object migrations, and encrypted bindings. The release uses the Métis and FTOPS pattern of a reviewed merge followed by GitHub Actions. Production dashboard edits and local deploys are outside this workflow.

## Production setup

Configure a GitHub `production` environment restricted to protected main. Provide the following settings there. Keep account data, authorization policy values, and Terraform state outside Git and public CI artifacts.

| Setting | GitHub environment type | Purpose |
| --- | --- | --- |
| `BROKER_CODEX_SESSION_LIMIT` | Variable | Optional session and native-container limit, from 1 to 16. Defaults to 3. |
| `BROKER_HOST` | Variable | Exact broker hostname |
| `BROKER_CUSTOS_IDP_ID` | Variable | ID of the privately enrolled Custos OIDC connector |
| `BROKER_ACCESS_ISSUER` | Variable | Cloudflare Access team issuer |
| `CLOUDFLARE_ACCOUNT_ID` | Secret | Cloudflare account owning the Worker and Access app |
| `CLOUDFLARE_API_TOKEN` | Secret | Existing Access application/policy and Worker deployment permissions, plus read access to the enrolled identity provider |
| `BROKER_OWNER_EMAIL` | Secret | Exact email for the approved owner |
| `BROKER_ADMIN_ROLES` | Secret | JSON mapping the owner's verified Access subject to `owner` |

Use the subject from a signed Access assertion for the configured team and verify that it belongs to the owner. The Worker requires both Cloudflare's verified identity and the explicit subject mapping.

## Enroll Custos for owner sign-in

1. In private identity infrastructure, provision the account-level OIDC connector using the [connector module](../infra/custos-connector/main.tf). Supply the Cloudflare account, existing Access team origin, a dedicated client ID, and a secret generated from 32 random bytes. Protect the private Terraform state because the provider stores the client secret in it. Credentials CI takes only the resulting connector ID. When adding a connector to an Access account, check whether other applications accept all identity providers by default.
2. Append the module's `custos_client` output to the existing Custos registry's `clients` array through the Custos release process. Preserve its other clients and resources. The registration uses the exact Access team callback and the SHA-256 digest of the shared secret. It requests verified email and identity, with no MCP permissions.
3. Test the staged connector with the existing owner's account using Cloudflare's **Test** action. Complete the emailed code and Custos consent, and check that Access resolves the owner to the existing team user ID in `BROKER_ADMIN_ROLES`. If the ID differs, stop before cutover and investigate the identity link. Using a new subject would select different credential records.
4. Set the connector's `idp_id` as `BROKER_CUSTOS_IDP_ID` in the broker's protected production environment before merging the broker change. A missing connector, incompatible OIDC settings, or an unregistered callback stops the release before it applies the Access policy.

The existing Access application, one-hour app session, audience and exact owner email are retained. Cloudflare redirects new owner sign-ins to Custos with PKCE. Credentials continues checking the signed Access subject against the same role map and opens the same Durable Object namespace. Another verified Custos account has no owner grant. The machine deployment exchange and private Worker bindings use their existing authentication.

## Release

Pull requests run the Worker tests and Terraform validation without production credentials. Each main deployment discovers and imports an existing exact-match Access app into a fresh Terraform state, plans the merge SHA, rejects deletions and replacements, applies the saved plan, and deploys the Worker with Wrangler. The workflow checks that an anonymous request reaches the Custos email form through the configured Access team. Worker secrets remain independent of Terraform state. Plan and state files are ephemeral.

Set \`BROKER_KEYRING\` to enable production native enrollment. Use a JSON object with \`active\` (key ID) and \`keys\` (map of key IDs to independently generated base64 AES-256 keys). The release binds it as a Wrangler Worker secret. The Cloudflare deployment token also needs Containers and managed container registry deployment permissions for this release. Build and validate the container on GitHub Actions. Never put key contents, auth files or native console prompts in CI output or artifacts.
