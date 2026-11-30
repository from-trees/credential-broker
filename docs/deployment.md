# Deployment

Terraform manages the Cloudflare Access application and its exact-email allow policy. Wrangler owns the Worker, custom domain, Durable Object migrations, and encrypted bindings. The release uses the Métis and FTOPS pattern of a reviewed merge followed by GitHub Actions. Production dashboard edits and local deploys are outside this workflow.

## Production setup

Configure a GitHub `production` environment restricted to protected main. Provide the following settings there. Keep account data, authorization policy values, and Terraform state outside Git and public CI artifacts.

| Setting | GitHub environment type | Purpose |
| --- | --- | --- |
| `BROKER_CODEX_SESSION_LIMIT` | Variable | Optional session and native-container limit, from 1 to 16. Defaults to 3. |
| `BROKER_HOST` | Variable | Exact broker hostname |
| `BROKER_ACCESS_ISSUER` | Variable | Cloudflare Access team issuer |
| `CLOUDFLARE_ACCOUNT_ID` | Secret | Cloudflare account owning the Worker and Access app |
| `CLOUDFLARE_API_TOKEN` | Secret | Account-scoped Access application/policy and Worker deployment permissions |
| `BROKER_OWNER_EMAIL` | Secret | Exact email for the approved owner |
| `BROKER_ADMIN_ROLES` | Secret | JSON mapping the owner's verified Access subject to `owner` |

Use the subject from a signed Access assertion for the configured team and verify that it belongs to the owner. The Worker requires both Cloudflare's verified identity and the explicit subject mapping.

## Release

Pull requests run the Worker tests and Terraform validation without production credentials. Each main deployment discovers and imports an existing exact-match Access app into a fresh Terraform state, plans the merge SHA, rejects deletions and replacements, applies the saved plan, and deploys the Worker with Wrangler. The workflow verifies the Cloudflare Access challenge from outside the Worker. Worker secrets remain independent of Terraform state. Plan and state files are ephemeral.

Set \`BROKER_KEYRING\` to enable production native enrollment. Use a JSON object with \`active\` (key ID) and \`keys\` (map of key IDs to independently generated base64 AES-256 keys). The release binds it as a Wrangler Worker secret. The Cloudflare deployment token also needs Containers and managed container registry deployment permissions for this release. Build and validate the container on GitHub Actions. Never put key contents, auth files or native console prompts in CI output or artifacts.
