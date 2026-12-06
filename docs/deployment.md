# Deployment

Wrangler deploys the Worker, custom domains and Durable Objects from a reviewed merge to main. Custos authenticates owners directly at `https://signin.from-trees.com`.

## Enroll an existing user

1. Register a confidential identity client in Custos with the exact redirect URI `https://credentials.from-trees.com/auth/callback`, identity enabled and an empty resource list. Custos stores the SHA-256 digest of the client secret. Enroll the secret itself as `CUSTOS_CLIENT_SECRET` on Credentials using `wrangler versions secret put` with private stdin. This stages the secret without sending traffic to the staged version. The reviewed release inherits the required binding.
2. Sign in as the intended user. Verify the ID token signature against Custos JWKS, the exact issuer and client audience, the transaction nonce, the subject and the verified email. Credentials uses the mapped subject for subsequent sign-ins, including after a verified primary-email change at Custos. Independently confirm the local account's subject and permissions using an existing authenticated session.
3. In the protected production environment, add one entry to `BROKER_CUSTOS_LINKS` per approved user. Each key is the verified Custos subject. Its value has `email` and `subjectHash` fields. The latter is the lowercase hexadecimal SHA-256 of the UTF-8 local subject, with no newline. The release resolves that fingerprint against the existing role map and rejects duplicate or unknown local users. Removing a link denies that user's existing Credentials sessions at the next deployment.
4. Keep the existing `BROKER_ADMIN_ROLES`, `BROKER_OWNER_EMAIL` and credential storage namespace. On the first migration, copy the previous namespace value verbatim from `BROKER_ACCESS_ISSUER` to `BROKER_CREDENTIAL_NAMESPACE`. It is an opaque storage key used to reopen existing records.

## Production settings

| Setting | Purpose |
| --- | --- |
| `BROKER_HOST` | Exact owner console hostname |
| `BROKER_CUSTOS_CLIENT_ID` | Registered Credentials client ID |
| `BROKER_CUSTOS_LINKS`, `BROKER_ADMIN_ROLES`, `BROKER_OWNER_EMAIL` | Protected manual mappings, existing role grants and approved owner email |
| `BROKER_CREDENTIAL_NAMESPACE` | Original prefix for credential and native session storage |
| `BROKER_CODEX_SESSION_LIMIT` | Optional container limit from 1 to 16, default 3 |
| `CLOUDFLARE_ACCOUNT_ID`, `CLOUDFLARE_API_TOKEN` | Existing release account and deployment authorization |

## First cutover

Set the temporary production variable `BROKER_RETIRE_ACCESS_APP_ID` to the old Credentials application's exact ID. The release checks the direct client registration, deploys the Worker with the new sign-in enforcement, and retires only that application's gate after checking its name, type and destinations. The release then verifies the direct redirect, the Custos email form and the machine ingress challenge. Clear the temporary variable after cutover. Subsequent releases need no Access application or identity-provider calls.

Set `BROKER_KEYRING` to enable production native enrollment. Use a JSON object with `active` (key ID) and `keys` (map of key IDs to independently generated base64 AES-256 keys). The release binds it as a Wrangler Worker secret. The Cloudflare deployment token also needs Containers and managed container registry deployment permissions for this release. Build and validate the container on GitHub Actions. Never put key contents, auth files or native console prompts in CI output or artifacts.
