# Deployment

Use the tracked Wrangler file for builds and synthetic tests. Both workers.dev and preview URLs are off by default.

1. Provision a self-hosted Cloudflare Access application on your administrative hostname. Allow named administrators with your organization's identity provider and verify the unauthenticated redirect.
2. Create a separate untracked Wrangler configuration from the tracked file. Set the custom domain route and `ADMIN_HOST`, `ACCESS_ISSUER` and `ACCESS_AUDIENCE`. Use the application's distinct audience. Use different Worker names, routes and Access applications for development and production.
3. Set `ADMIN_ROLES` as a Worker secret containing a JSON map of Access assertion subjects to roles. Use subjects from the chosen identity provider's signed assertions. Do not copy the policy into the repository.
4. Before enabling real credential storage, bind a Secrets Store secret as `KEYRING_STORE`, or provision the `KEYRING` Worker secret. Use a JSON object with `active` (key ID) and `keys` (map of key IDs to independently generated base64 AES-256 keys). Never put this JSON in Wrangler vars.
5. From an approved revision, authenticate an operator with narrowly scoped Cloudflare permissions, run `pnpm verify`, then `pnpm exec wrangler deploy --config wrangler.production.private.jsonc`. Verify the deployed version, Access challenge and successful authorized status-page load. Production credentials must not be used for PR builds.
