# Architecture

The owner's browser signs in at Custos. Cloudflare Access acts as the OIDC client and applies the Credentials application's owner email and login-method policy. The Worker verifies the resulting Access assertion before resolving a status request. Credential owners are keyed by Access issuer, subject and provider. Role membership grants administrative access to one's own record. It grants no runtime permission.

Each SQLite-backed Durable Object owns one record. It serializes operations and persists an encrypted token set, expiry, next alarm, version, application policy and bounded event history. Alarms initiate renewal independently of clients. The adapter supplies the earliest appropriate refresh time and distinguishes definite retryable failures from potentially consumed grants. The adapter registry is empty in this revision.

## Application access

Cloudflare workloads use private Worker service bindings to named entrypoints. For example, Custos can request delivery of a sign-in email through its mail binding. The broker resolves the enrolled sending credential for that operation.

GitHub production jobs use a separate HTTPS hostname. Credentials verifies the signed GitHub identity against the repository's enrollment, then reserves the run attempt and issues a time-limited Cloudflare account token. Each service has an owner-managed permission policy. See [GitHub deployment credentials](github-deployments.md).

The broker owns external workload enrollment, verification and authorization. Cloudflare hosts the Worker. Workload access has no dependency on Cloudflare Access policies, service tokens, administrator email or OpenAI identity federation. The current human administrative interface uses its existing Cloudflare Access gate.
