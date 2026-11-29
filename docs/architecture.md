# Architecture

The Worker verifies the Cloudflare Access assertion before resolving a status request. Credential owners are keyed by Access issuer, subject and provider. Role membership grants administrative access to one's own record. It grants no runtime permission.

Each SQLite-backed Durable Object owns one record. It serializes operations and persists an encrypted token set, expiry, next alarm, version, application policy and bounded event history. Alarms initiate renewal independently of clients. The adapter supplies the earliest appropriate refresh time and distinguishes definite retryable failures from potentially consumed grants. The adapter registry is empty in this revision.

## Application access

The foundation includes a private Durable Object access contract. Application ingress is planned for two deployment environments.

- Cloudflare workloads such as Métis use a private Worker service binding to a dedicated entry point. The entry point maps the binding to an enrolled broker application identity.
- External workloads use a separate broker HTTPS API. The broker verifies short-lived OIDC assertions from explicitly enrolled workload issuers, starting with issuers such as [GitHub Actions](https://docs.github.com/en/actions/concepts/security/openid-connect). Bind issuer, audience, subject and workload-specific claims to a broker application identity. For workloads without OIDC, the broker can enroll a dedicated public key and verify short-lived signed requests. Keep the private key with the workload. Check expiry, request binding where applicable and replay before issuing a capability.

Both paths resolve to the same application identities and check the same credential-level grants. The broker denies access by default. Each grant identifies a specific credential and permitted operation and can be revoked independently of the caller's hosting platform. Caller-supplied application IDs and unsigned identity headers have no authority. Record audit events and rate limits per application. Keep refresh tokens with the credential owner and return only the provider-supported capability the operation requires. A provider can restrict which operations are available to external workloads.

The broker owns external workload enrollment, verification and authorization. Cloudflare hosts the Worker. Workload access has no dependency on Cloudflare Access policies, service tokens, administrator email or OpenAI identity federation. The current human administrative interface uses its existing Cloudflare Access gate.
