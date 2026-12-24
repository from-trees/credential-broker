# Credential Broker

A Cloudflare Worker foundation for owning renewable credentials and delegating short-lived access to trusted applications. Owners sign in with Custos at `signin.from-trees.com`. Credentials maps each enrolled Custos identity to its existing local account and permissions. Durable Objects own encrypted credential state and refresh schedules.

Custos sign-in mail uses a private binding backed by one centrally encrypted Resend credential. Owners enroll and rotate it in **Connected accounts → Resend**.

The native Codex path uses CLI device authorization and keeps the rotating auth cache in encrypted Durable Object storage. Production enrollment requires a trusted runner and service binding. See the native Codex guide for setup and current limits.

```sh
pnpm install --frozen-lockfile
pnpm verify
```

- [Architecture](docs/architecture.md)
- [Service credentials, observation API and enrollment](docs/service-credentials.md)
- [Provider investigation](docs/codex.md)
- [Security model](docs/security.md)
- [Deployment](docs/deployment.md)
- [API](docs/api.md)
- [GitHub deployment credentials](docs/github-deployments.md)

Apache License 2.0.

### Cabinitron CI runner access

After a separately approved release, a Credentials owner opens **CI runner access** and enrolls the deployed review Worker ID, the Cabinitron Flagship app ID and a dedicated token with Flagship Read and Write restricted to that app. The encrypted record is independent of read-only deployment grants. Rotate by replacing it or disconnect to deny further access. The owner form verifies app identity without mutating flags. It cannot attest to the token's full policy.

Only the private RunnerFlag entrypoint accepts a deployed Worker assertion for the runner-flag audience. It supports reading the single numeric default and replacing it after comparing both the expected value and provider update timestamp. The review scheduler serializes Code edits. Cloudflare's read and replacement requests are separate, so coordinate direct dashboard edits with Code operators. No rule, app, provider path or credential is accepted from Code. No credential is returned.
