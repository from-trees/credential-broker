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
