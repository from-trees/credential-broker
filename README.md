# Credential Broker

A Cloudflare Worker foundation for owning renewable credentials and delegating short-lived access to trusted applications. The Worker includes a Cloudflare Access-gated status page. Durable Objects own encrypted credential state and refresh schedules.

The initial foundation has no enabled authentication provider. Real enrollment and application delivery require a supported hosted authentication contract for the intended ChatGPT Business workspace and a reviewed integration.

```sh
pnpm install --frozen-lockfile
pnpm verify
```

- [Architecture](docs/architecture.md)
- [Provider investigation](docs/codex.md)
- [Security model](docs/security.md)
- [Deployment](docs/deployment.md)
- [API](docs/api.md)

Apache License 2.0.
