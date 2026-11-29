# Architecture

The Worker verifies the Cloudflare Access assertion before resolving a status request. Credential owners are keyed by Access issuer, subject and provider. Role membership grants administrative access to one's own record. It grants no runtime permission.

Each SQLite-backed Durable Object owns one record. It serializes operations and persists an encrypted token set, expiry, next alarm, version, application policy and bounded event history. Alarms initiate renewal independently of clients. The adapter supplies the earliest appropriate refresh time and distinguishes definite retryable failures from potentially consumed grants. The adapter registry is empty in this revision.

The private object access method demonstrates the credential ACL and access-only response. No application binding or token delivery route is enabled. A subsequent integration must authenticate the caller via a dedicated service-binding entrypoint or an explicitly verified workload identity, derive its application ID server-side, and check the credential ACL. No app identity should be inferred from a caller-supplied header or argument.
