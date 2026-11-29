# API

| Method and path | Authorization | Response |
| --- | --- | --- |
| `GET /` | Verified Cloudflare Access assertion and configured subject role | Mobile administrative status page |
| `GET /v1/admin/status` | Same assertion and role | `{ "enrollment": "unavailable", "account": null }` in an empty installation |

The status response may include provider, account label, health, authorized application IDs, version, expiry, next alarm, last renewal and recent fixed-code events. Time fields are Unix milliseconds. It never includes a credential or encryption key. Failed verification returns 403. Unrecognized paths return 404. Other methods return 405.

## Planned application interfaces

The private Cloudflare service binding and the external HTTPS machine API will resolve callers to broker application identities and use the same credential-level authorization rules. The broker will verify external workload identities directly over HTTPS. API routes and provider-specific response formats will be defined when the first application integration lands. Neither application interface is enabled in the foundation. See [application access](architecture.md#application-access).

## Trusted native Codex runner

An explicitly configured internal \`NativeCodexRunner\` binding supports \`checkout(mode)\`, \`checkin(leaseId, auth)\`, and \`cancelEnrollment(leaseId)\`. It gives a single trusted supervisor exclusive custody of the native CLI cache until check-in. The currently deployed Worker has no consuming runner binding. General application grants and external callers cannot use this API. See [native Codex authentication](codex.md).
