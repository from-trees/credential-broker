# API

| Method and path | Authorization | Response |
| --- | --- | --- |
| `GET /` | Verified Cloudflare Access assertion and configured subject role | Mobile administrative status page |
| `GET /v1/admin/status` | Same assertion and role | `{ "enrollment": "unavailable", "account": null }` in an empty installation |

The status response may include provider, account label, health, authorized application IDs, version, expiry, next alarm, last renewal and recent fixed-code events. Time fields are Unix milliseconds. It never includes a credential or encryption key. Failed verification returns 403. Unrecognized paths return 404. Other methods return 405.

## Planned application interfaces

The private Cloudflare service binding and the external HTTPS machine API will resolve callers to broker application identities and use the same credential-level authorization rules. The broker will verify external workload identities directly over HTTPS. API routes and provider-specific response formats will be defined when the first application integration lands. Neither application interface is enabled in the foundation. See [application access](architecture.md#application-access).

## Native Codex credentials

The broker runs enrollment and maintenance internally. Its administrative API reports health and versions without releasing the saved native cache. A consuming application cannot borrow the sign-in file or return replacements.

Before issuing a future supported task credential, the broker should check its expiry, verify the session when needed, and persist any rotation itself. For a broker-backed Métis integration, the runner should send a credential-change notification with the run ID and credential version it observed. Authenticate the sender and deduplicate retries. The event contains no tokens or cache contents. A missed event must not affect renewal, and data from the independent fallback must never be applied to the broker credential.
