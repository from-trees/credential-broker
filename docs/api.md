# API

| Method and path | Authorization | Response |
| --- | --- | --- |
| `GET /` | Verified Cloudflare Access assertion and configured subject role | Mobile administrative status page |
| `GET /v1/admin/status` | Same assertion and role | `{ "enrollment": "unavailable", "account": null }` in an empty installation |

The status response may include provider, account label, health, authorized application IDs, version, expiry, next alarm, last renewal and recent fixed-code events. Time fields are Unix milliseconds. It never includes a credential or encryption key. Failed verification returns 403. Unrecognized paths return 404. Other methods return 405.

## Planned application interfaces

The private Cloudflare service binding and the external HTTPS machine API will resolve callers to broker application identities and use the same credential-level authorization rules. The broker will verify external workload identities directly over HTTPS. API routes and provider-specific response formats will be defined when the first application integration lands. Neither application interface is enabled in the foundation. See [application access](architecture.md#application-access).

## Trusted native Codex runner

The private `NativeCodexRunner` binding exposes `waitForCredential(requestId)` and `checkin(leaseId, auth)`. Pass a stable task UUID as the request ID. The first call waits in the broker's durable FIFO until any prior lease ends and the broker's native Codex validation succeeds. The broker saves cache updates from that validation before issuing the file. A transport interruption can resume with the same request ID while the queue entry is still active. Credential contention does not produce a busy result or require repeated checkout attempts.

Only an enrolled private runtime supervisor receives this binding. After the native CLI stops, it returns the full sign-in cache on check-in. The broker checks the lease, native cache format and enrolled account, saves any rotation, and releases the next waiter. If the outcome is ambiguous, the broker fails closed at lease expiry. Unattended queue entries expire after two minutes without contact. Neither browser routes nor external applications expose this interface.
