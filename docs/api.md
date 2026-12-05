# API

| Method and path | Authorization | Response |
| --- | --- | --- |
| `GET /` | Verified Cloudflare Access assertion and configured subject role | Mobile administrative status page |
| `GET /v1/admin/status` | Same assertion and role | `{ "enrollment": "unavailable", "account": null }` in an empty installation |

The status response may include provider, account label, health, authorized application IDs, version, expiry, next alarm, last renewal and recent fixed-code events. Time fields are Unix milliseconds. It never includes a credential or encryption key. Failed verification returns 403. Unrecognized paths return 404. Other methods return 405.

## Planned application interfaces

The private Cloudflare service binding and the external HTTPS machine API will resolve callers to broker application identities and use the same credential-level authorization rules. The broker will verify external workload identities directly over HTTPS. API routes and provider-specific response formats will be defined when the first application integration lands. Neither application interface is enabled in the foundation. See [application access](architecture.md#application-access).

## Trusted native Codex runner

The private `NativeCodexRunner` binding exposes `waitForCredential(requestId)` and `checkin(requestId, slot, leaseId, auth, sequence)`. Pass a stable task UUID as the request ID. The first call waits in the broker's durable FIFO until an enrolled slot is available and the broker's native Codex validation succeeds. The broker saves cache updates from that validation before issuing the file. If validation fails, the request keeps its place and can use another enrolled slot. A transport interruption can resume with the same request ID while the queue entry is still active. Credential contention does not produce a busy result or require repeated checkout attempts.

A successful checkout returns the slot number alongside the lease and cache. A slot must be enrolled through its own device login. Only an enrolled private runtime supervisor receives this binding. During a run, the supervisor calls `checkpoint(requestId, slot, leaseId, sequence, auth)` with the complete changed file and an increasing sequence number. The broker verifies the active lease and enrolled identity, then encrypts and saves it without releasing the slot. After the native CLI stops, the supervisor returns the full final file and its sequence on check-in. The broker checks the lease, native cache format and enrolled account, saves any rotation, and releases the next waiter. If a run lease expires without a confirmed return, the broker fences that lease and verifies the most recent encrypted cache, including any checkpoint. The slot stays unavailable during verification. An inconclusive result retries automatically. An explicit provider rejection of the refresh credential requires sign-in. Unattended queue entries expire after two minutes without contact. Neither browser routes nor external applications expose this interface.

## Trusted Cloudflare Artifacts workloads

The private Artifacts entrypoints expose task-scoped repository credential issuance, replacement, and revocation. The administration status response includes an `artifacts` configuration state. See [Cloudflare Artifacts provider](artifacts.md) for the private RPC contract and release configuration.
