# API

| Method and path | Authorization | Response |
| --- | --- | --- |
| `GET /` | Custos sign-in and a mapped local role | Mobile administrative status page |
| `GET /v1/admin/status` | Credentials session and current local role | `{ "enrollment": "unavailable", "account": null }` in an empty installation |

Browser navigation starts the Custos code flow. Custos returns to `GET /auth/callback`. The same-origin `POST /auth/logout` clears the Credentials session and pending login, then shows a signed-out page. Subsequent browser visits show a sign-in link. Choosing it requests fresh authentication from Custos. Other apps keep their sessions.

The status response may include provider, account label, health, authorized application IDs, version, expiry, next alarm, last renewal and recent fixed-code events. Time fields are Unix milliseconds. It never includes a credential or encryption key. Failed verification returns 403. Unrecognized paths return 404. Other methods return 405.

## GitHub deployment exchange

The separate machine hostname accepts GitHub OIDC job assertions for approved Cloudflare deployment policies. Enroll a repository through the broker owner console and use the version-pinned action in its production workflow. See [GitHub deployment credentials](github-deployments.md) for enrollment, exchange, revocation and recovery.

## Trusted native Codex runner

The private `NativeCodexRunner` binding exposes `waitForCredential(requestId)` and `checkin(requestId, slot, leaseId, auth, sequence)`. Pass a stable task UUID as the request ID. The first call waits in the broker's durable FIFO until an enrolled slot is available and the broker's native Codex validation succeeds. The broker saves cache updates from that validation before issuing the file. If validation fails, the request keeps its place and can use another enrolled slot. A transport interruption can resume with the same request ID while the queue entry is still active. Credential contention does not produce a busy result or require repeated checkout attempts.

A successful checkout returns the slot number alongside the lease and cache. A slot must be enrolled through its own device login. Only an enrolled private runtime supervisor receives this binding. During a run, the supervisor calls `checkpoint(requestId, slot, leaseId, sequence, auth)` with the complete changed file and an increasing sequence number. The broker verifies the active lease and enrolled identity, then encrypts and saves it without releasing the slot. After the native CLI stops, the supervisor returns the full final file and its sequence on check-in. The broker checks the lease, native cache format and enrolled account, saves any rotation, and releases the next waiter. If a run lease expires without a confirmed return, the broker fences that lease and verifies the most recent encrypted cache, including any checkpoint. The slot stays unavailable during verification. An inconclusive result retries automatically. An explicit provider rejection of the refresh credential requires sign-in. Unattended queue entries expire after two minutes without contact. Neither browser routes nor external applications expose this interface.

## Trusted Cloudflare Artifacts workloads

The private Artifacts entrypoints expose task-scoped repository credential issuance, replacement, and revocation. The administration status response includes an `artifacts` configuration state. See [Cloudflare Artifacts provider](artifacts.md) for the private RPC contract and release configuration.

## Shared Resend credential

A broker owner opens **Connected accounts → Resend → Manage sending credential**, enters a Resend sending key and the verified sender address, and saves. The broker encrypts both fields in one named Durable Object using its existing keyring. Replacement updates the next send across authorized consumers. Disconnect removes the local credential. Revoke an obsolete provider key in Resend after rotation. The owner form shows configuration status and detects concurrent edits.

The first consumer is Custos. Bind only its private sign-in mail capability:

```json
{ "binding": "SIGN_IN_MAIL", "service": "credential-broker", "entrypoint": "CustosMail" }
```

The named entrypoint accepts `POST /codes` with JSON fields `to`, `code` (six digits), and `requestId` (a 43-character base64url challenge digest). Credentials selects the stored sender, renders the sign-in message, and calls Resend. Success returns 204. Delivery or credential failure returns 503. Private `GET /ready` returns 204 when the enrolled credential can be decrypted. It does not contact Resend or send mail.

Additional applications can use reviewed operation-specific service bindings backed by the same named credential. Keep the Durable Object namespace private to Credentials. Register and rotate the provider key in the owner console once per credential.
