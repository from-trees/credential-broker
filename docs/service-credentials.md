# Service credentials

Open **Connected accounts → Service credentials** in [Credentials](https://credentials.from-trees.com/v1/admin/services). Custos authenticates the owner. Existing role lookup, origin checks, form size limits, no-store responses and revision checks apply. Operators without the owner role cannot view or change grants.

## First enrollment and release order

1. Release the reviewed broker through its normal GitHub Actions main workflow first. Retain the existing keyring, Custos mappings and hosting account. Confirm the Worker exports `ServiceObservations` in the same account as the consuming Worker. The binding target must exist before Cabinitron's automatic release. Enrollment is independent of publication.
2. In Cloudflare select the From Trees account, then **Manage Account → Account API Tokens → Create Token**. Create a custom account token named **Infrastructure observer**, limited to this account, with only **Workers Scripts Read** and **Workers Containers Read**. The [permission catalog](https://developers.cloudflare.com/fundamentals/api/reference/permissions/) also labels the latter **Containers Read**. Set an expiration and schedule rotation. Do not add token provisioning, edits, writes or zone access.
3. Confirm the primary account ID in Credentials. Enter the name and token once and choose **Enroll credential**. Use the password field only. The broker checks account token status and any reported expiry through [account verification](https://developers.cloudflare.com/fundamentals/api/get-started/account-owned-tokens/). It cannot attest the complete token policy. Check the policy in Cloudflare. The account-token matrix lists Workers and does not separately promise Containers compatibility. Verify successful application and instance reads on the target account before considering observation operational.
4. Look up the immutable ID of the existing **cabinitron-review** Worker with the [documented Worker lookup](https://developers.cloudflare.com/workers/configuration/federated-credentials/oidc-identity/), using an authorized operator session. The API is GET `/accounts/{account_id}/workers/workers/cabinitron-review`, field `result.id`. Use the ID alone, without the worker prefix. Never use a version ID.
5. Under **Grant access** enter the service label and Worker ID. Choose **Deployment observation** and check cabinitron, cabinitron-ci, cabinitron-review and cabinitron-release. Inspect the exact applications listed beneath each. Choose **Grant access**. No checkboxes or grants are preselected. Use separate grants for independently revocable subsets. Overlapping grants for the same principal and permission are rejected to prevent ambiguous secret selection.
6. After the separately approved Cabinitron release, open **Code → Deployments → Refresh status**, inspect a container and check **Recent requests**. Confirm the expected principal and successful operations. A recreated Worker needs a new grant. An unchanged Worker ID survives version changes.

**Replace or disconnect** lists the consequences. Replace first, verify reads, then revoke the old provider token at Cloudflare. **Manage grant → Revoke grant** removes one service scope. Disconnect deletes the stored envelope and all grants for that record. It does not revoke the token at Cloudflare. A stale edit returns 409. Reload and check the active grants. A failed verification leaves the previous record intact.

For rollback revoke the affected grants and keep the named entrypoint available until an approved automatic Cabinitron release removes the binding. Revert broker code separately only after that. No new namespace or destructive migration is involved. Keep decryption keys for retained envelopes. No rollout requires a provider token on a consumer.

## Trust boundary and contract

[Named service bindings](https://developers.cloudflare.com/workers/runtime-apis/bindings/service-bindings/rpc/) select an exported surface. Configuring a binding on the caller is not proof of its script identity. [Access context does not propagate](https://developers.cloudflare.com/workers/runtime-apis/bindings/service-bindings/). The public Worker and deployment exchange have no observation route.

Each request uses a fresh [Workers OIDC](https://developers.cloudflare.com/workers/runtime-apis/bindings/oidc-tokens/) assertion as Bearer over the private binding. The verifier pins ES256, the hosting account issuer and JWKS, audience `https://credentials.from-trees.com/observations/v1`, deployed execution, exact subject matching the signed Worker ID and at most five minutes of validity. Preview subjects fail. Only signing keys are cached. Treat assertions as replayable within this window by another holder with binding access. Do not log, persist or forward them. Control deployment access to trusted Workers. Each call rechecks current grants, including retries.

POST `https://credentials.internal/v1/observe` as application/json, up to 4096 bytes. For additional accounts append a slash and the registered alias. Optional protected production input `BROKER_SERVICE_ACCOUNTS` maps lowercase aliases to distinct 32-hex Cloudflare account IDs. The primary account comes from existing release configuration. Aliases select isolated catalogs, never authorize a request. No client-selected account ID, role, principal, permission, method, URL, path or provider operation is forwarded. No cross-account fallback.

```json
{"operation":"snapshot","workers":[{"name":"cabinitron-ci","known":[]}]}
```

Request one to four distinct installed resources. Include up to two immutable version UUIDs per Worker already held by this consumer. The provider still reads active traffic. Known versions return ID and percentage only. New versions include the validated commit tag, compatibility information and allowlisted binding types and names. The response has workers, apps, optional issue and retryAt (Unix milliseconds). Individual failures can coexist with successful rows. Only explicitly granted resources are queried and projected.

```json
{"operation":"instances","name":"cabinitron-ci","app":"00000000-0000-0000-0000-000000000000","cursor":"","actor":""}
```

Use a returned application UUID. Supply either an opaque page cursor or a 64-hex actor for a single lookup. Items include placement, state, image, times and termination fields. Pass next as cursor. The broker checks current application membership before reading instances and filters each returned application ID. Worker and application names are exact, so coordinate renames and inventory additions in both repositories.

The adapter issues only fixed GETs with manual redirects for [deployments](https://developers.cloudflare.com/api/workers/deployments/methods/list/), [version details](https://developers.cloudflare.com/api/workers/versions/methods/get/), [applications](https://developers.cloudflare.com/api/containers/applications/methods/list/) and [instances](https://developers.cloudflare.com/api/containers/applications/instances/). No raw provider diagnostics, environment values or account-wide results leave the broker. Deployment metadata uses the current deployment, not a provider history scan. History remains in Cabinitron.

| Result | Operator action |
| --- | --- |
| not_enrolled | Enroll on the selected account. |
| unauthorized | Check deployed identity, requested resources and active grants. Invalid requests and identities return HTTP 403. |
| expired | Replace a rejected, expired or revoked token. |
| permissions | Check the read policy and account-token support. |
| broker_unavailable | Check binding, OIDC and keyring availability. A broker failure can return HTTP 503. |
| provider_unavailable | Retry after Cloudflare recovers. |
| rate_limited | Honor retryAt, derived from Retry-After with a 30–900 second range and 60 second default. |
| partial | Refresh after a concurrent change or inspect missing applications. |

## Storage, load and extension

The existing ServiceCredential namespace uses a distinct object per provider account. Each of up to 16 records has its own keyring envelope bound to the object, record and version. Up to 64 grants reference records. One transaction checks the configuration revision again on completion, discarding in-flight reads after edits. Existing sanitized observations can remain in consumer caches and historical evidence after revocation. No authorization or credential cache survives a request.

One shared refresh uses one assertion, one service call, one object call and one decryption per authorized record. Expect four deployment reads plus one inventory page when warm, nine reads for four new single versions or thirteen for all-new splits, assuming one credential. Inventory is bounded at five pages of 100 per credential. Inspection rechecks inventory then reads one page of 20 or one actor. A 403 can trigger one token status check. Estimate 60 idle or 240 deploying snapshots per hour of continuous use, plus manual and detail reads. These are request counts, not measured CPU or billing. No new D1 queries. Each batch reads the catalog and commits a revision check and one bounded history update. The latest 64 aggregates combine identical principal, record/version, operation, resource, verified read set and outcome within five minutes, retaining count, latest timestamp and latency. The UI shows the latest 20. Invalid identities are recorded as unverified. Transport failures before entry cannot appear here.

New capabilities need a reviewed descriptor, strict parser, resource projection and provider adapter. Keep write authority separate. The only new descriptor executes deployment reads. For actual delegation use provider-native, resource-scoped issuance. The shared lease acceptance helper checks actual scope, expiry and persistence and requests revocation on rejection. ArtifactsLease owns serialization, task binding, alarms, close and retry. Never label a broad token as scoped or send a root token to a caller.

## Migration inventory

| Integration | Boundary and next step |
| --- | --- |
| Custos Resend | Preserve its fixed sender/template and encrypted record. Add a separate authorized send operation for application and release mail before retiring their Resend keys. |
| Artifacts | Keep native repository-specific leases and separate execution/read and publisher/write identities. Preserve broker-only policies. |
| GitHub releases | Preserve exact OIDC workflow, repository, production environment, SHA and run checks, scoped account issuance, receipt-bound revocation and alarms. Never reuse the provisioning token for observation. |
| Native Codex and workspace keys | Keep owner-bound native session rotation, pool checkout and existing provisioning workflows isolated. |
| Cabinitron Stripe and Turnstile | Move billing operations, webhook signature checks and challenge verification behind separate tenant-aware operations with explicit grants and replay controls. Retire application and release copies after verified cutover. |
| Bootstrap | Keep keyring or Secrets Store access, Custos client authentication, protected identity mappings, namespace bindings and release authority in trusted infrastructure. Release publication and emergency authorization stay independent. Migrate remaining deployment tokens only after a separately reviewed provider-native exchange and recovery path exist. |

For each migration inventory consumers, verify the provider contract, enroll centrally, grant narrowly, compare synthetic and authorized live outcomes, release the caller, then revoke and remove the obsolete secret. Nothing in this change provisions those future grants.
