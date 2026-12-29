# Cloudflare Artifacts provider

The broker uses namespace-specific [native Workers bindings](https://developers.cloudflare.com/artifacts/api/workers-binding/). It checks repository metadata for the enrolled canonical remote, then mints a Git token for that repository. Runners connect directly to that remote using standard Git over HTTPS.

## Workload access

Bind the trusted Métis execution supervisor to the `MetisArtifactsExecution` RPC entrypoint. Bind the separate native review publisher to `MetisArtifactsPublisher`. Cloudflare service bindings authenticate callers by possession of the binding. Each entrypoint fixes the application identity in code. Neither entrypoint accepts an application ID or a scope from the caller. Keep both bindings in trusted Workers. Do not attach them to any runner container, code execution environment, or public route.

The private API is:

- `allows(repository)` checks policy and native repository metadata without minting a token. The publisher readiness check requires explicit write scope.
- `issue({taskId, repository, deadline})` accepts a UUID, an enrolled `namespace/repo`, and a fixed absolute task deadline in epoch milliseconds. A successful result includes `remote`, `scope`, `expiresAt` in epoch milliseconds and the one-time plaintext `token`. A second call with the same identity revokes the previous grant before issuing its replacement. The deadline can be at most one hour away. Serialize repository operations within a task and reuse the returned token until replacement is needed.
- `close(taskId)` makes the task ineligible for further issuance and revokes its active grant. If Cloudflare cannot confirm revocation, the Durable Object retries until the token expires. The task deadline provides cleanup for an interrupted caller. A closed task remains fenced for 24 hours.

The broker records token IDs and expiry for cleanup and keeps up to 32 lifecycle events per task for 24 hours after closure. Plaintext tokens are returned only through the authorized RPC. The authenticated status endpoint reports whether the provider policy and bindings are configured. It reports no repository metadata or credential data.

## Deployment inputs

Set these together in the protected release environment. The values below are synthetic.

```text
BROKER_ARTIFACTS_BINDINGS={"ARTIFACTS_REPOS_EXAMPLE":"example"}
BROKER_ARTIFACTS_POLICIES={"metis-execution":{"example/repo":{"binding":"ARTIFACTS_REPOS_EXAMPLE","remote":"https://ffffffffffffffffffffffffffffffff.artifacts.cloudflare.net/git/example/repo.git","ttl":300}},"metis-publisher":{"example/repo":{"binding":"ARTIFACTS_REPOS_EXAMPLE","remote":"https://ffffffffffffffffffffffffffffffff.artifacts.cloudflare.net/git/example/repo.git","scope":"write","ttl":300}}}
```

The TTL defaults to 300 seconds and can be set from 60 to 900 seconds. Omit `scope` for read-only access. Only an explicit publisher policy can issue write credentials. Deploy the broker release before installing Métis bindings. Use dedicated non-production resources for live integration validation.

`pnpm verify` exercises the Worker and native Artifacts API in local workerd with the Cloudflare Artifacts simulator and synthetic repositories. An isolated deployed Worker exercised repository resolution, token issuance, Git upload-pack and receive-pack authorization, replacement, revocation, and concurrent grants against dedicated test resources. A hosted Métis run with Codex and native review is a separate integration check.

## Read-only Git from Codex Cloud

The broker serves Git smart HTTP on its configured HTTPS admin host under
`/git/<namespace>/<repo>.git`. It requires an independent machine key for
each enabled repository. The existing Métis execution read allowlist
determines eligible repositories. Only an owner can register a key.
A browser session alone cannot fetch Git data.

1. Sign in as an owner and open **Connected accounts → Service credentials →
   Codex Git access** (`/v1/admin/codex-git`).
2. Find the repository and select **Generate key**. Credentials generates
   a random 32-byte key and shows its hex encoding once. It stores an encrypted
   SHA-256 verifier tied to this repository, binding and canonical remote.
   If the repository is missing, check the native namespace binding and
   existing read allowlist. No separate Codex deployment policy is required.
3. Save the displayed value as a Codex Cloud HTTP secret named `CODEX_GIT_KEY`,
   allowed only on the broker host. Keep the key out of Git, chat and logs.
   Every task with access to this secret can read this repository.
4. Use the following in the environment start script with the real broker
   URL and repository. Keep redirects disabled and the header URL-scoped.
   The variable available inside Cloud is a placeholder that Cloud replaces
   on matching outbound HTTPS requests.

   ```sh
   remote=https://broker.example.org/git/example/repo.git
   export CODEX_GIT_AUTH="Authorization: Bearer ${CODEX_GIT_KEY:?Missing HTTP secret}"
   git --config-env="http.$remote.extraHeader=CODEX_GIT_AUTH" -c http.followRedirects=false \
     ls-remote --exit-code "$remote" refs/heads/main
   git --config-env="http.$remote.extraHeader=CODEX_GIT_AUTH" -c http.followRedirects=false \
     fetch "$remote" refs/heads/main:refs/remotes/artifacts/main
   unset CODEX_GIT_AUTH
   ```

Each discovery or upload-pack request receives a separate read lease. The
broker revokes it after upstream authorization and streams the Git response.
Native expiry bounds interrupted transfers. No Artifacts token reaches Git.
Select **Rotate key** to replace the key, then update the HTTP secret.
**Revoke access** blocks new requests immediately. Remove the HTTP secret
after revocation. Neither operation requires a release or retracts downloaded
objects. The previous deployment-based Codex digest is no longer accepted.
