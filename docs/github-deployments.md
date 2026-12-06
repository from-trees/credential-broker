# GitHub deployment credentials

A production job obtains a short-lived Cloudflare account API token from Credentials. The broker owns the provisioning credential and the repository-to-permissions mapping. Enroll each service once. Rotating the provisioning credential in Credentials applies to subsequent exchanges across all enrolled services.

## Enroll a service

1. Release Credentials with its existing owner Access application and encryption keyring. The Worker release attaches the separate machine hostname `deploy-credentials.from-trees.com`. The release verifies that the exchange challenges an unauthenticated job and the administrative hostname still challenges the browser through Access.
2. In the broker owner console, open **Connected accounts → GitHub deployments**. Save a Cloudflare provisioning token for the broker's deployment account with **Account API Tokens Write**. The field is write-only. Store and rotate this credential here. Credentials itself uses its independent release bootstrap so it can be repaired during an exchange outage.
3. Get the repository and owner IDs using `gh api repos/OWNER/REPO --jq '{repository:.full_name,repositoryId:(.id|tostring),ownerId:(.owner.id|tostring)}'`. Add one entry to the policies array. Supply the exact workflow file on main and the Cloudflare account-token permission groups and resources the release requires. Use the account's permission-group catalog and concrete resource identifiers. Preserve existing entries when adding a service. Saving an empty array suspends issuance for all repositories.
4. In the app repository, use the reusable action in the production job as shown below. Branch protection and production-environment deployment restrictions should cover the workflow and the code it executes. Any step in a job granted `id-token: write` can request the job identity.

Example enrollment shape with synthetic identifiers (the sample rule grants zone read only):

```json
[
  {
    "repository": "example/issuer",
    "repositoryId": "123",
    "ownerId": "456",
    "workflow": ".github/workflows/check.yml",
    "policies": [{
      "effect": "allow",
      "permission_groups": [{"id": "c8fed203ed3043cba015a93ad1616f1f"}],
      "resources": {"com.cloudflare.api.account.zone.aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa": "*"}
    }]
  }
]
```

For Custos, authorize the existing Worker to be edited, zone discovery, and the permissions required for the custom domain on the From Trees zone. Cloudflare requires product-level Workers Admin to create a new Worker and currently documents limitations on per-Worker roles for custom domains. Prefer owner bootstrap for a new Worker. Account-wide Workers deployment permissions can also modify the Credentials Worker in the same account. If a service needs that level of access on an ongoing basis, isolate the broker in a separate account or treat that service as a broker administrator. A zone route grant applies across its zone. Never include token-provisioning permissions in a service's policy. The broker passes the enrolled permission groups and resources verbatim and cannot expand them on a job's request. [Workers roles and limitations](https://developers.cloudflare.com/workers/authorization/workers/) · [Cloudflare account token creation and permissions](https://developers.cloudflare.com/fundamentals/api/how-to/create-via-api/)

## Use in a GitHub Actions job

```yaml
permissions:
  contents: read
  id-token: write
environment: production
steps:
  - name: Acquire Cloudflare deployment lease
    id: cloudflare
    uses: from-trees/credential-broker/actions/cloudflare-deployment@<reviewed-40-character-commit>
  - name: Deploy
    env:
      CLOUDFLARE_API_TOKEN: ${{ steps.cloudflare.outputs.token }}
      CLOUDFLARE_ACCOUNT_ID: ${{ steps.cloudflare.outputs.account-id }}
    run: npm run deploy
```

Production jobs must originate from a push to main and use the enrolled workflow. The exchange checks GitHub's RS256 signature, issuer, dedicated audience, expiry, issuance time, subject, immutable repository and owner IDs, repository name, environment, workflow ref and commit. It accepts GitHub's legacy or ID-qualified default production subject. Separate reusable workflow files and custom subject formats require an explicit trust change. A job never submits Cloudflare policy or account parameters. [GitHub OIDC claims](https://docs.github.com/en/actions/reference/security/oidc)

## Lease lifecycle

The action calls `POST /v1/exchange` with the signed job assertion as a bearer credential and an empty body. Each repository, run and attempt can receive at most one grant. Credentials sets a 30-minute Cloudflare expiry and checks it on the response. The action masks the token, exposes it as a step output, and retains the revocation receipt in action-private state. The post-job hook calls `POST /v1/revoke` with the receipt. A receipt can revoke only its own grant. Broker alarms retry cleanup, including for abandoned grants. Cloudflare enforces expiry independently of the runner and the broker.

A 401 indicates a missing or invalid assertion, 403 an unauthorized job, 409 a previously reserved attempt, and 503 an unavailable credential, provider, or exchange. If Cloudflare accepted a request but its reply was lost, the broker cannot safely reissue or identify the token to delete it. Its requested expiry still applies. Use a new GitHub run attempt for recovery. Lease records retain repository, workflow, SHA, run, attempt, timestamps and provider token ID for 30 days after expiry. The child token and raw assertion are never persisted by the broker. Removing a repository policy blocks new grants. Already-issued tokens last until revocation or provider expiry.
