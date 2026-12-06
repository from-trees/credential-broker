# Workspace OIDC encryption keys

Use **Connected accounts → Workspace OIDC** after both application releases finish. Each install targets one existing Cloudflare Worker. **Cabinitron** installs on `cabinitron`, and **FTOPS** installs on `ftops` (the API Worker).

1. Obtain a temporary Cloudflare API token with individual Worker permissions for the selected production Worker. The token is used for the current request and is never saved.
2. Choose **Install key** for the selected app. Credentials generates a separate random key for that app, encrypts it in its own vault, and sends it to Cloudflare as `WORKSPACE_OIDC_ENCRYPTION_KEY`. The API creates a Worker version with that binding.
3. Verify the app's workspace settings offer **Custom OIDC provider**. Credentials leaves any existing Cloudflare binding in place. If Cloudflare rejects the first install, retry with a valid token. Credentials reuses the key it already saved.

These keys encrypt third-party OIDC client secrets. An incorrect replacement key makes the old client secrets unreadable. Continue to use the key already stored by Credentials for the same Worker.
