import { appendFileSync } from "node:fs";

export const broker = "https://deploy-credentials.from-trees.com";
const options = { redirect: "error" };
// Only explicitly authored messages are safe for runner logs.
export class DeploymentError extends Error {}
const receiptPattern = /^[a-f0-9]{64}\.[a-f0-9-]{72}$/;

export async function acquire(
  env,
  request = fetch,
  mask = (value) => console.log("::add-mask::" + value),
) {
  const oidc = new URL(env.ACTIONS_ID_TOKEN_REQUEST_URL);
  if (oidc.protocol !== "https:" || !env.ACTIONS_ID_TOKEN_REQUEST_TOKEN)
    throw new DeploymentError("Job requires id-token: write.");
  oidc.searchParams.set("audience", broker);
  const identity = await request(oidc, {
    ...options,
    signal: AbortSignal.timeout(10000),
    headers: { Authorization: "Bearer " + env.ACTIONS_ID_TOKEN_REQUEST_TOKEN },
  });
  if (!identity.ok) throw new DeploymentError("GitHub could not attest this job.");
  const { value } = await identity.json();
  if (
    typeof value !== "string" ||
    !/^[A-Za-z0-9_-]+\.[A-Za-z0-9_-]+\.[A-Za-z0-9_-]+$/.test(value)
  )
    throw new DeploymentError("Invalid job assertion.");
  mask(value);
  const response = await request(broker + "/v1/exchange", {
    ...options,
    method: "POST",
    signal: AbortSignal.timeout(25000),
    headers: { Authorization: "Bearer " + value },
  });
  if (!response.ok)
    throw new DeploymentError(
      "Credentials refused the deployment lease (HTTP " +
        response.status +
        ").",
    );
  const { token, receipt, account_id } = await response.json();
  if (
    !/^[A-Za-z0-9_-]{20,512}$/.test(token || "") ||
    !receiptPattern.test(receipt || "") ||
    !/^[a-f0-9]{32}$/.test(account_id || "")
  )
    throw new DeploymentError("Invalid deployment lease.");
  mask(receipt);
  mask(token);
  appendFileSync(env.GITHUB_STATE, "receipt=" + receipt + "\n");
  appendFileSync(
    env.GITHUB_OUTPUT,
    "token=" + token + "\naccount-id=" + account_id + "\n",
  );
}

export async function release(env, request = fetch) {
  const receipt = env.STATE_receipt;
  if (!receipt) return;
  if (!receiptPattern.test(receipt)) throw new DeploymentError("Invalid deployment receipt.");
  for (let attempt = 0; attempt < 3; attempt++) {
    try {
      const res = await request(broker + "/v1/revoke", {
        ...options,
        method: "POST",
        signal: AbortSignal.timeout(12000),
        headers: { Authorization: "Bearer " + receipt },
      });
      if (res.status === 204) return;
    } catch {
      /* A retry is safe for this specific receipt. */
    }
  }
  throw new DeploymentError(
    "Credentials could not confirm revocation. The issued token has a Cloudflare-enforced expiry.",
  );
}
