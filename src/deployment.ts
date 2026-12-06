import { DurableObject } from "cloudflare:workers";
import { createRemoteJWKSet, jwtVerify } from "jose";
import { smallBody, type ServiceBindings } from "./service-credential";
import {
  deploymentAudience,
  githubIssuer,
  hexId,
  matchDeployment,
  parsePolicies,
  policyStore,
  provisioner,
} from "./deployment-policy";

const githubKeys = createRemoteJWKSet(
  new URL(githubIssuer + "/.well-known/jwks"),
  { timeoutDuration: 5000 },
);
const lifetime = 30 * 60 * 1000;
const retention = 30 * 86400 * 1000;
type Deployment = NonNullable<ReturnType<typeof matchDeployment>>;
export interface DeploymentBindings extends ServiceBindings {
  DEPLOYMENT_LEASES: DurableObjectNamespace<DeploymentLease>;
  DEPLOYMENT_ACCOUNT_ID?: string;
}
interface Lease {
  repository: string;
  workflow: string;
  run: string;
  attempt: string;
  sha: string;
  issuedAt: number;
  expires: number;
  account: string;
  receiptHash: string;
  tokenId?: string;
  revokedAt?: number;
}
const reply = (status: number, data?: unknown) =>
  new Response(data === undefined ? null : JSON.stringify(data), {
    status,
    headers: {
      "Content-Type": "application/json",
      "Cache-Control": "no-store",
      "Referrer-Policy": "no-referrer",
      "X-Content-Type-Options": "nosniff",
    },
  });
const hash = async (s: string) =>
  Array.from(
    new Uint8Array(
      await crypto.subtle.digest("SHA-256", new TextEncoder().encode(s)),
    ),
    (v) => v.toString(16).padStart(2, "0"),
  ).join("");
const tokenEndpoint = (account: string) =>
  "https://api.cloudflare.com/client/v4/accounts/" + account + "/tokens";

export class DeploymentLease extends DurableObject<DeploymentBindings> {
  async issue(deployment: Deployment) {
    const account = this.env.DEPLOYMENT_ACCOUNT_ID;
    if (!hexId(account)) return null;
    const credential = await provisioner(this.env).current();
    if (!credential?.key) return null;
    const issuedAt = Date.now(),
      expires = issuedAt + lifetime;
    const receiptSecret = crypto.randomUUID() + crypto.randomUUID();
    const lease: Lease = {
      repository: deployment.policy.repository,
      workflow: deployment.workflow,
      sha: deployment.sha,
      run: deployment.run,
      attempt: deployment.attempt,
      issuedAt,
      expires,
      account,
      receiptHash: await hash(receiptSecret),
    };
    // Reserve the run before the external side effect. A lost provider reply must never issue a second token.
    const reserved = await this.ctx.storage.transaction(async (tx) => {
      if (await tx.get("lease")) return false;
      await tx.put("lease", lease);
      await tx.setAlarm(expires);
      return true;
    });
    if (!reserved) return "duplicate" as const;
    const response = await fetch(tokenEndpoint(account), {
      method: "POST",
      redirect: "manual",
      signal: AbortSignal.timeout(15000),
      headers: {
        Authorization: "Bearer " + credential.key,
        "Content-Type": "application/json",
      },
      body: JSON.stringify({
        name: `deploy-${deployment.policy.repositoryId}-${deployment.run}-${deployment.attempt}`,
        policies: deployment.policy.policies,
        expires_on: new Date(expires).toISOString().replace(/\.\d{3}Z$/, "Z"),
      }),
    });
    if (!response.ok) return null;
    const body = await response.json<{
      success: boolean;
      result?: { id: string; value: string; expires_on: string };
    }>();
    const token = body.result;
    if (!body.success || !token || !hexId(token.id)) return null;
    await this.ctx.storage.put("lease", { ...lease, tokenId: token.id });
    const actualExpiry = Date.parse(token.expires_on);
    if (
      !Number.isFinite(actualExpiry) ||
      actualExpiry > expires ||
      actualExpiry <= Date.now() ||
      !/^[A-Za-z0-9_-]{20,512}$/.test(token.value ?? "")
    ) {
      await this.ctx.storage.setAlarm(Date.now() + 60000);
      await this.deleteToken({ ...lease, tokenId: token.id });
      return null;
    }
    return {
      token: token.value,
      account_id: account,
      expires_at: token.expires_on,
      receipt: this.ctx.id.toString() + "." + receiptSecret,
    };
  }

  private async deleteToken(lease: Lease) {
    const credential = await provisioner(this.env).current();
    if (!credential?.key || !lease.tokenId) return false;
    const response = await fetch(
      tokenEndpoint(lease.account) + "/" + lease.tokenId,
      {
        method: "DELETE",
        redirect: "manual",
        signal: AbortSignal.timeout(10000),
        headers: { Authorization: "Bearer " + credential.key },
      },
    );
    if (!response.ok && response.status !== 404) return false;
    await this.ctx.storage.put("lease", { ...lease, revokedAt: Date.now() });
    return true;
  }

  async revoke(secret: string) {
    const lease = await this.ctx.storage.get<Lease>("lease");
    if (!lease || lease.receiptHash !== (await hash(secret))) return 403;
    if (lease.revokedAt || lease.expires <= Date.now()) return 204;
    // The client can disconnect mid-request. Retry cleanup until the provider expiry.
    await this.ctx.storage.setAlarm(Date.now() + 60000);
    return (await this.deleteToken(lease)) ? 204 : 503;
  }
  async alarm() {
    const lease = await this.ctx.storage.get<Lease>("lease");
    if (!lease || Date.now() >= lease.expires + retention) {
      await this.ctx.storage.deleteAll();
      return;
    }
    if (lease.revokedAt || !lease.tokenId) {
      await this.ctx.storage.setAlarm(lease.expires + retention);
    } else {
      await this.ctx.storage.setAlarm(
        Date.now() + (Date.now() >= lease.expires ? 3600000 : 60000),
      );
      await this.deleteToken(lease);
    }
  }
}

export async function deploymentRequest(
  request: Request,
  env: DeploymentBindings,
) {
  const { pathname, search } = new URL(request.url);
  if (search || !["/v1/exchange", "/v1/revoke"].includes(pathname))
    return reply(404);
  if (request.method !== "POST") return reply(405);
  if (request.body && (await smallBody(request, 1)) !== "") return reply(400);
  const bearer = request.headers.get("Authorization") || "";
  try {
    if (pathname === "/v1/revoke") {
      const match = /^Bearer ([a-f0-9]{64})\.([a-f0-9-]{72})$/.exec(bearer);
      if (!match) return reply(401);
      let id;
      try {
        id = env.DEPLOYMENT_LEASES.idFromString(match[1]!);
      } catch {
        return reply(403);
      }
      return reply(await env.DEPLOYMENT_LEASES.get(id).revoke(match[2]!));
    }
    if (bearer.length > 16384 || !bearer.startsWith("Bearer "))
      return reply(401);
    let claims;
    try {
      ({ payload: claims } = await jwtVerify(bearer.slice(7), githubKeys, {
        issuer: githubIssuer,
        audience: deploymentAudience,
        algorithms: ["RS256"],
        requiredClaims: ["iat", "exp", "sub", "jti"],
        maxTokenAge: "5m",
      }));
    } catch {
      return reply(401);
    }
    const config = await policyStore(env).current();
    const allowed = matchDeployment(
      claims,
      parsePolicies(config?.policies || "[]"),
    );
    if (!allowed) return reply(403);
    const key = JSON.stringify([
      allowed.policy.repositoryId,
      allowed.run,
      allowed.attempt,
    ]);
    const result = await env.DEPLOYMENT_LEASES.getByName(key).issue(allowed);
    if (result === "duplicate") return reply(409);
    return result ? reply(200, result) : reply(503);
  } catch {
    return reply(503);
  }
}
