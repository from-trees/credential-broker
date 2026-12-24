import { WorkerEntrypoint } from "cloudflare:workers";
import { createRemoteJWKSet, jwtVerify, errors } from "jose";
import { smallBody, type ServiceBindings } from "./service-credential";
import { workerId } from "./delegation";
import { parseQuery } from "./observation";
import { hexId } from "./deployment-policy";

export type AccessEnv = ServiceBindings & {
  DEPLOYMENT_ACCOUNT_ID?: string;
  SERVICE_ACCOUNTS?: string;
};
// Aliases are selected from trusted deployment configuration. An alias never grants access.
// Worker assertions always identify the caller in the broker's hosting account.
export function accounts(env: AccessEnv) {
  const rows = new Map<string, string>();
  if (!hexId(env.DEPLOYMENT_ACCOUNT_ID)) throw Error("Invalid hosting account");
  rows.set("primary", env.DEPLOYMENT_ACCOUNT_ID);
  const additional = JSON.parse(env.SERVICE_ACCOUNTS ?? "{}");
  if (!additional || typeof additional !== "object" || Array.isArray(additional))
    throw Error("Invalid accounts");
  for (const [alias, id] of Object.entries(additional)) {
    if (
      !/^[a-z][a-z0-9-]{0,31}$/.test(alias) ||
      !hexId(id) ||
      rows.has(alias) ||
      [...rows.values()].includes(id)
    )
      throw Error("Invalid account");
    rows.set(alias, id);
  }
  return rows;
}
export const directory = (env: ServiceBindings, account: string) =>
  env.SERVICE_CREDENTIALS.getByName("services/cloudflare/" + account);
const observationAudience = "https://credentials.from-trees.com/observations/v1";
let verifier: { issuer: string; keys: ReturnType<typeof createRemoteJWKSet> } | undefined;
export async function authenticate(account: string, request: Request, audience = observationAudience) {
  const token = request.headers.get("Authorization")?.match(/^Bearer ([\w.-]{1,4096})$/)?.[1];
  if (!token) return null;
  const issuer = "https://oidc.cloudflare.com/accounts/" + account;
  if (verifier?.issuer !== issuer)
    verifier = {
      issuer,
      keys: createRemoteJWKSet(new URL(issuer + "/.well-known/jwks.json"), {
        timeoutDuration: 3000,
      }),
    };
  try {
    const { payload: p } = await jwtVerify(token, verifier.keys, {
      issuer,
      audience,
      algorithms: ["ES256"],
      maxTokenAge: 300,
      requiredClaims: ["iat", "nbf", "exp", "jti"],
    });
    return p.aud === audience &&
      workerId(p.worker_id) &&
      p.sub === "worker:" + p.worker_id &&
      p.execution === "deployed" &&
      p.preview_id === undefined &&
      p.exp! <= p.iat! + 300
      ? p.worker_id
      : null;
  } catch (e) {
    if (
      e instanceof errors.JOSEError &&
      !(e instanceof errors.JWKSTimeout) &&
      e.code !== "ERR_JOSE_GENERIC"
    )
      return null;
    throw Error("Identity unavailable");
  }
}
// Private ingress only. Possession of this binding alone conveys no grant.
export class ServiceObservations extends WorkerEntrypoint<AccessEnv> {
  async fetch(request: Request) {
    const reply = (data: unknown, status = 200) =>
      Response.json(data, { status, headers: { "Cache-Control": "no-store" } });
    const hosting = this.env.DEPLOYMENT_ACCOUNT_ID;
    if (!hexId(hosting)) return reply({ issue: "broker_unavailable" }, 503);
    try {
      const targets = accounts(this.env);
      const alias = [...targets.keys()].find(
        (name) =>
          request.url ===
          "https://credentials.internal/v1/observe" + (name === "primary" ? "" : "/" + name),
      );
      const account = targets.get(alias ?? "primary")!;
      const valid =
        alias &&
        request.method === "POST" &&
        request.headers.get("Content-Type") === "application/json";
      const query = valid ? parseQuery((await smallBody(request)) ?? "") : null;
      const identity = await authenticate(hosting, request);
      const result = await directory(this.env, account).access(account, identity, query);
      return reply(result, !identity || !query ? 403 : 200);
    } catch {
      return reply({ issue: "broker_unavailable" }, 503);
    }
  }
}
