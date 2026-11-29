import { WorkerEntrypoint } from "cloudflare:workers";
import { createRemoteJWKSet, jwtVerify } from "jose";
import { Credential } from "./credential";
import { nativeCredential, type NativeCodexBindings } from "./native-codex";

export { Credential };
export { NativeCodexCredential, NativeCodexRunner } from "./native-codex";
interface Env extends NativeCodexBindings {
  CREDENTIALS: DurableObjectNamespace<Credential>;
  ADMIN_HOST?: string;
  ACCESS_ISSUER?: string;
  ACCESS_AUDIENCE?: string;
  ADMIN_ROLES?: string;
}
type Role = "owner" | "credential_admin" | "operator" | "developer";
let cached: { issuer: string; keys: ReturnType<typeof createRemoteJWKSet> } | undefined;

function reply(body: BodyInit | null, status = 200, type = "text/plain; charset=utf-8") {
  return new Response(body, {
    status, headers: {
      "Content-Type": type, "Cache-Control": "no-store", "X-Content-Type-Options": "nosniff",
      "Referrer-Policy": "no-referrer", "X-Frame-Options": "DENY",
      "Content-Security-Policy": "default-src 'none'; style-src 'unsafe-inline'; frame-ancestors 'none'; base-uri 'none'; form-action 'none'",
      "Permissions-Policy": "camera=(), microphone=(), geolocation=()",
    },
  });
}

async function identify(request: Request, env: Env) {
  const issuer = env.ACCESS_ISSUER;
  const audience = env.ACCESS_AUDIENCE;
  if (!issuer || !/^https:\/\/[a-z0-9-]+\.cloudflareaccess\.com$/.test(issuer) || !audience) return null;
  const assertion = request.headers.get("Cf-Access-Jwt-Assertion");
  if (!assertion || assertion.length > 8192) return null;
  try {
    if (cached?.issuer !== issuer) {
      cached = { issuer, keys: createRemoteJWKSet(new URL("/cdn-cgi/access/certs", issuer), { timeoutDuration: 5000 }) };
    }
    const { payload } = await jwtVerify(assertion, cached.keys, {
      issuer, audience, algorithms: ["RS256"], requiredClaims: ["sub", "exp", "iat", "email"],
    });
    const subject = payload.sub;
    if (!subject || typeof payload.email !== "string" || !payload.email.includes("@")) return null;
    const roles = JSON.parse(env.ADMIN_ROLES ?? "{}") as Record<string, Role>;
    const role = Object.hasOwn(roles, subject) ? roles[subject] : undefined;
    if (role !== "owner" && role !== "credential_admin" && role !== "operator" && role !== "developer") return null;
    return { role, subject, namespace: JSON.stringify([issuer, subject, "codex"]) };
  } catch {
    return null;
  }
}

const html = `<!doctype html>
<html lang="en"><meta charset="utf-8"><meta name="viewport" content="width=device-width,initial-scale=1">
<title>Credential Broker</title>
<style>
:root{font:16px/1.55 system-ui,sans-serif;color:#1e2f25;background:#f4f3eb}
body{margin:0}header,main{max-width:48rem;margin:auto;padding:1.25rem}
header{font-weight:700;border-bottom:1px solid #cbd1c7}
main{padding-top:clamp(2rem,10vw,5rem)}h1{font-size:clamp(2rem,7vw,3.3rem);line-height:1.1;margin:0 0 1.5rem;letter-spacing:-.035em}
section{background:#fff;border:1px solid #cbd1c7;border-radius:1rem;padding:clamp(1.25rem,4vw,2rem)}
h2{font-size:1.25rem;margin:0}p{max-width:55ch;margin:.5rem 0 0}
</style>
<header>Credential Broker</header><main><h1>Connected accounts</h1><section>
<h2>ChatGPT Business enrollment unavailable</h2>
<p>Device authorization starts in a trusted native Codex runner. Browser enrollment is unavailable.</p>
</section></main></html>`;

export default class Broker extends WorkerEntrypoint<Env> {
  async fetch(request: Request) {
    const url = new URL(request.url);
    if (url.protocol !== "https:" || url.host !== this.env.ADMIN_HOST) return reply("Not found", 404);
    if (request.method !== "GET") return reply("Method not allowed", 405);
    if (url.pathname !== "/" && url.pathname !== "/v1/admin/status") return reply("Not found", 404);
    const identity = await identify(request, this.env);
    if (!identity) return reply("Access denied", 403);
    if (url.pathname === "/") return reply(html, 200, "text/html; charset=utf-8");
    try {
      const account = await this.env.CREDENTIALS.getByName(identity.namespace).status();
      const native = await nativeCredential(this.env, identity.subject)?.status();
      return reply(JSON.stringify({ enrollment: "unavailable", account, native }), 200, "application/json");
    } catch {
      return reply("Status unavailable", 503);
    }
  }
}
