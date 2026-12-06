import { base64url, createRemoteJWKSet, EncryptJWT, jwtDecrypt, jwtVerify, type JWTPayload } from "jose";

export const issuer = "https://signin.from-trees.com";
export const signedOutPath = "/signed-out";
export const callbackPath = "/auth/callback";
const sessionCookie = "__Host-credentials-session";
const flowCookie = "__Host-credentials-login";
const signedOutCookie = "__Host-credentials-signed-out";
const week = 7 * 24 * 60 * 60;
const keys = createRemoteJWKSet(new URL("/jwks", issuer), { timeoutDuration: 5000 });
const encode = (value: string) => new TextEncoder().encode(value);
const random = () => base64url.encode(crypto.getRandomValues(new Uint8Array(32)));
const now = () => Math.floor(Date.now() / 1000);

export interface OwnerBindings {
  ADMIN_HOST?: string;
  ADMIN_ROLES?: string;
  CREDENTIAL_NAMESPACE?: string;
  CUSTOS_CLIENT_ID?: string;
  CUSTOS_CLIENT_SECRET?: string;
  CUSTOS_IDENTITIES?: string;
}

function cookie(request: Request, name: string) {
  const matches = (request.headers.get("Cookie") ?? "").split(";").map(s => s.trim()).filter(s => s.startsWith(name + "="));
  const [match] = matches;
  return matches.length === 1 && match && match.length < 4096 ? match.slice(name.length + 1) : "";
}
function setCookie(name: string, value: string, seconds: number) {
  return `${name}=${value}; Path=/; Secure; HttpOnly; SameSite=Lax; Max-Age=${seconds}`;
}
function response(status: number, location?: string) {
  const headers = new Headers({ "Cache-Control": "no-store", "Referrer-Policy": "no-referrer" });
  if (location) headers.set("Location", location);
  return new Response(status === 403 ? "Sign-in denied. Return to Credentials to sign in again." : null, { status, headers });
}
function clientSecret(env: OwnerBindings) {
  const secret = env.CUSTOS_CLIENT_SECRET;
  if (!secret || secret.length < 32) throw Error("Owner sign-in unavailable");
  return secret;
}
async function cookieKey(env: OwnerBindings, purpose: string) {
  if (!env.ADMIN_HOST || !env.CUSTOS_CLIENT_ID) throw Error("Owner sign-in unavailable");
  const material = await crypto.subtle.importKey("raw", encode(clientSecret(env)), "HKDF", false, ["deriveBits"]);
  return new Uint8Array(await crypto.subtle.deriveBits({ name: "HKDF", hash: "SHA-256", salt: encode(env.ADMIN_HOST), info: encode(JSON.stringify(["credentials/v1", env.CUSTOS_CLIENT_ID, purpose])) }, material, 256));
}
async function seal(env: OwnerBindings, name: string, data: JWTPayload, seconds: number) {
  const value = await new EncryptJWT(data).setProtectedHeader({ alg: "dir", enc: "A256GCM" }).setIssuedAt()
    .setExpirationTime(now() + seconds).encrypt(await cookieKey(env, name));
  return setCookie(name, value, seconds);
}
async function open(request: Request, env: OwnerBindings, name: string) {
  const value = cookie(request, name);
  if (!value) return null;
  const result = await jwtDecrypt(value, await cookieKey(env, name), {
    keyManagementAlgorithms: ["dir"], contentEncryptionAlgorithms: ["A256GCM"], requiredClaims: ["exp", "iat"],
  });
  return result.payload;
}
function identity(env: OwnerBindings, sub: unknown, email: unknown) {
  if (typeof sub !== "string" || typeof email !== "string" || !env.CREDENTIAL_NAMESPACE) return null;
  const identities = JSON.parse(env.CUSTOS_IDENTITIES ?? "{}");
  const link = Object.hasOwn(identities, sub) && identities[sub];
  if (!link || typeof link.subject !== "string" || link.email !== email) return null;
  const roles = JSON.parse(env.ADMIN_ROLES ?? "{}");
  const role = Object.hasOwn(roles, link.subject) && roles[link.subject];
  if (!["owner", "credential_admin", "operator", "developer"].includes(role)) return null;
  return { role, subject: link.subject as string, namespace: JSON.stringify([env.CREDENTIAL_NAMESPACE, link.subject, "codex"]) };
}
export async function identify(request: Request, env: OwnerBindings) {
  try {
    const session = await open(request, env, sessionCookie);
    return session && identity(env, session.sub, session.email);
  } catch { return null; }
}
export function signedOut(request: Request) {
  return cookie(request, signedOutCookie) === "1";
}
export async function beginLogin(env: OwnerBindings, returnTo: string, reauthenticate: boolean) {
  try {
    const verifier = random(), state = random(), nonce = random();
    const challenge = base64url.encode(new Uint8Array(await crypto.subtle.digest("SHA-256", encode(verifier))));
    const flow = await seal(env, flowCookie, { verifier, state, nonce, returnTo }, 600);
    const url = new URL("/authorize", issuer);
    url.search = new URLSearchParams({ client_id: env.CUSTOS_CLIENT_ID!, redirect_uri: `https://${env.ADMIN_HOST}${callbackPath}`,
      response_type: "code", scope: "openid email", state, nonce, code_challenge: challenge, code_challenge_method: "S256" }).toString();
    if (reauthenticate) url.searchParams.set("prompt", "login");
    const result = response(303, url.href);
    result.headers.append("Set-Cookie", flow);
    return result;
  } catch { return response(503); }
}
export async function finishLogin(request: Request, env: OwnerBindings) {
  let result: Response;
  try {
    const flow = await open(request, env, flowCookie);
    const params = new URL(request.url).searchParams;
    const code = params.get("code");
    if (!flow || typeof flow.verifier !== "string" || typeof flow.nonce !== "string" || typeof flow.returnTo !== "string" ||
        ["code", "state", "iss"].some(key => params.getAll(key).length !== 1) || params.has("error") ||
        params.get("iss") !== issuer || params.get("state") !== flow.state || !code || !/^[\w-]{43}$/.test(code)) throw Error();
    const token = await fetch(issuer + "/token", {
      method: "POST", redirect: "manual", signal: AbortSignal.timeout(5000),
      headers: { Authorization: "Basic " + btoa(encodeURIComponent(env.CUSTOS_CLIENT_ID!) + ":" + encodeURIComponent(clientSecret(env))) },
      body: new URLSearchParams({ grant_type: "authorization_code", code, redirect_uri: `https://${env.ADMIN_HOST}${callbackPath}`, code_verifier: flow.verifier }),
    });
    if (!token.ok) throw Error();
    const { id_token } = await token.json<{ id_token?: string }>();
    if (!id_token || id_token.length > 8192) throw Error();
    const { payload } = await jwtVerify(id_token, keys, { issuer, audience: env.CUSTOS_CLIENT_ID!, algorithms: ["RS256"],
      requiredClaims: ["iat", "exp", "sub", "nonce", "email", "email_verified", "auth_time"], maxTokenAge: 300 });
    if (payload.aud !== env.CUSTOS_CLIENT_ID || payload.nonce !== flow.nonce || payload.email_verified !== true ||
        !identity(env, payload.sub, payload.email) || typeof payload.auth_time !== "number" || !Number.isSafeInteger(payload.auth_time) || payload.auth_time > now()) throw Error();
    const remaining = payload.auth_time + week - now();
    if (remaining <= 0) throw Error();
    result = response(303, flow.returnTo);
    result.headers.append("Set-Cookie", await seal(env, sessionCookie, { sub: payload.sub, email: payload.email }, remaining));
    result.headers.append("Set-Cookie", setCookie(signedOutCookie, "", 0));
  } catch { result = response(403); }
  result.headers.append("Set-Cookie", setCookie(flowCookie, "", 0));
  return result;
}
export function logout(request: Request) {
  if (request.headers.get("origin") !== new URL(request.url).origin) return response(403);
  const result = response(303, signedOutPath);
  result.headers.append("Set-Cookie", setCookie(signedOutCookie, "1", week));
  result.headers.append("Set-Cookie", setCookie(sessionCookie, "", 0));
  result.headers.append("Set-Cookie", setCookie(flowCookie, "", 0));
  return result;
}
