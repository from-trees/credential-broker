import assert from "node:assert/strict";
import { createHash, randomBytes } from "node:crypto";
import { generateKeyPair, exportJWK, SignJWT } from "jose";

export const broker = "https://broker.example";
export const custos = "https://signin.from-trees.com";
const client = "credentials-fixture";
const secret = "synthetic-private-client-secret-just-for-runtime-tests";
const { publicKey, privateKey } = await generateKeyPair("RS256");
const jwk = { ...await exportJWK(publicKey), kid: "fixture" };
const grants = new Map();
export const bindings = {
  CUSTOS_CLIENT_ID: client, CUSTOS_CLIENT_SECRET: secret,
  CREDENTIAL_NAMESPACE: "https://team.cloudflareaccess.com",
  CUSTOS_IDENTITIES: JSON.stringify(Object.fromEntries(["owner","other","alice","bob"].map(id =>
    ["custos-" + id, { subject: id, email: id + "@example.test" }]))),
};
export async function provider(request) {
  if (request.url === custos + "/jwks") return Response.json({keys: [jwk]});
  assert.equal(request.url, custos + "/token");
  assert.equal(request.method, "POST");
  assert.equal(request.headers.get("authorization"), "Basic " + Buffer.from(client + ":" + secret).toString("base64"));
  const form = new URLSearchParams(await request.text());
  const grant = grants.get(form.get("code"));
  assert.ok(grant);
  grants.delete(form.get("code"));
  assert.equal(form.get("grant_type"), "authorization_code");
  assert.equal(form.get("redirect_uri"), broker + "/auth/callback");
  assert.equal(createHash("sha256").update(form.get("code_verifier")).digest("base64url"), grant.challenge);
  const id_token = await new SignJWT(grant.claims).setProtectedHeader({alg:"RS256",kid:jwk.kid}).sign(privateKey);
  return Response.json({id_token});
}
export async function flow(runtime, user, changes = {}) {
  const begin = await runtime.dispatchFetch(broker + "/", {redirect:"manual"});
  assert.equal(begin.status, 303);
  const url = new URL(begin.headers.get("location"));
  assert.equal(url.origin + url.pathname, custos + "/authorize");
  const params = url.searchParams;
  assert.equal(params.get("code_challenge_method"), "S256");
  assert.equal(params.get("client_id"), client);
  const code = randomBytes(32).toString("base64url");
  const now = Math.floor(Date.now()/1000);
  grants.set(code, {challenge:params.get("code_challenge"), claims:{
    email:user + "@example.test", sub:"custos-" + user, iss:custos, aud:client, email_verified:true,
    nonce:params.get("nonce"), iat:now, exp:now+300, auth_time:now, ...changes,
  }});
  const callback = new URL(params.get("redirect_uri"));
  callback.search = new URLSearchParams({code,state:params.get("state"),iss:custos});
  return {callback, cookie: begin.headers.get("set-cookie").split(";")[0]};
}
export async function complete(runtime, {callback,cookie}) {
  return runtime.dispatchFetch(callback.href, {redirect:"manual",headers:{Cookie:cookie}});
}
export async function signIn(runtime, user) {
  const response = await complete(runtime, await flow(runtime,user));
  assert.equal(response.status, 303);
  return response.headers.getSetCookie().find(v=>v.startsWith("__Host-credentials-session=")).split(";")[0];
}
