import assert from "node:assert/strict";
import test from "node:test";
import { verifyOwnerLogin } from "../infra/production/verify-owner-login.mjs";

const options = { host: "broker.example", clientId: "credentials-test" };
const form = () => new Response('<form action="/login/start"></form>', { headers: { "Content-Type": "text/html" } });

test("an anonymous Credentials owner is sent to the registered Custos code flow", async () => {
  let authorize;
  await verifyOwnerLogin("registration", options, (url, init) => {
    assert.equal(init.redirect, "manual");
    authorize = new URL(url);
    assert.equal(authorize.origin + authorize.pathname, "https://signin.from-trees.com/authorize");
    const p = authorize.searchParams;
    assert.equal(p.get("client_id"), options.clientId);
    assert.equal(p.get("redirect_uri"), "https://" + options.host + "/auth/callback");
    assert.equal(p.get("scope"), "openid email");
    assert.equal(p.get("code_challenge_method"), "S256");
    assert.match(p.get("nonce"), /^[\w-]{43}$/);
    return form();
  });
  const calls = [];
  await verifyOwnerLogin("redirect", options, (url) => {
    calls.push(url.href);
    if (url.host === options.host) return Response.redirect(authorize);
    return form();
  });
  assert.deepEqual(calls, ["https://broker.example/", authorize.href]);

  await assert.rejects(verifyOwnerLogin("registration", options, () => new Response(null, {status: 400})));
  await assert.rejects(verifyOwnerLogin("redirect", options, () => Response.redirect("https://other.example/")));
  authorize.searchParams.delete("code_challenge");
  await assert.rejects(verifyOwnerLogin("redirect", options, (url) =>
    url.host === options.host ? Response.redirect(authorize) : form()));
});

test("manual links resolve only to existing local grants", async () => {
  const { createHash } = await import("node:crypto");
  const { resolveOwnerLinks } = await import("../infra/production/owner-links.mjs");
  const roles = { existing: "owner" }, email = "admin@example.test";
  const sub = "87654321-1234-1234-1234-123456789abc";
  const subjectHash = createHash("sha256").update("existing").digest("hex");
  const link = {email,subjectHash};
  const map = resolveOwnerLinks(roles, {[sub]:link}, email);
  assert.equal(map.owner,"existing");
  assert.equal(map.identities[sub].subject,"existing");
  assert.throws(() => resolveOwnerLinks(roles, {}, email));
  assert.throws(() => resolveOwnerLinks(roles, {[sub]:link}, "unrelated@example.test"));
  assert.throws(() => resolveOwnerLinks(roles, {[sub]:{...link,subjectHash:"unmatched"}}, email));
  assert.throws(() => resolveOwnerLinks(roles, {[sub]:link,["1"+sub.slice(1)]:link}, email));
});
