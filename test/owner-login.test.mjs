import assert from "node:assert/strict";
import test from "node:test";
import { verifyOwnerLogin } from "../infra/production/verify-owner-login.mjs";

const options = { team: "https://fixture.cloudflareaccess.com", host: "broker.example", clientId: "credentials-test" };
const form = () => new Response('<form action="/login/start"></form>', { headers: { "Content-Type": "text/html" } });

test("an anonymous Credentials owner is sent to the registered Custos code flow", async () => {
  let authorize;
  await verifyOwnerLogin("registration", options, (url, init) => {
    assert.equal(init.redirect, "manual");
    authorize = new URL(url);
    assert.equal(authorize.origin + authorize.pathname, "https://signin.from-trees.com/authorize");
    const p = authorize.searchParams;
    assert.equal(p.get("client_id"), options.clientId);
    assert.equal(p.get("redirect_uri"), options.team + "/cdn-cgi/access/callback");
    assert.equal(p.get("scope"), "openid email");
    assert.equal(p.get("code_challenge_method"), "S256");
    assert.match(p.get("nonce"), /^[\w-]{43}$/);
    return form();
  });
  const login = options.team + "/cdn-cgi/access/login/broker.example";
  const calls = [];
  await verifyOwnerLogin("redirect", options, (url) => {
    calls.push(url.href);
    if (url.host === options.host) return Response.redirect(login);
    if (url.href === login) return Response.redirect(authorize);
    return form();
  });
  assert.deepEqual(calls, ["https://broker.example/", login, authorize.href]);

  await assert.rejects(verifyOwnerLogin("registration", options, () => new Response(null, {status: 400})));
  await assert.rejects(verifyOwnerLogin("redirect", options, () => Response.redirect("https://other.example/")));
  authorize.searchParams.delete("code_challenge");
  await assert.rejects(verifyOwnerLogin("redirect", options, (url) =>
    url.host === options.host ? Response.redirect(authorize) : form()));
});
