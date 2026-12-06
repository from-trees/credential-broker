import test from "node:test";
import assert from "node:assert/strict";
import { readFileSync } from "node:fs";
import { randomBytes } from "node:crypto";
import { Miniflare, convertV4MiniflareOptions } from "miniflare";
import { bindings, broker, custos, provider, signIn } from "./owner-fixture.mjs";

test("an owner provisions independent encrypted workspace keys without overwriting existing bindings", async (t) => {
  const account = "a".repeat(32);
  const secretName = "WORKSPACE_OIDC_ENCRYPTION_KEY";
  const scopedToken = "synthetic_cloudflare_token";
  const installed = new Map();
  const attempted = new Map();
  let failNextPut = true;
  const outgoing = [];
  const runtime = new Miniflare(convertV4MiniflareOptions({
    name: "broker",
    compatibilityDate: "2026-07-30",
    modules: [{ type: "ESModule", path: "broker.mjs", contents: readFileSync("dist/index.js", "utf8") }],
    durableObjects: { SERVICE_CREDENTIALS: { className: "ServiceCredential", useSQLite: true } },
    bindings: {
      ...bindings, ADMIN_HOST: "broker.example", DEPLOYMENT_ACCOUNT_ID: account,
      ADMIN_ROLES: JSON.stringify({ alice: "owner", bob: "operator" }),
      KEYRING: JSON.stringify({ active: "primary", keys: { primary: randomBytes(32).toString("base64") } }),
    },
    outboundService: async (request) => {
      if (new URL(request.url).origin === custos) return provider(request);
      outgoing.push([request.method, request.url]);
      const worker =/\/(cabinitron|ftops)\/secrets$/.exec(request.url)?.[1];
      assert.ok(worker);
      assert.equal(request.url, `https://api.cloudflare.com/client/v4/accounts/${account}/workers/scripts/${worker}/secrets`);
      assert.equal(request.headers.get("Authorization"), "Bearer " + scopedToken);
      if (request.method === "GET") return Response.json({
        success: true, result: installed.has(worker) ? [{ name: secretName, type: "secret_text" }] : [],
      });
      assert.equal(request.method, "PUT");
      const { name, text, type } = await request.json();
      assert.equal(name, secretName);
      assert.equal(type, "secret_text");
      assert.match(text, /^[A-Za-z0-9_-]{43}$/);
      if (attempted.has(worker)) assert.equal(text, attempted.get(worker));
      attempted.set(worker, text);
      if (failNextPut) {
        failNextPut = false;
        return Response.json({ success: false }, { status: 503 });
      }
      assert.ok(!installed.has(worker));
      installed.set(worker, text);
      return Response.json({ success: true });
    },
  }));
  t.after(() => runtime.dispose());
  const owner = await signIn(runtime, "alice");
  const operator = await signIn(runtime, "bob");
  const path = broker + "/v1/admin/workspace-oidc-keys";
  const post = (cookie, worker, origin = broker) => runtime.dispatchFetch(path, {
    method: "POST", headers: { Cookie: cookie, Origin: origin, "Content-Type": "application/x-www-form-urlencoded" },
    body: new URLSearchParams({ worker, token: scopedToken }).toString(),
  });
  assert.equal((await post("", "cabinitron")).status, 403);
  assert.equal((await post(operator, "cabinitron")).status, 403);
  assert.equal((await post(owner, "cabinitron", "https://other.example")).status, 403);
  assert.equal((await post(owner, "another-worker")).status, 400);
  assert.equal(attempted.size, 0);
  const failedInstall = await post(owner, "cabinitron");
  assert.equal(failedInstall.status, 502, JSON.stringify({ error: await failedInstall.text(), outgoing }));
  const success = await post(owner, "cabinitron");
  assert.equal(success.status, 200);
  assert.equal(success.headers.get("Cache-Control"), "no-store");
  assert.ok(!(await success.text()).includes(installed.get("cabinitron")));
  assert.equal((await post(owner, "ftops")).status, 200);
  assert.notEqual(installed.get("cabinitron"), installed.get("ftops"));
  assert.equal((await post(owner, "cabinitron")).status, 409);
  const view = await (await runtime.dispatchFetch(path, { headers: { Cookie: owner } })).text();
  for (const value of [...installed.values(), scopedToken]) assert.ok(!view.includes(value));
});
