import test from "node:test";
import assert from "node:assert/strict";
import { randomBytes } from "node:crypto";
import { build } from "esbuild";
import { Miniflare, convertV4MiniflareOptions } from "miniflare";
import { bindings, custos, provider, signIn } from "./owner-fixture.mjs";

test("owner enrolls and rotates one encrypted Resend credential; only the private mail binding sends", async (t) => {
  const host = "https://broker.example";
  const module = await build({
    stdin: {
      resolveDir: process.cwd(),
      contents: `
    export * from "./src/index"; export { default } from "./src/index";
    import { ServiceCredential } from "./src/service-credential";
    export class Fixture extends ServiceCredential {
      stored() { return this.ctx.storage.get("credential"); }
    }`,
    },
    bundle: true,
    format: "esm",
    external: ["cloudflare:workers"],
    write: false,
  });
  const mail = [];
  const runtime = new Miniflare(
    convertV4MiniflareOptions({
      workers: [
        {
          name: "broker",
          compatibilityDate: "2026-07-30",
          modules: [{ type: "ESModule", path: "broker.mjs", contents: module.outputFiles[0].text }],
          durableObjects: { SERVICE_CREDENTIALS: { className: "Fixture", useSQLite: true } },
          bindings: {
            ADMIN_HOST: "broker.example",
            ...bindings,
            ADMIN_ROLES: JSON.stringify({ alice: "owner", bob: "operator" }),
            KEYRING: JSON.stringify({
              active: "primary",
              keys: { primary: randomBytes(32).toString("base64") },
            }),
          },
          outboundService: async (req) => {
            if (new URL(req.url).origin === custos) return provider(req);
            assert.equal(req.url, "https://api.resend.com/emails");
            mail.push({
              auth: req.headers.get("authorization"),
              id: req.headers.get("idempotency-key"),
              payload: await req.json(),
            });
            return new Response("provider-private-diagnostic", { status: mail.length === 3 ? 500 : 200 });
          },
        },
        {
          name: "client",
          compatibilityDate: "2026-07-30",
          modules: true,
          script: "export default {fetch(request,env){return env.MAIL.fetch(request)}}",
          serviceBindings: { MAIL: { name: "broker", entrypoint: "CustosMail" } },
        },
      ],
    }),
  );
  t.after(() => runtime.dispose());
  const client = await runtime.getWorker("client");
  const cred = (await runtime.getDurableObjectNamespace("SERVICE_CREDENTIALS", "broker")).getByName("resend");
  const owner = await signIn(runtime,"alice"), operator = await signIn(runtime,"bob");
  const form = (assertion, fields, origin = host) =>
    runtime.dispatchFetch(host + "/v1/admin/resend", {
      method: "POST",
      redirect: "manual",
      headers: {
        Origin: origin,
        Cookie: assertion,
        "Content-Type": "application/x-www-form-urlencoded",
      },
      body: new URLSearchParams(fields).toString(),
    });
  const send = (to = "person@example.test") =>
    client.fetch("https://private/codes", {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify({
        to,
        code: "004200",
        requestId: "a".repeat(43),
        from: "forged",
        text: "untrusted",
      }),
    });
  const fields = { key: "re_synthetic_first", sender: "signin@example.test", action: "save", version: "0" };
  assert.equal((await client.fetch("https://private/ready")).status, 503);
  assert.equal((await send()).status, 503);
  assert.equal((await form(operator, fields)).status, 403);
  assert.equal((await form(owner, fields, "https://elsewhere.example")).status, 403);
  assert.equal((await form(owner, fields)).status, 303);
  const page = await runtime.dispatchFetch(host + "/v1/admin/resend", {
    headers: { Cookie: owner },
  });
  const html = await page.text();
  assert.match(html, /Configured/);
  assert.ok(!html.includes(fields.key));
  const stored = await cred.stored();
  assert.ok(stored.encrypted.ciphertext.byteLength > 0);
  assert.equal(stored.changedBy, "alice");
  assert.ok(!JSON.stringify(stored).includes(fields.key));
  assert.equal((await form(owner, fields)).status, 409);
  assert.equal((await runtime.dispatchFetch(host + "/codes", { method: "POST" })).status, 405);
  assert.equal((await client.fetch("https://private/v1/admin/resend")).status, 404);
  assert.equal((await client.fetch("https://private/ready")).status, 204);
  assert.equal((await send("one@example.test,two@example.test")).status, 400);
  const response = await send();
  assert.equal(response.status, 204);
  assert.equal(await response.text(), "");
  assert.equal(mail[0].auth, "Bearer " + fields.key);
  assert.equal(mail[0].payload.from, fields.sender);
  assert.match(mail[0].payload.text, /004200/);
  assert.equal(mail[0].id, "custos/" + "a".repeat(43));
  const replacement = { ...fields, key: "re_synthetic_second", version: "1" };
  assert.equal((await form(owner, replacement)).status, 303);
  assert.equal((await send()).status, 204);
  assert.equal(mail[1].auth, "Bearer " + replacement.key);
  const failed = await send();
  assert.equal(failed.status, 503);
  assert.equal(await failed.text(), "");
  assert.equal((await form(owner, { action: "disconnect", version: "2" })).status, 303);
  assert.equal((await client.fetch("https://private/ready")).status, 503);
  assert.equal((await send()).status, 503);
  assert.equal(mail.length, 3);
});
