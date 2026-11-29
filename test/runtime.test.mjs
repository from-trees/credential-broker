import assert from "node:assert/strict";
import { mkdtemp, rm } from "node:fs/promises";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { setTimeout as pause } from "node:timers/promises";
import { test } from "node:test";
import { build } from "esbuild";
import { convertV4MiniflareOptions, Miniflare } from "miniflare";
import { exportJWK, generateKeyPair, SignJWT } from "jose";

const { outputFiles: [worker] } = await build({
  stdin: {
    loader: "ts", resolveDir: process.cwd(), contents: `
      export { default } from "./src/index";
      import { Credential } from "./src/credential";
      export class Fixture extends Credential {
        provider(id) {
          return {
            renew: async (tokens) => {
              await this.ctx.storage.put("fixtureCalls", (await this.calls()) + 1);
              await new Promise(resolve => setTimeout(resolve, 15));
              if (id === "retry") return { kind: "retry" };
              if (id === "terminal") return { kind: "reauthorize" };
              return { kind: "renewed", tokens: {
                accessToken: "next-access", refreshToken: "next-refresh",
                expiresAt: Date.now() + 3600000, refreshAfter: Date.now() + 1800000,
              } };
            },
            revoke: async () => id !== "unconfirmed",
          }
        }
        seed(id, expiresIn, refreshIn) {
          return this.storeEnrollment(id, "Synthetic account", ["allowed-app"], {
            accessToken: "initial-access", refreshToken: "initial-refresh",
            expiresAt: Date.now() + expiresIn, refreshAfter: Date.now() + refreshIn,
          });
        }
        async interrupted() {
          const record = await this.ctx.storage.get("credential");
          await this.ctx.storage.put("credential", { ...record, pending: "renew" });
        }
        inspect() { return this.ctx.storage.get("credential"); }
        async makeDue() {
          const record = await this.ctx.storage.get("credential");
          await this.ctx.storage.put("credential", { ...record, nextAt: Date.now() - 1 });
        }
        async calls() { return (await this.ctx.storage.get("fixtureCalls")) ?? 0; }
      }
    `,
  },
  bundle: true, format: "esm", external: ["cloudflare:workers"], write: false,
});

function start(dir, active = "first", outboundService) {
  const keys = {
    first: Buffer.alloc(32, 7).toString("base64"),
    second: Buffer.alloc(32, 8).toString("base64"),
  };
  return new Miniflare(convertV4MiniflareOptions({
    modules: [{ type: "ESModule", path: "test-worker.mjs", contents: worker.text }],
    compatibilityDate: "2026-07-30",
    durableObjects: { CREDENTIALS: { className: "Fixture", useSQLite: true } },
    resourcePersistencePath: dir || undefined,
    outboundService,
    bindings: {
      ADMIN_HOST: "broker.example", ACCESS_ISSUER: "https://team.cloudflareaccess.com",
      ACCESS_AUDIENCE: "test-audience", ADMIN_ROLES: '{"owner":"owner"}',
      KEYRING: JSON.stringify({ active, keys }),
    },
  }));
}

test("public requests cannot use forged identity, mutation, or token routes", async (t) => {
  const runtime = start(false);
  t.after(() => runtime.dispose());
  const base = "https://broker.example";
  const reject = await runtime.dispatchFetch(base + "/v1/admin/status", {
    headers: { "Cf-Access-Authenticated-User-Email": "owner@example.com", "Cf-Access-Jwt-Assertion": "forged" },
  });
  assert.equal(reject.status, 403);
  assert.equal(reject.headers.get("Cache-Control"), "no-store");
  assert.equal((await runtime.dispatchFetch(base + "/", { method: "POST" })).status, 405);
  assert.equal((await runtime.dispatchFetch(base + "/v1/token")).status, 404);
  assert.equal((await runtime.dispatchFetch("https://wrong.example/")).status, 404);
});

test("concurrent requests share one refresh after restart and re-encrypt with the active key", async () => {
  const dir = await mkdtemp(join(tmpdir(), "broker-runtime-"));
  let runtime = start(dir);
  try {
    const select = async () => (await runtime.getDurableObjectNamespace("CREDENTIALS")).getByName("account");
    let object = await select();
    await object.seed("success", 60_000, 30_000);
    assert.equal((await object.access("wrong-app")).kind, "denied");
    assert.equal((await object.inspect()).encrypted.keyId, "first");
    assert.doesNotMatch(JSON.stringify(await object.inspect()), /initial-(access|refresh)/);
    await runtime.dispose();
    runtime = start(dir, "second");
    object = await select();
    assert.equal((await object.status()).version, 1);
    await object.makeDue();
    const results = await Promise.all(Array.from({ length: 12 }, () => object.access("allowed-app")));
    assert.equal(await object.calls(), 1);
    for (const result of results) {
      assert.equal(result.kind, "granted");
      assert.equal(result.version, 2);
      assert.equal(result.accessToken, "next-access");
      assert.equal("refreshToken" in result, false);
    }
    assert.equal((await object.inspect()).encrypted.keyId, "second");
    assert.equal((await object.status()).health, "connected");
  } finally {
    await runtime.dispose();
    await rm(dir, { recursive: true, force: true });
  }
});

test("an inactive credential renews on its alarm without an application requesting a token", async (t) => {
  const runtime = start(false);
  t.after(() => runtime.dispose());
  const object = (await runtime.getDurableObjectNamespace("CREDENTIALS")).getByName("alarm-only");
  await object.seed("success", 60_000, 150);
  const stop = Date.now() + 5000;
  while (await object.calls() === 0 && Date.now() < stop) await pause(25);
  assert.equal((await object.status()).version, 2);
  assert.equal(await object.calls(), 1);
});

test("outage backoff, expiry, revocation, and interrupted rotation fail closed", async (t) => {
  const runtime = start(false);
  t.after(() => runtime.dispose());
  const ns = await runtime.getDurableObjectNamespace("CREDENTIALS");
  const retry = ns.getByName("retry");
  await retry.seed("retry", -5, -5);
  assert.equal((await retry.access("allowed-app")).kind, "unavailable");
  const status = await retry.status();
  assert.equal(status.health, "retrying");
  assert.ok(status.nextAt - Date.now() > 55_000);
  await retry.access("allowed-app");
  assert.equal(await retry.calls(), 1);
  const revoked = ns.getByName("terminal");
  await revoked.seed("terminal", -5, -5);
  assert.equal((await revoked.access("allowed-app")).kind, "unavailable");
  assert.equal((await revoked.status()).health, "reauthorize");
  const interrupted = ns.getByName("interrupted");
  await interrupted.seed("success", 60_000, 30_000);
  await interrupted.interrupted();
  assert.equal((await interrupted.status()).health, "reauthorize");
  assert.equal((await interrupted.inspect()).encrypted, undefined);
  assert.equal(await interrupted.calls(), 0);
  const disconnected = ns.getByName("disconnected");
  await disconnected.seed("unconfirmed", 60_000, 30_000);
  await disconnected.disconnect();
  assert.equal((await disconnected.status()).events.at(-1).event, "revocation_unconfirmed");
  assert.equal((await disconnected.access("allowed-app")).kind, "denied");
});

test("signed Access credentials require the intended audience and an enrolled subject", async (t) => {
  const issuer = "https://team.cloudflareaccess.com";
  const { publicKey, privateKey } = await generateKeyPair("RS256");
  const jwk = { ...await exportJWK(publicKey), kid: "synthetic-signing-key" };
  const runtime = start(false, "first", async (request) => {
    assert.equal(request.url, issuer + "/cdn-cgi/access/certs");
    return Response.json({ keys: [jwk] });
  });
  t.after(() => runtime.dispose());
  async function status(subject, audience) {
    const assertion = await new SignJWT({ email: "owner@example.com" })
      .setProtectedHeader({ alg: "RS256", kid: jwk.kid })
      .setIssuer(issuer).setAudience(audience).setSubject(subject)
      .setIssuedAt().setExpirationTime("5m").sign(privateKey);
    return runtime.dispatchFetch("https://broker.example/v1/admin/status", {
      headers: { "Cf-Access-Jwt-Assertion": assertion },
    });
  }
  const accepted = await status("owner", "test-audience");
  assert.equal(accepted.status, 200);
  assert.deepEqual(await accepted.json(), { enrollment: "unavailable", account: null });
  assert.equal((await status("employee", "test-audience")).status, 403);
  assert.equal((await status("owner", "different-audience")).status, 403);
});
