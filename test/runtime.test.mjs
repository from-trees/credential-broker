import assert from "node:assert/strict";
import { mkdtemp, rm, readFile, writeFile } from "node:fs/promises";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { setTimeout as pause } from "node:timers/promises";
import { test } from "node:test";
import { runInNewContext } from "node:vm";
import { build } from "esbuild";
import { convertV4MiniflareOptions, Miniflare } from "miniflare";
import { withNativeCodexCache } from "../runtime/native-auth.mjs";
import { bindings, provider, signIn, flow, complete } from "./owner-fixture.mjs";

const { outputFiles: [worker] } = await build({
  stdin: {
    loader: "ts", resolveDir: process.cwd(), contents: `
      export { default, NativeCodexPool } from "./src/index";
      import { NativeCodexCredential } from "./src/native-codex";
      export class NativeFixture extends NativeCodexCredential {
        shortenTaskLeases() { this.shortTaskLeases = true; }
        leaseDuration(queued) { return queued && this.shortTaskLeases ? 2000 : super.leaseDuration(queued); }
        async prepareNativeRunner() { return !await this.ctx.storage.get("fixture-no-capacity"); }
        async simulatePlacementFailure(enabled) { await this.ctx.storage.put("fixture-no-capacity", enabled); }
        async loseNextValidationReply() { await this.ctx.storage.put("fixture-lose-post", true); }
        async deliveries() { return (await this.ctx.storage.get("fixture-posts")) ?? 0; }
        async nativeRunner(leaseId, init) {
          if (init?.method === "POST") {
            const arguments_ = JSON.parse(init.body);
            await this.ctx.storage.put("fixture-runner", { leaseId, ...arguments_ });
            await this.ctx.storage.put("fixture-posts", await this.deliveries() + 1);
            if (await this.ctx.storage.delete("fixture-lose-post")) throw new Error("transport_lost");
            return new Response(null, { status: 202 });
          }
          const operation = await this.ctx.storage.get("fixture-runner");
          if (!operation || operation.leaseId !== leaseId) return new Response(null, { status: 404 });
          if (operation.mode === "maintain" && await this.ctx.storage.get("fixture-refresh-rejected")) {
            return Response.json({ state: "failed", reason: "refresh_rejected" });
          }
          if (operation.mode === "maintain" && await this.ctx.storage.get("fixture-missing-result")) {
            return Response.json({ state: "failed" });
          }
          if (operation.mode === "maintain") return Response.json({
            state: "finished", ok: !await this.ctx.storage.get("fixture-maintenance-failed"),
            auth: operation.auth.replaceAll("-1", "-2"),
          });
          if (await this.ctx.storage.get("fixture-enrollment-failed")) {
            return Response.json({ state: "failed", reason: "connection_failed", output: "private native diagnostic" });
          }
          const complete = await this.ctx.storage.get("fixture-auth");
          return Response.json(complete ? { state: "finished", ok: true, auth: complete } : {
            state: "running", output: "Native device prompt. Continue only if you started this login in Codex.",
          });
        }
        async stopNativeRunner() { await this.ctx.storage.delete("fixture-runner"); }
        simulateMissingResult(enabled) { return this.ctx.storage.put("fixture-missing-result", enabled); }
        async failMaintenance(enabled) {
          await this.ctx.storage.put("fixture-maintenance-failed", enabled);
        }
        async failEnrollment(enabled) {
          await this.ctx.storage.put("fixture-enrollment-failed", enabled);
        }
        rejectRefresh() { return this.ctx.storage.put("fixture-refresh-rejected", true); }
        finishEnrollment(auth) { return this.ctx.storage.put("fixture-auth", auth); }
        async makeMaintenanceDue() {
          const record = await this.ctx.storage.get("native-codex");
          await this.ctx.storage.put("native-codex", { ...record, nextMaintenance: Date.now() - 1 });
          await this.ctx.storage.setAlarm(Date.now() + 20);
        }
        async pendingCredentialRequests() {
          const record = await this.ctx.storage.get("native-codex");
          return (record.waiters ?? []).map(({ id }) => id);
        }
        async expire() {
          const record = await this.ctx.storage.get("native-codex");
          await this.ctx.storage.put("native-codex", { ...record, lease: { ...record.lease, expiresAt: 0 } });
        }
      }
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

function start(dir, active = "first", outboundService, consoleEnabled = false, sessionLimit) {
  const keys = {
    first: Buffer.alloc(32, 7).toString("base64"),
    second: Buffer.alloc(32, 8).toString("base64"),
  };
  return new Miniflare(convertV4MiniflareOptions({
    modules: [{ type: "ESModule", path: "test-worker.mjs", contents: worker.text }],
    compatibilityDate: "2026-07-30",
    durableObjects: {
      CREDENTIALS: { className: "Fixture", useSQLite: true },
      NATIVE_CODEX: { className: "NativeFixture", useSQLite: true },
      NATIVE_CODEX_POOL: { className: "NativeCodexPool", useSQLite: true },
    },
    resourcePersistencePath: dir || undefined,
    outboundService,
    bindings: {
      ADMIN_HOST: "broker.example", ...bindings, ADMIN_ROLES: '{"owner":"owner"}',
      KEYRING: JSON.stringify({ active, keys }),
      ...(sessionLimit ? { NATIVE_CODEX_SESSION_LIMIT: String(sessionLimit) } : {}),
      ...(consoleEnabled ? { NATIVE_CODEX_CONSOLE: "enabled", NATIVE_CODEX_OWNER_SUBJECT: "owner" } : {}),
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

test("direct Custos sign-in verifies the transaction and the explicitly linked subject", async (t) => {
  const runtime = start(false, "first", provider);
  t.after(() => runtime.dispose());
  const status = cookie => runtime.dispatchFetch("https://broker.example/v1/admin/status", {headers:{Cookie:cookie}});
  const owner = await signIn(runtime, "owner");
  const accepted = await status(owner);
  assert.equal(accepted.status, 200);
  assert.deepEqual(await accepted.json(), { enrollment:"unavailable", account:null, artifacts:"disabled" });
  for (const changes of [{sub:"unknown"},{aud:"other"},{iss:"https://other.example"},{nonce:"wrong"},
    {email_verified:false},{email:""},{auth_time:1},{exp:1}]) {
    assert.equal((await complete(runtime, await flow(runtime,"owner",changes))).status,403);
  }
  const renamed = await complete(runtime, await flow(runtime, "owner", {email:"renamed@example.test"}));
  assert.equal(renamed.status,303);
  const renamedSession = renamed.headers.getSetCookie()
    .find(value => value.startsWith("__Host-credentials-session=")).split(";")[0];
  assert.deepEqual(await (await status(renamedSession)).json(), { enrollment:"unavailable", account:null, artifacts:"disabled" });
  const first = await flow(runtime,"owner"), second = await flow(runtime,"owner");
  assert.equal((await complete(runtime,{...first,cookie:second.cookie})).status,403);
  first.callback.searchParams.set("iss","https://other.example");
  assert.equal((await complete(runtime,first)).status,403);
  assert.equal((await status(owner.slice(0,-5))).status,403);
  assert.equal((await complete(runtime, await flow(runtime,"other"))).status,403);
});

test("sign-out stays on Credentials until the user explicitly starts a fresh Custos login", async (t) => {
  const runtime = start(false, "first", provider);
  t.after(() => runtime.dispose());
  const host = "https://broker.example";
  const owner = await signIn(runtime, "owner");
  const get = (path, cookie = "") => runtime.dispatchFetch(host + path, {
    redirect: "manual", headers: { Cookie: cookie },
  });
  const logout = origin => runtime.dispatchFetch(host + "/auth/logout", {
    method: "POST", redirect: "manual", headers: { Cookie: owner, Origin: origin },
  });
  const page = await get("/", owner);
  assert.match(await page.text(), /<form action="\/auth\/logout" method="post"><button>Sign out/);
  assert.match(page.headers.get("Content-Security-Policy"), /form-action 'self'(?:;|$)/);
  const denied = await logout("https://other.example");
  assert.equal(denied.status, 403);
  assert.equal(denied.headers.has("Set-Cookie"), false);

  const ended = await logout(host);
  assert.equal(ended.status, 303);
  assert.equal(ended.headers.get("Location"), "/signed-out");
  const cookies = ended.headers.getSetCookie();
  for (const name of ["__Host-credentials-login", "__Host-credentials-session"]) {
    assert.ok(cookies.some(c => c.startsWith(name + "=;") && c.endsWith("Max-Age=0")));
  }
  const marker = cookies.find(c => c.startsWith("__Host-credentials-signed-out=1;")).split(";")[0];
  for (const path of ["/signed-out", "/"]) {
    const result = await get(path, marker);
    assert.equal(result.status, 200, path);
    assert.equal(result.headers.get("Cache-Control"), "no-store");
    assert.equal(result.headers.has("Location"), false);
    assert.equal(result.headers.has("Set-Cookie"), false);
    const html = await result.text();
    assert.match(html, /signed out of Credentials/);
    assert.doesNotMatch(html, /Connected accounts|<button>Sign out/);
    const href = html.match(/<a href="([^"]+)">Sign in to Credentials/)[1].replaceAll("&amp;", "&");
    const next = await get(href, marker);
    assert.equal(next.status, 303);
    const authorize = new URL(next.headers.get("Location"));
    assert.equal(authorize.origin + authorize.pathname, "https://signin.from-trees.com/authorize");
    assert.equal(authorize.searchParams.get("prompt"), "login");
  }
  assert.equal((await get("/v1/admin/status", marker)).status, 403);
  assert.equal((await get("/signed-out")).status, 200);
  const firstVisit = await get("/");
  assert.equal(new URL(firstVisit.headers.get("Location")).searchParams.has("prompt"), false);
  const finished = await complete(runtime, await flow(runtime, "owner"));
  assert.ok(finished.headers.getSetCookie().some(c => c.startsWith("__Host-credentials-signed-out=;") && c.endsWith("Max-Age=0")));
});

function nativeAuth(version, subject = "synthetic-user") {
  const data = Buffer.from(JSON.stringify({ sub: subject })).toString("base64url");
  return JSON.stringify({ auth_mode: "chatgpt", OPENAI_API_KEY: null, tokens: {
    account_id: "synthetic-workspace", access_token: "synthetic-access-" + version,
    refresh_token: "synthetic-refresh-" + version, id_token: "e30." + data + ".eA",
  } });
}

async function untilStatus(account, matches) {
  const deadline = Date.now() + 10_000;
  while (Date.now() < deadline) {
    const status = await account.status();
    if (matches(status)) return status;
    await pause(40);
  }
  assert.fail("Timed out waiting for native credential status");
}

test("expired task leases verify the latest checkpoint and withhold it through inconclusive checks", async (t) => {
  const runtime = start(false, "first", undefined, true, 1);
  t.after(() => runtime.dispose());
  const slotName = JSON.stringify(["https://team.cloudflareaccess.com", "owner"]);
  const account = (await runtime.getDurableObjectNamespace("NATIVE_CODEX")).getByName(slotName);
  const pool = (await runtime.getDurableObjectNamespace("NATIVE_CODEX_POOL")).getByName(slotName);
  const enrollment = await account.checkout("enroll");
  await account.checkin(enrollment.leaseId, nativeAuth(1));
  await account.shortenTaskLeases();
  const requestId = crypto.randomUUID();
  const lease = await pool.waitForCredential(requestId);
  const checkpoint = nativeAuth(3);
  assert.equal(await pool.checkpoint(requestId, 1, lease.leaseId, 1, checkpoint), true);
  await account.simulatePlacementFailure(true);
  const pending = await untilStatus(account, state => state.health === "verifying" && state.nextMaintenance > Date.now());
  assert.equal(pending.pendingVerification.requestId, requestId);
  assert.equal(await pool.returnStatus(requestId, 1, lease.leaseId), "unknown");
  assert.equal(await pool.checkin(requestId, 1, lease.leaseId, lease.auth, 2), false);
  assert.equal(await pool.checkpoint(requestId, 1, lease.leaseId, 2, lease.auth), false);
  assert.equal((await account.checkout("run")).kind, "busy");
  assert.equal(await pool.latestAvailableCredentialAt(), null);
  assert.equal((await pool.waitForCredential(crypto.randomUUID(), 0)).kind, "busy");

  await account.simulatePlacementFailure(false);
  await account.simulateMissingResult(true);
  await account.makeMaintenanceDue();
  await untilStatus(account, state => state.health === "verifying" && state.lastProbe?.outcome === "validation_failed");
  const missingResultAt = (await account.status()).lastProbe.at;
  await account.simulateMissingResult(false);
  await account.failMaintenance(true);
  await account.makeMaintenanceDue();
  await untilStatus(account, state => state.health === "verifying" && state.lastProbe?.at > missingResultAt);
  assert.equal((await account.checkout("run")).kind, "busy");
  await account.failMaintenance(false);
  await account.makeMaintenanceDue();
  const recovered = await untilStatus(account, state => state.health === "connected");
  assert.equal(recovered.lastProbe.outcome, "verified");
  assert.equal(recovered.lastResolvedLoss.requestId, requestId);
  assert.ok(await pool.latestAvailableCredentialAt() > 0);
  const nextId = crypto.randomUUID();
  const next = await pool.waitForCredential(nextId, 0);
  assert.equal(next.kind, "granted");
  assert.equal(next.auth, checkpoint);
  assert.equal(await pool.returnStatus(requestId, 1, lease.leaseId), "unknown");

  await account.rejectRefresh();
  const rejected = await untilStatus(account, state => state.health === "reauthorize");
  assert.equal(rejected.sessionLoss.reason, "refresh_rejected");
  assert.equal(rejected.pendingVerification, undefined);
  assert.equal(rejected.sessionLoss.requestId, nextId);
  assert.equal((await account.checkout("run")).kind, "reauthorize");
  const renewed = await account.checkout("enroll");
  assert.equal(await account.checkin(renewed.leaseId, nativeAuth(4)), true);
  assert.equal((await account.status()).lastResolvedLoss.reason, "refresh_rejected");
  assert.equal(await account.checkin(next.leaseId, next.auth), false);
});

test("a validation lease timeout preserves the enrollment for an independent retry", async (t) => {
  const runtime = start(false, "first", undefined, true);
  t.after(() => runtime.dispose());
  const account = (await runtime.getDurableObjectNamespace("NATIVE_CODEX")).getByName("validator-timeout");
  const enrollment = await account.checkout("enroll");
  await account.checkin(enrollment.leaseId, nativeAuth(1));
  const requestId = crypto.randomUUID();
  await account.loseNextValidationReply();
  const waiting = account.waitForCredential(requestId);
  await untilStatus(account, state => state.operation === "validation");
  await account.expire();
  assert.equal((await waiting).kind, "validation_failed");
  const pending = await account.status();
  assert.equal(pending.health, "verifying");
  assert.equal(pending.pendingVerification.reason, "validation_lease_expired");
  assert.equal(pending.pendingVerification.requestId, requestId);
  assert.equal((await account.checkout("run")).kind, "busy");
  await account.makeMaintenanceDue();
  const restored = await untilStatus(account, state => state.health === "connected");
  assert.equal(restored.lastProbe.outcome, "verified");
  assert.equal((await account.checkout("run")).auth, nativeAuth(2));
});

test("native refresh survives a Worker restart and can be checked in only by the lease holder", async () => {
  const dir = await mkdtemp(join(tmpdir(), "broker-native-state-"));
  let runtime = start(dir);
  try {
    async function native() {
      return (await runtime.getDurableObjectNamespace("NATIVE_CODEX")).getByName("trusted-native-runner");
    }
    let account = await native();
    assert.equal((await account.checkout("run")).kind, "reauthorize");
    assert.equal((await withNativeCodexCache(account, "enroll", async () => 1)).kind, "login_failed");
    const enrolled = await withNativeCodexCache(account, "enroll", async ({ home, env }) => {
      assert.equal(env.OPENAI_API_KEY, undefined);
      await writeFile(join(home, "auth.json"), nativeAuth(1), { mode: 0o600 });
      return 0;
    });
    assert.equal(enrolled.kind, "saved");
    const checkouts = await Promise.all(Array.from({ length: 6 }, () => account.checkout("run")));
    const active = checkouts.filter((item) => item.kind === "granted");
    assert.equal(active.length, 1);
    const lease = active[0];
    assert.equal(await account.checkin("unrelated-lease", nativeAuth(2)), false);
    await assert.rejects(account.checkin(lease.leaseId, nativeAuth(2, "other-user")), /native_account_changed/);
    await assert.rejects(account.checkin(lease.leaseId, '{"auth_mode":"apikey"}'), /invalid_native_cache/);
    assert.equal(await account.checkin(lease.leaseId, nativeAuth(2)), true);
    assert.equal(await account.checkin(lease.leaseId, nativeAuth(2)), true);
    assert.equal(await account.checkin(lease.leaseId, nativeAuth(3)), false);
    await runtime.dispose();
    runtime = start(dir, "second");
    account = await native();
    const completed = await withNativeCodexCache(account, "run", async ({ home }) => {
      const file = join(home, "auth.json");
      assert.equal(await readFile(file, "utf8"), nativeAuth(2));
      await writeFile(file, nativeAuth(3));
      return { status: "task_failed" };
    });
    assert.equal(completed.kind, "saved");
    assert.equal(completed.result.status, "task_failed");
    assert.equal((await account.status()).version, 3);
    assert.equal((await account.checkout("run")).auth, nativeAuth(3));
    await account.expire();
    const expired = await account.status();
    assert.equal(expired.health, "verifying");
    assert.equal(expired.pendingVerification.reason, "runner_lease_expired");
    assert.equal((await account.checkout("run")).kind, "busy");
    await runtime.dispose();
    runtime = start(dir, "second", undefined, true);
    account = await native();
    const restored = await untilStatus(account, state => state.health === "connected");
    assert.equal(restored.lastProbe.outcome, "verified");
    assert.equal(restored.lastResolvedLoss.reason, "runner_lease_expired");
    assert.equal(restored.pendingVerification, undefined);
    assert.equal((await account.checkout("run")).auth, nativeAuth(3));
  } finally {
    await runtime.dispose();
    await rm(dir, { recursive: true, force: true });
  }
});

test("validator placement failures retain the saved login and an accepted launch can be polled after a lost reply", async (t) => {
  const runtime = start(false, "first", undefined, true);
  t.after(() => runtime.dispose());
  const account = (await runtime.getDurableObjectNamespace("NATIVE_CODEX")).getByName("placement");
  const enrollment = await account.checkout("enroll");
  assert.equal(await account.checkin(enrollment.leaseId, nativeAuth(1)), true);
  await account.simulatePlacementFailure(true);
  assert.equal((await account.waitForCredential(crypto.randomUUID())).kind, "validation_failed");
  assert.deepEqual(await account.pendingCredentialRequests(), []);
  await account.makeMaintenanceDue();
  const deadline = Date.now() + 5000;
  let waiting = await account.status();
  while (waiting.nextMaintenance <= Date.now() && Date.now() < deadline) {
    await pause(30);
    waiting = await account.status();
  }
  assert.equal(waiting.health, "connected");
  assert.equal(waiting.version, 1);
  assert.equal(waiting.sessionLoss, undefined);
  assert.ok(waiting.nextMaintenance > Date.now());
  assert.equal(await account.deliveries(), 0);

  await account.simulatePlacementFailure(false);
  await account.loseNextValidationReply();
  const grant = await account.waitForCredential(crypto.randomUUID());
  assert.equal(grant.kind, "granted");
  assert.equal(grant.auth, nativeAuth(2));
  assert.equal(await account.deliveries(), 1);
  assert.equal(await account.checkin(grant.leaseId, grant.auth), true);
});

test("concurrent credential requests wait in FIFO order for validated broker checkouts", async (t) => {
  const runtime = start(false, "first", undefined, true);
  t.after(() => runtime.dispose());
  const account = (await runtime.getDurableObjectNamespace("NATIVE_CODEX")).getByName("queued-native");
  assert.equal(await account.startConsole(), "started");
  await account.finishEnrollment(nativeAuth(1));
  assert.equal((await account.consoleStatus()).state, "connected");

  const firstId = crypto.randomUUID();
  const secondId = crypto.randomUUID();
  const thirdId = crypto.randomUUID();
  const first = await account.waitForCredential(firstId);
  assert.equal(first.kind, "granted");
  assert.equal(first.auth, nativeAuth(2));
  assert.equal((await account.status()).lastMaintenance, undefined);
  const replay = await account.waitForCredential(firstId);
  assert.equal(replay.leaseId, first.leaseId);

  const grants = [];
  const next = async (id) => {
    const lease = await account.waitForCredential(id);
    grants.push(id);
    return lease;
  };
  const second = next(secondId);
  const deadline = Date.now() + 5000;
  while (!(await account.pendingCredentialRequests()).length && Date.now() < deadline) await pause(15);
  const third = next(thirdId);
  while ((await account.pendingCredentialRequests()).length < 2 && Date.now() < deadline) await pause(15);
  assert.deepEqual(Array.from(await account.pendingCredentialRequests()), [secondId, thirdId]);
  assert.deepEqual(grants, []);
  assert.equal(await account.checkin(first.leaseId, first.auth), true);

  const secondLease = await second;
  assert.equal(secondLease.kind, "granted");
  assert.deepEqual(grants, [secondId]);
  assert.equal(await account.checkin(secondLease.leaseId, secondLease.auth), true);

  const thirdLease = await third;
  assert.equal(thirdLease.kind, "granted");
  assert.deepEqual(grants, [secondId, thirdId]);
  assert.equal(await account.checkin(thirdLease.leaseId, thirdLease.auth), true);
});

test("a configurable pool grants independent sessions concurrently and assigns the next available slot", async (t) => {
  const runtime = start(false, "first", undefined, true, 2);
  t.after(() => runtime.dispose());
  const issuer = "https://team.cloudflareaccess.com";
  const owner = [issuer, "owner"];
  const slots = await runtime.getDurableObjectNamespace("NATIVE_CODEX");
  for (const slot of [1, 2, 3]) {
    const credential = slots.getByName(JSON.stringify(slot === 1 ? owner : [...owner, slot]));
    assert.equal(await credential.startConsole(), "started");
    await credential.finishEnrollment(nativeAuth(slot * 2 + 1));
    assert.equal((await credential.consoleStatus()).state, "connected");
  }
  const namespace = await runtime.getDurableObjectNamespace("NATIVE_CODEX_POOL");
  const pool = namespace.getByName(JSON.stringify(owner));
  const [firstId, secondId, queuedId] = Array.from({ length: 3 }, () => crypto.randomUUID());
  assert.ok(await pool.latestAvailableCredentialAt() > 0);
  const [first, second] = await Promise.all([pool.waitForCredential(firstId), pool.waitForCredential(secondId)]);
  assert.equal(await pool.latestAvailableCredentialAt(), null);
  assert.equal(first.kind, "granted");
  assert.equal(second.kind, "granted");
  assert.deepEqual([first.slot, second.slot].sort(), [1, 2]);
  assert.notEqual(first.auth, second.auth);
  assert.equal(await pool.checkin(firstId, second.slot, first.leaseId, first.auth), false);
  const rotated = first.auth.replace(/synthetic-refresh-[0-9]+/, "synthetic-refresh-99");
  assert.equal(await pool.checkpoint(firstId, second.slot, first.leaseId, 1, rotated), false);
  assert.equal(await pool.checkpoint(firstId, first.slot, first.leaseId, 1, rotated), true);
  assert.equal(await pool.checkpoint(firstId, first.slot, first.leaseId, 1, rotated), true);
  assert.equal(await pool.checkpoint(firstId, first.slot, first.leaseId, 2, first.auth), false);
  assert.equal(await pool.checkin(firstId, first.slot, first.leaseId, first.auth, 1), false);
  const stillLeased = slots.getByName(JSON.stringify(first.slot === 1 ? owner : [...owner, first.slot]));
  assert.equal((await stillLeased.status()).health, "leased");
  const boundedId = crypto.randomUUID();
  assert.equal((await pool.waitForCredential(boundedId, 50)).kind, "busy");
  assert.equal(await pool.returnStatus(firstId, first.slot, first.leaseId), "active");
  assert.equal((await pool.waitForCredential(firstId, 0)).leaseId, first.leaseId);
  await assert.rejects(pool.waitForCredential(boundedId, -1));
  let thirdLease;
  const queued = (async () => { thirdLease = await pool.waitForCredential(queuedId); })();
  await pause(650);
  assert.equal(thirdLease, undefined);
  assert.equal(await pool.checkin(secondId, second.slot, second.leaseId, second.auth), true);
  await queued;
  assert.equal(thirdLease.kind, "granted");
  assert.equal(thirdLease.slot, second.slot);
  assert.equal(thirdLease.auth, second.auth);
  assert.equal(await pool.checkin(queuedId, thirdLease.slot, thirdLease.leaseId, thirdLease.auth), true);
  assert.equal(await pool.checkin(firstId, first.slot, first.leaseId, rotated, 1), true);
  assert.ok(await pool.latestAvailableCredentialAt() > 0);

  const primary = slots.getByName(JSON.stringify(owner));
  await primary.failMaintenance(true);
  const fallbackId = crypto.randomUUID();
  const fallback = await pool.waitForCredential(fallbackId);
  assert.equal(fallback.kind, "granted");
  assert.equal(fallback.slot, 2);
  assert.equal((await primary.status()).lastProbe.outcome, "validation_failed");
  const secondary = slots.getByName(JSON.stringify([...owner, 2]));
  assert.equal((await secondary.status()).lastProbe.outcome, "verified");
  assert.equal(await pool.checkin(fallbackId, fallback.slot, fallback.leaseId, fallback.auth), true);
  await primary.rejectRefresh();
  await secondary.rejectRefresh();
  const rejectedRequest = crypto.randomUUID();
  assert.equal((await pool.waitForCredential(rejectedRequest)).kind, "reauthorize");
  for (const credential of [primary, secondary]) {
    const status = await credential.status();
    assert.equal(status.health, "reauthorize");
    assert.equal(status.lastProbe.outcome, "reauthorize");
    assert.deepEqual(status.sessionLoss, { reason: "refresh_rejected", at: status.lastProbe.at, requestId: rejectedRequest });
    assert.ok(Number.isFinite(status.lastProbe.at));
    assert.ok(!JSON.stringify(status).includes("synthetic-refresh"));
  }
});

test("a queued request automatically reclaims a slot after the pool loses the check-in acknowledgement", { timeout: 20000 }, async (t) => {
  const runtime = start(false, "first", undefined, true, 1);
  t.after(() => runtime.dispose());
  const owner = JSON.stringify(["https://team.cloudflareaccess.com", "owner"]);
  const credential = (await runtime.getDurableObjectNamespace("NATIVE_CODEX")).getByName(owner);
  const pool = (await runtime.getDurableObjectNamespace("NATIVE_CODEX_POOL")).getByName(owner);
  assert.equal(await credential.startConsole(), "started");
  await credential.finishEnrollment(nativeAuth(1));
  assert.equal((await credential.consoleStatus()).state, "connected");

  const firstId = crypto.randomUUID();
  const nextId = crypto.randomUUID();
  const first = await pool.waitForCredential(firstId);
  assert.equal(first.kind, "granted");
  assert.equal(await pool.returnStatus(firstId, first.slot, first.leaseId), "active");
  let nextGrant;
  const queued = pool.waitForCredential(nextId).then(grant => { nextGrant = grant; });
  await pause(650);
  assert.equal(nextGrant, undefined);

  const rotated = first.auth.replace("synthetic-refresh-2", "synthetic-refresh-99");
  assert.equal(await pool.checkpoint(firstId, first.slot, first.leaseId, 1, rotated), true);
  assert.equal(await pool.checkin(firstId, first.slot, first.leaseId, first.auth, 0), false);
  // The slot commits, but the call is interrupted before the pool can forget it.
  assert.equal(await credential.checkin(first.leaseId, rotated, 1, firstId), true);
  await queued;
  assert.equal(nextGrant.kind, "granted");
  assert.equal(nextGrant.slot, first.slot);
  assert.match(nextGrant.auth, /synthetic-refresh-99/);
  assert.notEqual(nextGrant.leaseId, first.leaseId);

  // Validation for the new holder has already written its own credential receipt.
  assert.equal(await pool.returnStatus(firstId, first.slot, first.leaseId), "returned");
  assert.equal(await pool.returnStatus(nextId, first.slot, first.leaseId), "unknown");
  assert.equal(await pool.checkin(firstId, first.slot, first.leaseId, rotated, 1), true);
  assert.equal(await pool.returnStatus(nextId, nextGrant.slot, nextGrant.leaseId), "active");
  assert.equal(await pool.checkin(nextId, nextGrant.slot, nextGrant.leaseId, nextGrant.auth), true);
});

test("the owner can start the native console and alarms save enrollment and maintain its session", async (t) => {
  const runtime = start(false, "first", provider, true);
  t.after(() => runtime.dispose());
  const issuer = bindings.CREDENTIAL_NAMESPACE;
  const ownerSession = await signIn(runtime,"owner");
  const admin = "https://broker.example";
  const consoleUrl = admin + "/v1/admin/native-console";
  const headers = { Cookie: ownerSession, Origin: admin };
  assert.equal((await runtime.dispatchFetch(consoleUrl, { method: "POST" })).status, 403);
  const accounts = await runtime.dispatchFetch(admin + "/", { headers });
  assert.equal(accounts.status, 200);
  assert.match(await accounts.text(), /<form method="post" action="\/v1\/admin\/native-console">/);
  assert.equal(accounts.headers.get("Referrer-Policy"), "same-origin");
  const pageWithSessions = await runtime.dispatchFetch(admin + "/", { headers });
  const sessionsHtml = await pageWithSessions.text();
  assert.match(sessionsHtml, /All configured sessions need sign-in/);
  assert.match(sessionsHtml, /native-console\?slot=3/);
  assert.doesNotMatch(sessionsHtml, /native-console\?slot=4/);
  assert.equal((await runtime.dispatchFetch(consoleUrl + "?slot=4", { headers })).status, 404);
  for (const origin of [undefined, "null", "https://other.example"]) {
    const requestHeaders = new Headers(headers);
    if (origin === undefined) requestHeaders.delete("Origin");
    else requestHeaders.set("Origin", origin);
    assert.equal((await runtime.dispatchFetch(consoleUrl, {
      method: "POST", headers: requestHeaders,
    })).status, 403);
  }
  const page = await runtime.dispatchFetch(consoleUrl, { method: "POST", headers });
  assert.equal(page.status, 200);
  assert.equal(page.headers.get("Referrer-Policy"), "same-origin");
  assert.match(page.headers.get("Content-Security-Policy"), /script-src 'nonce-/);
  assert.equal(page.headers.get("Cache-Control"), "no-store");
  const html = await page.text();
  assert.match(html, /href="https:\/\/auth\.openai\.com\/codex\/device" target="_blank" rel="noopener noreferrer"/);
  const script = html.match(/<script nonce="[^"]+">([\s\S]+)<\/script>/)[1];
  const prompt = [
    "   https://auth.openai.com/codex/device",
    "",
    "2. Enter this one-time code (expires in 15 minutes)",
    "   TEST-SYNTH",
    "",
    "Continue only if you started this login in Codex. If a website or another person gave you this code, cancel.",
  ].join("\n");
  let snapshot = { state: "running", output: prompt.replace("auth.openai.com", "example.com") };
  let nextPoll;
  let copyCode;
  const clipboard = [];
  const elements = {
    "native-output": {},
    "console-status": {},
    "device-actions": {},
    "copy-status": {},
    "copy-code": { addEventListener: (_, listener) => { copyCode = listener; } },
  };
  await runInNewContext(script, {
    document: { getElementById: (id) => elements[id] },
    fetch: async () => Response.json(snapshot),
    window: { setTimeout: (poll) => { nextPoll = poll; } },
    navigator: { clipboard: { writeText: async (value) => { clipboard.push(value); } } },
  });
  assert.equal(elements["device-actions"].hidden, true);
  await copyCode();
  assert.deepEqual(clipboard, []);
  snapshot = { state: "running", output: prompt };
  await nextPoll();
  assert.equal(elements["device-actions"].hidden, false);
  assert.equal(elements["native-output"].textContent, prompt);
  assert.deepEqual(clipboard, []);
  await copyCode();
  assert.deepEqual(clipboard, ["TEST-SYNTH"]);
  assert.equal(elements["copy-status"].textContent, "Code copied.");
  snapshot = { state: "connected" };
  await nextPoll();
  await copyCode();
  assert.equal(elements["device-actions"].hidden, true);
  assert.equal(elements["native-output"].textContent, "");
  assert.deepEqual(clipboard, ["TEST-SYNTH"]);
  const console = await runtime.dispatchFetch(consoleUrl, { headers });
  assert.equal(console.status, 200);
  assert.match((await console.json()).output, /Continue only if you started this login in Codex/);
  const native = (await runtime.getDurableObjectNamespace("NATIVE_CODEX")).getByName(JSON.stringify([issuer, "owner"]));
  await native.failEnrollment(true);
  for (let poll = 0; poll < 2; poll++) {
    const response = await runtime.dispatchFetch(consoleUrl, { headers });
    assert.deepEqual(await response.json(), { state: "failed", reason: "connection_failed" });
  }
  await native.failEnrollment(false);
  assert.equal((await runtime.dispatchFetch(consoleUrl, { method: "POST", headers })).status, 200);
  const retry = await runtime.dispatchFetch(consoleUrl, { headers });
  assert.equal((await retry.json()).state, "running");
  await native.finishEnrollment('{"auth_mode":"apikey"}');
  for (let poll = 0; poll < 2; poll++) {
    const response = await runtime.dispatchFetch(consoleUrl, { headers });
    assert.deepEqual(await response.json(), { state: "failed", reason: "cache_rejected" });
  }
  assert.equal((await native.status()).health, "unconnected");
  assert.equal((await runtime.dispatchFetch(consoleUrl, { method: "POST", headers })).status, 200);
  await native.finishEnrollment(nativeAuth(1));
  const deadline = Date.now() + 7000;
  while ((await native.status()).health !== "connected" && Date.now() < deadline) await pause(35);
  assert.equal((await native.status()).version, 1);
  await native.makeMaintenanceDue();
  while ((await native.status()).version < 2 && Date.now() < deadline) await pause(35);
  const maintained = await native.status();
  assert.equal(maintained.version, 2);
  assert.equal(maintained.lastMaintenance.ok, true);
  assert.ok(maintained.nextMaintenance > Date.now());
  const status = await runtime.dispatchFetch(admin + "/v1/admin/status", { headers });
  assert.doesNotMatch(await status.text(), /synthetic-refresh|synthetic-access|Native device prompt/);
  assert.equal((await native.checkout("run")).kind, "granted");
  await native.expire();
  const expiredPage = await runtime.dispatchFetch(admin + "/", { headers });
  const expiredHtml = await expiredPage.text();
  assert.match(expiredHtml, /runner's lease expired before the broker confirmed the credential return/);
  assert.doesNotMatch(expiredHtml, /provider rejected the refresh credential|synthetic-refresh|synthetic-access/);
  assert.match(expiredHtml, /verifying the saved authorization/);
  assert.doesNotMatch(expiredHtml, /Sign in again to use this session|All configured sessions need sign-in/);
  await untilStatus(native, state => state.health === "connected");
  const restoredHtml = await (await runtime.dispatchFetch(admin + "/", { headers })).text();
  assert.match(restoredHtml, /Previous session incident/);
  assert.match(restoredHtml, /runner's lease expired before the broker confirmed the credential return/);
  assert.doesNotMatch(restoredHtml, /synthetic-refresh|synthetic-access/);
});

test("maintenance classifies only explicit refresh rejection codes as requiring sign-in", async () => {
  const { refreshRejected } = await import("../runtime/native-console/health.mjs");
  for (const code of ["refresh_token_expired", "refresh_token_revoked", "refresh_token_reused"]) {
    assert.equal(refreshRejected(JSON.stringify({ error: { code } })), true);
  }
  for (const diagnostic of ["401 unauthorized", "access token expired", "refresh_token_expired_test", "429", "connection reset", ""]) {
    assert.equal(refreshRejected(diagnostic), false);
  }
});
