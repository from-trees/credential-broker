import test from "node:test";
import assert from "node:assert/strict";
import { randomBytes, randomUUID } from "node:crypto";
import { build } from "esbuild";
import { Miniflare, convertV4MiniflareOptions } from "miniflare";
import { generateKeyPair, exportJWK, SignJWT } from "jose";
import {
  broker,
  bindings,
  custos,
  provider,
  signIn,
} from "./owner-fixture.mjs";
import { acceptLease } from "../src/lease.ts";

test("a direct lease must be scoped and short lived, and is revoked on failed persistence", async () => {
  const revoked = [];
  const accept = (scope, expiresAt, save = async () => {}) =>
    acceptLease(
      { scope, expiresAt, id: "fixture", value: "synthetic" },
      "read",
      Date.now() + 60000,
      async (id) => revoked.push(id),
      save,
    );
  await assert.rejects(accept("write", Date.now() + 30000));
  await assert.rejects(accept("read", Date.now() - 100));
  await assert.rejects(accept("read", Date.now() + 120000));
  await assert.rejects(
    accept("read", Date.now() + 30000, async () => {
      throw Error();
    }),
  );
  assert.equal((await accept("read", Date.now() + 30000)).scope, "read");
  assert.equal(revoked.length, 4);
});

const account = "a".repeat(32),
  worker = "b".repeat(32),
  other = "c".repeat(32);
const issuer = "https://oidc.cloudflare.com/accounts/" + account,
  audience = "https://credentials.from-trees.com/observations/v1";
const id = randomUUID(),
  app = randomUUID(),
  actor = "e".repeat(64);
const token = "synthetic_observation_bearer",
  replacement = "synthetic_rotated_credential";
const { publicKey, privateKey } = await generateKeyPair("ES256");
const jwk = { ...(await exportJWK(publicKey)), kid: "test" };
const snapshot = {
  operation: "snapshot",
  workers: [{ name: "cabinitron-ci", known: [] }],
};
const instances = {
  operation: "instances",
  name: "cabinitron-ci",
  app,
  actor: "",
  cursor: "",
};
const endpoint = "https://credentials.internal/v1/observe",
  admin = broker + "/v1/admin/services";
async function assertion(changes = {}) {
  const now = Math.floor(Date.now() / 1000);
  return new SignJWT({
    iss: issuer,
    sub: "worker:" + worker,
    worker_id: worker,
    execution: "deployed",
    aud: audience,
    iat: now,
    nbf: now,
    exp: now + 300,
    jti: randomUUID(),
    ...changes,
  })
    .setProtectedHeader({ alg: "ES256", kid: "test" })
    .sign(privateKey);
}
async function setup(t) {
  const bundle = await build({
    stdin: {
      resolveDir: process.cwd(),
      contents: `
 export * from "./src/index"; export {default} from "./src/index";
 import {ServiceCredential} from "./src/service-credential";
 export class Fixture extends ServiceCredential{
  dump(){return this.ctx.storage.list()}
  async expire(){const c=await this.ctx.storage.get("catalog"); c.records[0].expires=1;await this.ctx.storage.put("catalog",c)}
 }`,
    },
    bundle: true,
    write: false,
    format: "esm",
    external: ["cloudflare:workers"],
  });
  const requests = [];
  const control = { status: 200 };
  const runtime = new Miniflare(
    convertV4MiniflareOptions({
      workers: [
        {
          name: "broker",
          compatibilityDate: "2026-07-30",
          modules: [
            {
              type: "ESModule",
              path: "broker.mjs",
              contents: bundle.outputFiles[0].text,
            },
          ],
          durableObjects: {
            SERVICE_CREDENTIALS: { className: "Fixture", useSQLite: true },
          },
          bindings: {
            ...bindings,
            ADMIN_HOST: "broker.example",
            DEPLOYMENT_ACCOUNT_ID: account,
            SERVICE_ACCOUNTS: JSON.stringify({ secondary: "d".repeat(32) }),
            ADMIN_ROLES: JSON.stringify({ alice: "owner", bob: "operator" }),
            KEYRING: JSON.stringify({
              active: "primary",
              keys: { primary: randomBytes(32).toString("base64") },
            }),
          },
          outboundService: async (req) => {
            if (new URL(req.url).origin === custos) return provider(req);
            if (req.url === issuer + "/.well-known/jwks.json")
              return Response.json({ keys: [jwk] });
            const root =
              "https://api.cloudflare.com/client/v4/accounts/" + account;
            const path = req.url.slice(root.length);
            requests.push({
              url: req.url,
              method: req.method,
              auth: req.headers.get("Authorization"),
            });
            const ok = (result, next) =>
              Response.json({
                success: true,
                result,
                result_info: { next_page_token: next },
                messages: ["provider-private-diagnostic"],
              });
            if (path === "/tokens/verify")
              return ok({
                status: control.inactive ? "disabled" : "active",
                expires_on: "2099-01-01T00:00:00Z",
              });
            if (control.status !== 200)
              return new Response("provider-private-diagnostic", {
                status: control.status,
                headers: {
                  "Retry-After": "91",
                  Location: "https://elsewhere.example",
                },
              });
            if (path === "/flagship/apps/" + app)
              return ok({ id: app, name: "Cabinitron" });
            if (
              path ===
              "/flagship/apps/" + app + "/flags/ci-runner-concurrency"
            ) {
              if (req.method === "PUT") control.flag = await req.json();
              return ok({
                ...control.flag,
                updated_at: "2026-11-12T12:00:00Z",
              });
            }
            if (path.endsWith("/deployments")) {
              if (control.hold) await control.hold();
              return ok({
                deployments: [
                  {
                    id,
                    created_on: "2026-01-01",
                    versions: [{ version_id: id, percentage: 100 }],
                  },
                ],
              });
            }
            if (path.endsWith("/versions/" + id))
              return ok({
                annotations: { "workers/tag": "d".repeat(40) },
                resources: {
                  script_runtime: {
                    compatibility_date: "2026-01-03",
                    compatibility_flags: ["nodejs_compat"],
                  },
                  bindings: [
                    { type: "d1", name: "DB", value: "sensitive" },
                    { type: "secret_text", name: "SENSITIVE" },
                    { type: "plain_text", name: "PRIVATE", text: token },
                  ],
                },
              });
            if (path === "/containers/applications?per_page=100")
              return ok([{ name: "unrelated", id }], "page2");
            if (path.endsWith("&page_token=page2"))
              return ok([
                {
                  name: "cabinitron-ci-sandbox",
                  id: app,
                  configuration: {
                    image: "registry/image:1",
                    env: "sensitive",
                  },
                  health: { instances: { active: 2 }, summary: "healthy" },
                },
              ]);
            const instance = {
              id: actor,
              application_id: app,
              status: { state: "terminated" },
              location: { region: "WNAM" },
              last_termination: { exit_code: 1, runtime_reason: "failed" },
              env: "sensitive",
            };
            if (path.endsWith("/instances/" + actor)) return ok(instance);
            if (path.includes("/instances-v2?per_page=20"))
              return ok(
                [instance, { ...instance, application_id: id }],
                "cursor+2",
              );
            return new Response(null, { status: 500 });
          },
        },
        {
          name: "client",
          compatibilityDate: "2026-07-30",
          modules: true,
          script:
            "export default {fetch(req,env){return new URL(req.url).pathname==='/v1/runner-flag'?env.FLAG.fetch(req):env.OBS.fetch(req)}}",
          serviceBindings: {
            FLAG: { name: "broker", entrypoint: "RunnerFlag" },
            OBS: { name: "broker", entrypoint: "ServiceObservations" },
          },
        },
      ],
    }),
  );
  t.after(() => runtime.dispose());
  const client = await runtime.getWorker("client");
  const store = (
    await runtime.getDurableObjectNamespace("SERVICE_CREDENTIALS", "broker")
  ).getByName("services/cloudflare/" + account);
  const owner = await signIn(runtime, "alice"),
    operator = await signIn(runtime, "bob");
  const screen = async () =>
    (await runtime.dispatchFetch(admin, { headers: { Cookie: owner } })).text();
  const post = async (fields, cookie = owner, origin = broker, path = admin) =>
    (
      await runtime.dispatchFetch(path, {
        method: "POST",
        redirect: "manual",
        headers: {
          Cookie: cookie,
          Origin: origin,
          "Content-Type": "application/x-www-form-urlencoded",
        },
        body: new URLSearchParams(fields).toString(),
      })
    ).status;
  const call = async (
    query = snapshot,
    claims = {},
    url = endpoint,
    method = "POST",
  ) => {
    const res = await client.fetch(url, {
      method,
      headers: {
        Authorization: "Bearer " + (await assertion(claims)),
        "Content-Type": "application/json",
      },
      body: JSON.stringify(query),
    });
    const raw = await res.text();
    assert.doesNotMatch(
      raw,
      /synthetic|diagnostic|sensitive|unrelated|PRIVATE|SENSITIVE/,
    );
    return JSON.parse(raw);
  };
  const enroll = { revision: 0, action: "save", name: "Observer", key: token };
  const grant = async () => {
    assert.equal(await post(enroll), 303);
    const record = (await store.catalog()).records[0].id;
    const fields = {
      revision: 1,
      action: "grant",
      permission: "deployment-observation",
      resource: "cabinitron-ci",
      label: "cabinitron-review",
      consumer: worker,
      record,
    };
    assert.equal(await post(fields), 303);
    return fields;
  };
  return {
    requests,
    store,
    post,
    screen,
    operator,
    call,
    control,
    enroll,
    grant,
    runtime,
  };
}

test("Custos owner only, deny by default, reject forged identities, scope escalation and other ingress", async (t) => {
  const {
    post,
    operator,
    call,
    control,
    enroll,
    grant,
    requests,
    runtime,
    store,
  } = await setup(t);
  assert.equal(await post(enroll, operator), 403);
  assert.equal(await post(enroll, undefined, "https://untrusted.example"), 403);
  assert.equal(
    (await runtime.dispatchFetch(admin, { headers: { Cookie: operator } }))
      .status,
    403,
  );
  assert.equal((await runtime.dispatchFetch(endpoint)).status, 404);
  assert.equal((await call()).issue, "not_enrolled");
  control.inactive = true;
  assert.equal(await post(enroll), 422);
  control.inactive = false;
  const fields = await grant();
  assert.equal(
    await post({ ...fields, permission: "publish", revision: 2 }),
    400,
  );
  assert.equal(await post({ ...fields, resource: "other", revision: 2 }), 400);
  assert.equal(await post({ ...fields, revision: 2 }), 409);
  const before = requests.length;
  assert.equal(
    (await call(snapshot, {}, endpoint + "/secondary")).issue,
    "not_enrolled",
  );
  assert.equal(
    (await call(snapshot, {}, endpoint + "/unknown")).issue,
    "unauthorized",
  );
  for (const changes of [
    { iss: issuer + "2" },
    { sub: "worker:" + other, worker_id: other },
    { aud: "elsewhere" },
    { execution: "preview" },
    { sub: "worker:" + worker + ":preview:123" },
    { exp: 1 },
  ]) {
    assert.equal((await call(snapshot, changes)).issue, "unauthorized");
  }
  for (const q of [
    { ...snapshot, consumer: worker },
    { ...snapshot, account },
    { ...snapshot, permission: "write" },
    { ...snapshot, operation: "publish" },
    { ...snapshot, url: "https://elsewhere.example" },
    { ...instances, actor: "../other" },
    { operation: "snapshot", workers: [{ name: "cabinitron", known: [] }] },
  ]) {
    assert.equal((await call(q)).issue, "unauthorized");
  }
  assert.equal(
    (await call(snapshot, {}, endpoint + "?url=other")).issue,
    "unauthorized",
  );
  assert.equal(
    (await call(snapshot, {}, endpoint, "DELETE")).issue,
    "unauthorized",
  );
  assert.equal(requests.length, before);
  assert.equal((await call({ ...instances, app: id })).issue, "unauthorized");
  assert.ok(!requests.some((r) => r.url.includes("/instances")));
  assert.ok(
    (await store.catalog()).events.some(
      (e) => e.outcome === "unauthorized" && e.count > 1,
    ),
  );
});

test("one encrypted secret, independent grants, safe pages, immutable metadata, revoke and disconnect", async (t) => {
  const { post, call, grant, requests, store, screen } = await setup(t);
  const fields = await grant();
  assert.equal(
    await post({ ...fields, revision: 2, consumer: other, label: "other" }),
    303,
  );
  assert.equal((await store.catalog()).records.length, 1);
  const result = await call();
  assert.equal(result.issue, undefined);
  assert.deepEqual(result.workers[0].versions[0], {
    id,
    percentage: 100,
    head: "d".repeat(40),
    compatibility: "2026-01-03",
    flags: ["nodejs_compat"],
    bindings: ["d1 · DB"],
  });
  assert.equal(result.apps.length, 1);
  assert.equal(result.apps[0].active, 2);
  assert.equal(result.apps[0].health, "healthy");
  const warm = await call({
    ...snapshot,
    workers: [{ name: "cabinitron-ci", known: [id] }],
  });
  assert.deepEqual(warm.workers[0].versions, [{ id, percentage: 100 }]);
  assert.equal(requests.filter((r) => r.url.includes("/versions/")).length, 1);
  const page = await call(instances);
  assert.equal(page.items.length, 1);
  assert.equal(page.items[0].exit, 1);
  assert.equal(page.next, "cursor+2");
  await call({ ...instances, cursor: page.next });
  assert.ok(requests.at(-1).url.endsWith("page_token=cursor%2B2"));
  assert.equal((await call({ ...instances, actor })).items[0].region, "WNAM");
  assert.ok(
    requests.every(
      (r) =>
        r.method === "GET" &&
        r.auth === "Bearer " + token &&
        r.url.startsWith(
          "https://api.cloudflare.com/client/v4/accounts/" + account + "/",
        ),
    ),
  );
  assert.doesNotMatch(await screen(), /synthetic|diagnostic/);
  assert.match(
    await screen(),
    /Recent successful Cloudflare reads.*deployments/,
  );
  assert.equal(page.reads, undefined);
  assert.doesNotMatch(
    JSON.stringify([...(await store.dump())]),
    /synthetic|diagnostic/,
  );
  const g = (await store.catalog()).grants[0];
  assert.equal(
    await post({
      action: "revoke",
      record: g.credential,
      grant: g.id,
      revision: 3,
    }),
    303,
  );
  assert.equal((await call()).issue, "unauthorized");
  assert.equal(
    (await call(snapshot, { worker_id: other, sub: "worker:" + other })).workers
      .length,
    1,
  );
  assert.equal(
    await post({ action: "disconnect", revision: 4, record: g.credential }),
    303,
  );
  assert.equal((await store.catalog()).grants.length, 0);
  assert.equal((await call()).issue, "not_enrolled");
});

test("safe provider failures, redirect containment, backoff, expiration and concurrent rotation", async (t) => {
  const { call, post, grant, store, requests, control, enroll } =
    await setup(t);
  const { record } = await grant();
  for (const [status, issue] of [
    [401, "expired"],
    [403, "permissions"],
    [429, "rate_limited"],
    [503, "provider_unavailable"],
    [302, "provider_unavailable"],
  ]) {
    control.status = status;
    const result = await call();
    assert.equal(result.issue, issue);
    if (status === 429) assert.ok(result.retryAt > Date.now() + 89000);
  }
  assert.ok(!requests.some((r) => r.url.includes("elsewhere")));
  control.status = 403;
  control.inactive = true;
  assert.equal((await call()).issue, "expired");
  control.inactive = false;
  control.status = 200;
  const started = Promise.withResolvers(),
    resume = Promise.withResolvers();
  control.hold = () => {
    started.resolve();
    return resume.promise;
  };
  const pending = call();
  await started.promise;
  try {
    assert.equal(
      await post({ ...enroll, record, key: replacement, revision: 2 }),
      303,
    );
  } finally {
    resume.resolve();
  }
  assert.deepEqual(await pending, { issue: "partial" });
  assert.equal((await call()).workers.length, 1);
  assert.equal(requests.at(-1).auth, "Bearer " + replacement);
  await store.expire();
  const before = requests.length;
  assert.equal((await call()).issue, "expired");
  assert.equal(requests.length, before);
});

test("only the enrolled review Worker can change the global numeric default", async (t) => {
  const { post, operator, call, control, requests } = await setup(t);
  const path = broker + "/v1/admin/runner-flag",
    url = "https://credentials.internal/v1/runner-flag",
    claims = { aud: "https://credentials.from-trees.com/runner-flag/v1" };
  const fields = { action: "save", version: 0, worker, app, token };
  assert.equal(await post(fields, operator, broker, path), 403);
  assert.equal(await post(fields, undefined, broker, path), 303);
  const query = { operation: "read" };
  const revision = "2026-11-12T12:00:00Z";
  const save = { operation: "set", revision, value: 6, expected: 2 };
  control.flag = {
    key: "ci-runner-concurrency",
    enabled: true,
    rules: [],
    variations: { two: 2, six: 6 },
    default_variation: "two",
    metadata: { scope: "global" },
    description: "runner",
  };
  for (const [q, c] of [
    [query, {}],
    [query, { ...claims, execution: "preview" }],
    [query, { ...claims, worker_id: other, sub: "worker:" + other }],
    [{ ...save, key: "other" }, claims],
    [{ ...save, value: 1.5 }, claims],
  ]) {
    assert.equal((await call(q, c, url)).issue, "unauthorized");
  }
  assert.deepEqual(await call(query, claims, url), { value: 2, revision });
  assert.deepEqual(await call(save, claims, url), { value: 6, revision });
  assert.equal(control.flag.default_variation, "six");
  assert.deepEqual(control.flag.metadata, { scope: "global" });
  assert.equal((await call(save, claims, url)).issue, "conflict");
  control.flag.rules = [{}];
  assert.equal((await call(query, claims, url)).issue, "unavailable");
  control.status = 429;
  assert.equal((await call(save, claims, url)).issue, "unavailable");
  assert.equal(requests.filter((x) => x.method === "PUT").length, 1);
  assert.equal(
    await post({ action: "disconnect", version: 1 }, undefined, broker, path),
    303,
  );
  assert.equal((await call(query, claims, url)).issue, "unauthorized");
});
