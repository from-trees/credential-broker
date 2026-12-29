import { bindings, broker, custos, provider, signIn } from "./owner-fixture.mjs";
import { createHash } from "node:crypto";
import assert from "node:assert/strict";
import { execFile } from "node:child_process";
import { mkdtemp, rm } from "node:fs/promises";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { test } from "node:test";
import { promisify } from "node:util";
import { build } from "esbuild";
import { convertV4MiniflareOptions, Miniflare } from "miniflare";

const git = promisify(execFile);
const account = "f".repeat(32);
const expected = name => `https://${account}.artifacts.cloudflare.net/git/default/${name}.git`;
const fixtureSource = `
  import { WorkerEntrypoint } from "cloudflare:workers";
  import { ArtifactsLease, artifactsHealth } from "./src/artifacts";
  export { default, ServiceCredential, MetisArtifactsExecution, MetisArtifactsPublisher } from "./src/index";
  export class FixtureLease extends ArtifactsLease {
    constructor(ctx, env) {
      // workerd's local Artifacts simulator serves Git over loopback. Normalize
      // its discovery response to exercise the production authority check;
      // token creation, revocation, and Git still use the real simulator.
      super(ctx, new Proxy(env, { get(target, name) {
        if (name !== "ARTIFACTS_REPOS_TEST") return target[name];
        return { async get(repoName) {
          const repo = await target[name].get(repoName);
          return {
            async info() {
              const info = await repo.info();
              info.remote = "https://${account}.artifacts.cloudflare.net" + new URL(info.remote).pathname;
              return info;
            },
            createToken: (...args) => repo.createToken(...args),
            revokeToken: id => repo.revokeToken(id),
            listTokens: () => repo.listTokens(),
            [Symbol.dispose]: () => repo[Symbol.dispose](),
          };
        }};
      }}));
    }
    inspect() { return this.ctx.storage.get("lease"); }
  }
  export class Fixture extends WorkerEntrypoint {
    seed(name) { return this.env.ARTIFACTS_REPOS_TEST.create(name); }
    health() { return artifactsHealth(this.env); }
  }
`;

function gitAccess(remote, token, args, cwd) {
  return git("git", args, { cwd, env: {
    PATH: process.env.PATH, GIT_TERMINAL_PROMPT: "0", GIT_CONFIG_NOSYSTEM: "1",
    GIT_CONFIG_GLOBAL: "/dev/null", GIT_CONFIG_COUNT: "1",
    GIT_CONFIG_KEY_0: `http.${remote}.extraHeader`, GIT_CONFIG_VALUE_0: "Authorization: Bearer " + token,
  }});
}

test("Worker service bindings enforce task/repository permissions using native Artifacts Git", async t => {
  const { outputFiles: [script] } = await build({
    stdin: { contents: fixtureSource, resolveDir: process.cwd() },
    bundle: true, format: "esm", external: ["cloudflare:workers"], write: false,
  });

  const issued = new Set();
  let simulator;
  let redirect = false;
  const runtime = new Miniflare(convertV4MiniflareOptions({ workers: [
    {
      name: "broker",
      modules: [{ type: "ESModule", path: "broker.mjs", contents: script.text }],
      compatibilityDate: "2026-11-29",
      artifacts: { ARTIFACTS_REPOS_TEST: { namespace: "default" } },
      durableObjects: { SERVICE_CREDENTIALS: { className: "ServiceCredential", useSQLite: true }, ARTIFACTS_LEASES: { className: "FixtureLease", useSQLite: true } },
      outboundService: async req => {
        const url = new URL(req.url);
        if (url.origin === custos) return provider(req);
        assert.equal(url.origin + url.pathname.split(".git")[0] + ".git", expected("synthetic"));
        assert.equal(req.headers.has("Cookie"), false);
        const auth = req.headers.get("Authorization");
        assert.notEqual(auth, "Bearer " + key);
        issued.add(auth);
        if (redirect) return Response.redirect("https://invalid.example/");
        return fetch(simulator + url.pathname.split(".git")[1] + url.search, {
          method: req.method, headers: req.headers, body: req.body, duplex: "half",
        });
      },
      bindings: {
        ...bindings, ADMIN_HOST: "broker.example",
        ADMIN_ROLES: JSON.stringify({ alice: "owner", bob: "operator" }),
        KEYRING: JSON.stringify({ active: "test", keys: { test: Buffer.alloc(32, 1).toString("base64") } }),
        ARTIFACTS_POLICIES: JSON.stringify({
        "metis-execution": {
          "default/synthetic": { binding: "ARTIFACTS_REPOS_TEST", remote: expected("synthetic"), ttl: 60 },
          "default/other": { binding: "ARTIFACTS_REPOS_TEST", remote: expected("other") },
        },
        "metis-publisher": {
          "default/synthetic": { binding: "ARTIFACTS_REPOS_TEST", remote: expected("synthetic"), scope: "write" },
        },
      }) },
    },
    {
      name: "client",
      compatibilityDate: "2026-11-29",
      modules: true,
      script: `export default {async fetch(request, env) {
        const { service, action, args } = await request.json();
        return Response.json(await env[service][action](...args));
      }}`,
      serviceBindings: {
        EXECUTION: { name: "broker", entrypoint: "MetisArtifactsExecution" },
        PUBLISHER: { name: "broker", entrypoint: "MetisArtifactsPublisher" },
        FIXTURE: { name: "broker", entrypoint: "Fixture" },
      },
    },
  ]}));
  t.after(() => runtime.dispose());
  const dir = await mkdtemp(join(tmpdir(), "broker-artifacts-git-"));
  t.after(() => rm(dir, { recursive: true, force: true }));
  const client = await runtime.getWorker("client");
  async function call(service, action, ...args) {
    return (await client.fetch("https://fixture.invalid/", {
      method: "POST", body: JSON.stringify({ service, action, args }),
    })).json();
  }
  assert.equal(await call("FIXTURE", "health"), "configured");
  const primary = await call("FIXTURE", "seed", "synthetic");
  const other = await call("FIXTURE", "seed", "other");
  const request = { taskId: crypto.randomUUID(), repository: "default/synthetic", deadline: Date.now() + 600_000 };
  const concurrent = { ...request, taskId: crypto.randomUUID() };
  const [first, second] = await Promise.all([
    call("EXECUTION", "issue", { ...request, scope: "write" }),
    call("EXECUTION", "issue", concurrent),
  ]);
  assert.equal(first.kind, "granted");
  assert.equal(first.scope, "read");
  assert.equal(first.remote, expected("synthetic"));
  assert.ok(first.expiresAt > Date.now() && first.expiresAt <= Date.now() + 61_000);
  assert.equal(second.kind, "granted");
  assert.equal(first.token === second.token, false);
  assert.equal((await call("EXECUTION", "issue", { ...request, repository: "default/other" })).kind, "denied");
  assert.equal((await call("EXECUTION", "issue", { ...request, repository: "default/unmapped" })).kind, "denied");
  assert.equal((await call("PUBLISHER", "issue", { ...request, repository: "default/other" })).kind, "denied");
  assert.equal((await call("EXECUTION", "issue", { ...request, deadline: Date.now() - 1 })).kind, "denied");
  const publicWorker = await runtime.getWorker("broker");
  assert.equal((await publicWorker.fetch("https://fake.invalid/v1/artifacts/issue", { method: "POST" })).status, 404);

  const write = await call("PUBLISHER", "issue", request);
  assert.equal(write.kind, "granted");
  assert.equal(write.scope, "write");
  await gitAccess(primary.remote, first.token, ["clone", primary.remote, dir]);
  await git("git", ["-c", "user.name=Fixture", "-c", "user.email=fixture@example.invalid", "commit", "--allow-empty", "-m", "fixture"], { cwd: dir });
  const push = ["push", primary.remote, "HEAD:refs/heads/synthetic"];
  await assert.rejects(gitAccess(primary.remote, first.token, push, dir));
  await gitAccess(primary.remote, write.token, push, dir);
  await gitAccess(primary.remote, second.token, ["fetch", primary.remote, "refs/heads/synthetic"], dir);
  await assert.rejects(gitAccess(other.remote, first.token, ["ls-remote", other.remote], dir));

  simulator = primary.remote;
  const base = "https://broker.example/git/default/synthetic.git";
  const discovery = "/info/refs?service=git-upload-pack";
  const admin = broker + "/v1/admin/codex-git";
  const owner = await signIn(runtime, "alice");
  const operator = await signIn(runtime, "bob");
  const getPage = cookie => runtime.dispatchFetch(admin, { headers: { Cookie: cookie } });
  const submit = (version, action, cookie = owner, origin = broker, repository = "default/synthetic") =>
    runtime.dispatchFetch(admin, {
      method: "POST", redirect: "manual",
      headers: { Cookie: cookie, Origin: origin, "Content-Type": "application/x-www-form-urlencoded" },
      body: new URLSearchParams({ version, action, repository }).toString(),
    });
  const generate = async version => {
    const response = await submit(version, "generate");
    assert.equal(response.status, 200);
    assert.equal(response.headers.get("Cache-Control"), "no-store");
    const key = (await response.text()).match(/<pre>([a-f0-9]{64})<\/pre>/)?.[1];
    assert.ok(key);
    const page = await (await getPage(owner)).text();
    assert.ok(page.includes("Revoke access") && !page.includes(key));
    return key;
  };
  assert.equal((await getPage(operator)).status, 403);
  assert.equal((await submit(0, "generate", operator)).status, 403);
  assert.equal((await submit(0, "generate", owner, "https://other.example")).status, 403);
  assert.equal((await submit(0, "generate", owner, broker, "default/unlisted")).status, 400);
  assert.equal((await submit(0, "register")).status, 400);
  const key = await generate(0);
  const registrations = await runtime.getDurableObjectNamespace("SERVICE_CREDENTIALS", "broker");
  const saved = await registrations.getByName("codex-git/default/synthetic").current();
  assert.deepEqual(saved, {
    clientSha256: createHash("sha256").update(key).digest("hex"),
    binding: "ARTIFACTS_REPOS_TEST", remote: expected("synthetic"),
  });
  assert.equal((await submit(0, "generate")).status, 409);
  const headers = { Authorization: "Bearer " + key, Cookie: "private=fixture" };
  for (const [url, auth] of [
    [base + discovery, {}], [base + discovery, { Authorization: "Bearer " + "b".repeat(64) }],
    [base.replace("synthetic", "other") + discovery, headers],
    [base + discovery.replace("upload", "receive"), headers], [base + discovery + "&extra=1", headers],
  ]) assert.equal((await publicWorker.fetch(url, { headers: auth })).status, 404);
  assert.equal(issued.size, 0);
  redirect = true;
  assert.equal((await publicWorker.fetch(base + discovery, { headers })).status, 502);
  redirect = false;
  const proxy = new Miniflare(convertV4MiniflareOptions({
    modules: true, compatibilityDate: "2026-11-29",
    script: `export default { fetch(req) { const url = new URL(req.url);
      return fetch("https://broker.example" + url.pathname + url.search, req); } }`,
    outboundService: req => publicWorker.fetch(req),
  }));
  t.after(() => proxy.dispose());
  const remote = new URL(new URL(base).pathname, await proxy.ready).href;
  await gitAccess(remote, key, ["clone", "-b", "synthetic", remote, "via-proxy"], dir);
  await gitAccess(remote, key, ["fetch", remote, "refs/heads/synthetic"], dir);
  await assert.rejects(gitAccess(remote, key, ["push", remote, "HEAD:refs/heads/blocked"], dir));
  assert.ok(issued.size >= 4);
  const rotated = await generate(1);
  assert.notEqual(rotated, key);
  await assert.rejects(gitAccess(remote, key, ["ls-remote", remote], dir));
  await gitAccess(remote, rotated, ["ls-remote", remote], dir);
  assert.equal((await submit(1, "revoke")).status, 409);
  assert.equal((await submit(2, "revoke")).status, 303);
  await assert.rejects(gitAccess(remote, rotated, ["ls-remote", remote], dir));

  const replacement = await call("EXECUTION", "issue", request);
  assert.equal(replacement.kind, "granted");
  assert.equal(replacement.token === first.token, false);
  await assert.rejects(gitAccess(primary.remote, first.token, ["ls-remote", primary.remote], dir));
  await gitAccess(primary.remote, replacement.token, ["ls-remote", primary.remote], dir);
  assert.deepEqual(await call("EXECUTION", "close", request.taskId), { kind: "closed" });
  assert.equal((await call("EXECUTION", "issue", request)).kind, "closed");
  await assert.rejects(gitAccess(primary.remote, replacement.token, ["ls-remote", primary.remote], dir));
  await gitAccess(primary.remote, second.token, ["ls-remote", primary.remote], dir);
  assert.deepEqual(await call("EXECUTION", "close", concurrent.taskId), { kind: "closed" });
  assert.deepEqual(await call("PUBLISHER", "close", request.taskId), { kind: "closed" });

  const leases = await runtime.getDurableObjectNamespace("ARTIFACTS_LEASES", "broker");
  const audit = await leases.getByName(JSON.stringify(["metis-execution", request.taskId])).inspect();
  assert.equal(JSON.stringify(audit).includes(first.token), false);
  assert.deepEqual(audit.events.map(event => event.action), ["issued", "revoked", "issued", "revoked"]);
});
