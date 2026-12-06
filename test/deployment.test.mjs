import test from "node:test";
import assert from "node:assert/strict";
import { randomBytes } from "node:crypto";
import { mkdtemp, readFile, rm } from "node:fs/promises";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { build } from "esbuild";
import { Miniflare, convertV4MiniflareOptions } from "miniflare";
import { generateKeyPair, exportJWK, SignJWT } from "jose";
import {
  acquire,
  release,
  broker,
} from "../actions/cloudflare-deployment/client.mjs";

test("owner enrollment, GitHub attestation, scoped issuance and run-bound revocation", async (t) => {
  const admin = "https://broker.example",
    access = "https://team.cloudflareaccess.com",
    github = "https://token.actions.githubusercontent.com";
  const account = "a".repeat(32),
    repo = "fixture/custos",
    root = "synthetic_root_credential_123",
    child = "synthetic_deploy_credential_456";
  const ghKeys = await generateKeyPair("RS256"),
    ownerKeys = await generateKeyPair("RS256");
  const ghJwk = { ...(await exportJWK(ghKeys.publicKey)), kid: "github" },
    ownerJwk = { ...(await exportJWK(ownerKeys.publicKey)), kid: "access" };
  const rule = {
    effect: "allow",
    resources: { ["com.cloudflare.api.account.zone." + "b".repeat(32)]: "*" },
    permission_groups: [{ id: "c".repeat(32) }],
  };
  const policy = {
    repository: repo,
    repositoryId: "123",
    ownerId: "987",
    workflow: ".github/workflows/release.yml",
    policies: [rule],
  };
  const fixture = (
    await build({
      entryPoints: ["src/index.ts"],
      bundle: true,
      external: ["cloudflare:workers"],
      format: "esm",
      write: false,
    })
  ).outputFiles[0];
  let issued = 0,
    deleted = 0,
    expiryOverride = null;
  const runtime = new Miniflare(
    convertV4MiniflareOptions({
      modules: [
        { type: "ESModule", path: "worker.mjs", contents: fixture.text },
      ],
      compatibilityDate: "2026-07-30",
      durableObjects: {
        SERVICE_CREDENTIALS: {
          className: "ServiceCredential",
          useSQLite: true,
        },
        DEPLOYMENT_LEASES: { className: "DeploymentLease", useSQLite: true },
      },
      bindings: {
        ADMIN_HOST: "broker.example",
        ACCESS_ISSUER: access,
        ACCESS_AUDIENCE: "admin",
        ADMIN_ROLES: '{"owner":"owner","other":"operator"}',
        DEPLOYMENT_ACCOUNT_ID: account,
        KEYRING: JSON.stringify({
          active: "fixture",
          keys: { fixture: randomBytes(32).toString("base64") },
        }),
      },
      outboundService: async (r) => {
        if (r.url === github + "/.well-known/jwks")
          return Response.json({ keys: [ghJwk] });
        if (r.url === access + "/cdn-cgi/access/certs")
          return Response.json({ keys: [ownerJwk] });
        assert.equal(r.headers.get("Authorization"), "Bearer " + root);
        const url =
          "https://api.cloudflare.com/client/v4/accounts/" +
          account +
          "/tokens";
        if (r.method === "DELETE") {
          assert.equal(r.url, url + "/" + "e".repeat(32));
          deleted++;
          return Response.json({ success: true });
        }
        assert.equal(r.method, "POST");
        assert.equal(r.url, url);
        const body = await r.json();
        assert.deepEqual(body.policies, [rule]);
        assert.ok(Date.parse(body.expires_on) <= Date.now() + 1800000);
        assert.ok(Date.parse(body.expires_on) > Date.now() + 1700000);
        issued++;
        return Response.json({
          success: true,
          result: {
            value: child,
            id: "e".repeat(32),
            expires_on: expiryOverride ?? body.expires_on,
          },
        });
      },
    }),
  );
  t.after(() => runtime.dispose());
  const owner = async (sub) =>
    new SignJWT({ email: "test@example.test" })
      .setProtectedHeader({ alg: "RS256", kid: "access" })
      .setSubject(sub)
      .setIssuer(access)
      .setAudience("admin")
      .setIssuedAt()
      .setExpirationTime("5m")
      .sign(ownerKeys.privateKey);
  const form = async (fields, sub = "owner", origin = admin) =>
    runtime.dispatchFetch(admin + "/v1/admin/deployments", {
      method: "POST",
      redirect: "manual",
      headers: {
        Origin: origin,
        "Content-Type": "application/x-www-form-urlencoded",
        "Cf-Access-Jwt-Assertion": await owner(sub),
      },
      body: new URLSearchParams(fields).toString(),
    });
  const enroll = { action: "save-key", version: "0", key: root };
  assert.equal((await form(enroll, "other")).status, 403);
  assert.equal(
    (await form(enroll, "owner", "https://elsewhere.example")).status,
    403,
  );
  assert.equal((await form(enroll)).status, 303);
  assert.equal((await form(enroll)).status, 409);
  assert.equal(
    (
      await form({
        action: "save-policies",
        version: "0",
        policies: JSON.stringify([policy]),
      })
    ).status,
    303,
  );
  const html = await (
    await runtime.dispatchFetch(admin + "/v1/admin/deployments", {
      headers: { "Cf-Access-Jwt-Assertion": await owner("owner") },
    })
  ).text();
  assert.ok(html.includes(repo));
  assert.ok(!html.includes(root));
  const sha = "b".repeat(40);
  const base = {
    iss: github,
    aud: broker,
    sub: "repo:fixture@987/custos@123:environment:production",
    jti: "job-jti",
    repository: repo,
    repository_id: "123",
    repository_owner: "fixture",
    repository_owner_id: "987",
    workflow_ref: repo + "/" + policy.workflow + "@refs/heads/main",
    environment: "production",
    ref: "refs/heads/main",
    event_name: "push",
    sha,
    workflow_sha: sha,
    run_id: "31",
    run_attempt: "1",
  };
  const sign = (claims = {}, key = ghKeys.privateKey) =>
    new SignJWT({ ...base, ...claims })
      .setProtectedHeader({ alg: "RS256", kid: "github" })
      .setIssuedAt(claims.iat)
      .setExpirationTime(claims.exp ?? "5m")
      .sign(key);
  const post = (path, bearer, body) =>
    runtime.dispatchFetch(broker + path, {
      method: "POST",
      headers: { Authorization: "Bearer " + bearer },
      body,
    });
  assert.equal(
    (await runtime.dispatchFetch(broker + "/v1/admin/deployments")).status,
    404,
  );
  assert.equal(
    (await post("/v1/exchange", await sign({ iss: admin }))).status,
    401,
  );
  assert.equal(
    (await post("/v1/exchange", await sign({ aud: admin }))).status,
    401,
  );
  assert.equal(
    (await post("/v1/exchange", await sign({}, ownerKeys.privateKey))).status,
    401,
  );
  assert.equal(
    (await post("/v1/exchange", await sign({ exp: 1 }))).status,
    401,
  );
  for (const claims of [
    { event_name: "pull_request_target" },
    { ref: "refs/pull/1/merge" },
    { environment: "test" },
    { repository: "other/custos" },
    { repository_id: "124" },
    { repository_owner_id: "988" },
    { workflow_ref: "other.yml" },
    { job_workflow_ref: "other.yml" },
    { workflow_sha: "a".repeat(40) },
    { sub: "repo:other:environment:production" },
  ]) {
    assert.equal((await post("/v1/exchange", await sign(claims))).status, 403);
  }
  assert.equal(
    (await post("/v1/exchange", await sign(), JSON.stringify({ policies: [] })))
      .status,
    400,
  );
  assert.equal(issued, 0);

  // Exercise the reusable action against the compiled Worker.
  const dir = await mkdtemp(join(tmpdir(), "deployment-action-"));
  t.after(() => rm(dir, { recursive: true, force: true }));
  const env = {
    ACTIONS_ID_TOKEN_REQUEST_URL: "https://runner.example/id?job=xyz",
    ACTIONS_ID_TOKEN_REQUEST_TOKEN: "runner-fixture",
    GITHUB_OUTPUT: join(dir, "outputs"),
    GITHUB_STATE: join(dir, "state"),
  };
  const ghToken = await sign(),
    masks = [];
  const runnerFetch = async (url, options) => {
    if (new URL(url).hostname === "runner.example") {
      assert.equal(new URL(url).searchParams.get("audience"), broker);
      assert.equal(options.headers.Authorization, "Bearer runner-fixture");
      return Response.json({ value: ghToken });
    }
    return runtime.dispatchFetch(url, options);
  };
  await acquire(env, runnerFetch, (s) => masks.push(s));
  const outputs = await readFile(env.GITHUB_OUTPUT, "utf8");
  assert.ok(outputs.includes("account-id=" + account));
  assert.ok(outputs.includes("token=" + child));
  assert.ok(!outputs.includes(root));
  const receipt = (await readFile(env.GITHUB_STATE, "utf8"))
    .trim()
    .slice("receipt=".length);
  assert.deepEqual(masks, [ghToken, receipt, child]);
  assert.equal(
    (await post("/v1/exchange", await sign({ jti: "new-jti" }))).status,
    409,
  );
  assert.equal(
    (
      await post(
        "/v1/revoke",
        receipt.slice(0, -1) + (receipt.endsWith("1") ? "2" : "1"),
      )
    ).status,
    403,
  );
  await release({ STATE_receipt: receipt }, runnerFetch);
  await release({ STATE_receipt: receipt }, runnerFetch);
  assert.equal(deleted, 1);
  assert.equal(issued, 1);
  const concurrent = await sign({
    run_attempt: "2",
    sub: "repo:fixture/custos:environment:production",
  });
  const raced = await Promise.all([
    post("/v1/exchange", concurrent),
    post("/v1/exchange", concurrent),
  ]);
  assert.deepEqual(raced.map((r) => r.status).sort(), [200, 409]);
  assert.equal(issued, 2);
  expiryOverride = "2099-01-01T00:00:00Z";
  assert.equal(
    (await post("/v1/exchange", await sign({ run_attempt: "3" }))).status,
    503,
  );
  assert.equal(deleted, 2);
  expiryOverride = "2000-01-01T00:00:00Z";
  assert.equal(
    (await post("/v1/exchange", await sign({ run_attempt: "4" }))).status,
    503,
  );
  assert.equal(deleted, 3);
  assert.equal(
    (await form({ action: "save-policies", version: "1", policies: "[]" }))
      .status,
    303,
  );
  assert.equal(
    (await post("/v1/exchange", await sign({ run_attempt: "4" }))).status,
    403,
  );
});
