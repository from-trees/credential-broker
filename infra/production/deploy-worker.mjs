import { resolveOwnerLinks } from "./owner-links.mjs";
import { spawnSync } from "node:child_process";
import { mkdtempSync, readFileSync, rmSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { join, resolve } from "node:path";

const {
  CI, GITHUB_ACTIONS, GITHUB_EVENT_NAME, GITHUB_REF, BROKER_HOST: host,
  BROKER_CREDENTIAL_NAMESPACE: namespace, BROKER_CUSTOS_CLIENT_ID: clientId, BROKER_ADMIN_ROLES: roles, BROKER_KEYRING: keyring,
} = process.env;

if (CI !== "true" || GITHUB_ACTIONS !== "true" || GITHUB_EVENT_NAME !== "push" || GITHUB_REF !== "refs/heads/main") {
  throw new Error("Production deployment runs only from GitHub Actions on main.");
}
if (!host || !/^[a-z0-9.-]+\.[a-z]+$/.test(host) || !namespace || !/^[\w.-]{1,128}$/.test(clientId ?? "")) {
  throw new Error("Missing broker host, existing storage namespace or Custos client ID.");
}
const adminRoles = JSON.parse(roles ?? "{}");
const { identities, owner } = resolveOwnerLinks(adminRoles, JSON.parse(process.env.BROKER_CUSTOS_LINKS ?? "{}"), process.env.BROKER_OWNER_EMAIL);

const config = JSON.parse(readFileSync("wrangler.jsonc", "utf8"));
delete config.$schema;
config.main = resolve(config.main);
const exchangeHost = "deploy-credentials.from-trees.com";
if (host === exchangeHost) throw new Error("The deployment exchange requires a dedicated hostname.");
config.routes = [host, exchangeHost].map(pattern => ({pattern, custom_domain:true}));
config.vars = { DEPLOYMENT_ACCOUNT_ID: process.env.CLOUDFLARE_ACCOUNT_ID, ADMIN_HOST: host, CREDENTIAL_NAMESPACE: namespace, CUSTOS_CLIENT_ID: clientId };

const store = process.env.BROKER_CUSTOS_STORE_ID;
if (!/^[a-f0-9]{32}$/.test(store ?? "")) throw Error("Missing Credentials client secret store");
config.secrets_store_secrets = [{ binding: "CUSTOS_CLIENT_SECRET", store_id: store, secret_name: "CREDENTIALS_CUSTOS_CLIENT" }];

const workerSecrets = { ADMIN_ROLES: roles, CUSTOS_IDENTITIES: JSON.stringify(identities) };
// Production namespaces and application policy are supplied by the protected
// deployment environment. Keep them out of the public Wrangler configuration.
const artifactBindings = process.env.BROKER_ARTIFACTS_BINDINGS;
const artifactPolicies = process.env.BROKER_ARTIFACTS_POLICIES;
if (artifactBindings || artifactPolicies) {
  if (!artifactBindings || !artifactPolicies) throw new Error("Incomplete Artifacts deployment inputs.");
  let bindings, policies;
  try {
    bindings = JSON.parse(artifactBindings);
    policies = JSON.parse(artifactPolicies);
  } catch {
    throw new Error("Invalid Artifacts deployment inputs.");
  }
  if (!bindings || Array.isArray(bindings) || !Object.keys(bindings).length ||
      !Object.entries(bindings).every(([name, namespace]) =>
        /^ARTIFACTS_REPOS_[A-Z0-9_]+$/.test(name) && typeof namespace === "string" && /^[A-Za-z0-9][A-Za-z0-9._-]{0,127}$/.test(namespace)) ||
      !policies || Array.isArray(policies) || !Object.keys(policies).length) {
    throw new Error("Invalid Artifacts deployment inputs.");
  }
  config.artifacts = Object.entries(bindings).map(([binding, namespace]) => ({ binding, namespace }));
  workerSecrets.ARTIFACTS_POLICIES = artifactPolicies;
}

if (keyring) {
  const sessionLimit = Number(process.env.BROKER_CODEX_SESSION_LIMIT || "3");
  if (!Number.isSafeInteger(sessionLimit) || sessionLimit < 1 || sessionLimit > 16) {
    throw new Error("BROKER_CODEX_SESSION_LIMIT must be an integer from 1 to 16.");
  }
  config.vars.NATIVE_CODEX_SESSION_LIMIT = String(sessionLimit);
  const configKeyring = JSON.parse(keyring);
  const active = configKeyring?.active;
  const key = typeof active === "string" && Object.hasOwn(configKeyring.keys ?? {}, active)
    ? configKeyring.keys[active] : null;
  if (typeof key !== "string" || !/^[A-Za-z0-9+/]{43}=$/.test(key) || Buffer.from(key, "base64").length !== 32) {
    throw new Error("The production broker keyring has no valid active key.");
  }
  const containers = spawnSync("pnpm", ["exec", "wrangler", "containers", "list"], {
    stdio: "ignore", timeout: 30_000,
  });
  if (containers.status !== 0) throw new Error("The production token cannot access Cloudflare Containers.");
  workerSecrets.KEYRING = keyring;
  workerSecrets.NATIVE_CODEX_OWNER_SUBJECT = owner;
  config.vars.NATIVE_CODEX_CONSOLE = "enabled";
  config.containers = [{
    class_name: "NativeCodexCredential", image: resolve("runtime/native-console/Dockerfile"),
    image_build_context: resolve("runtime/native-console"),
    instance_type: "basic", max_instances: sessionLimit, ssh: { enabled: false },
    // Managed logins and native credential refreshes have a 20-minute lease.
    rollout_active_grace_period: 22 * 60,
  }];
}

const directory = mkdtempSync(join(tmpdir(), "credential-broker-release-"));
try {
  const configPath = join(directory, "wrangler.json");
  const secretsPath = join(directory, "secrets.json");
  writeFileSync(configPath, JSON.stringify(config), { mode: 0o600 });
  writeFileSync(secretsPath, JSON.stringify(workerSecrets), { mode: 0o600 });
  const deploy = spawnSync("pnpm", ["exec", "wrangler", "deploy", "--config", configPath,
    "--secrets-file", secretsPath, "--message", "Reviewed commit " + process.env.GITHUB_SHA,
  ], { encoding: "utf8", timeout: 180_000 });
  const version = /^Current Version ID: ([a-f0-9-]+)$/m.exec(deploy.stdout ?? "")?.[1];
  if (deploy.status !== 0 || !version) {
    const diagnostics = (deploy.stderr ?? "") + (deploy.stdout ?? "");
    const code = /\bcode:\s*(\d{3,8})/i.exec(diagnostics)?.[1];
    const binding = /secrets.store.*(?:permission|authorization)/i.test(diagnostics);
    throw new Error("Wrangler deployment failed" + (binding ? " while attaching the client secret store" : "") +
      (code ? " (Cloudflare code " + code + ")" : "") + ".");
  }
  console.log("Cloudflare Worker version " + version);
} finally {
  rmSync(directory, { recursive: true, force: true });
}
