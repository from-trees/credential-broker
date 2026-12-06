import { execFileSync } from "node:child_process";
import { copyFileSync, mkdtempSync, rmSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";

// A one-time cutover, enabled by the exact legacy application ID in production.
const { BROKER_HOST: host, BROKER_RETIRE_ACCESS_APP_ID: id, CLOUDFLARE_ACCOUNT_ID: account,
  CLOUDFLARE_API_TOKEN: token, GITHUB_REF: ref, GITHUB_EVENT_NAME: event } = process.env;
if (event !== "push" || ref !== "refs/heads/main" || !token || !/^[a-f0-9]{32}$/.test(account ?? "") ||
    !/^[a-f0-9-]{36}$/.test(id ?? "") || host !== "credentials.from-trees.com") throw Error("Invalid Credentials cutover settings");
const url = `https://api.cloudflare.com/client/v4/accounts/${account}/access/apps/${id}`;
const call = method => fetch(url, { method, redirect: "error", headers: { Authorization: "Bearer " + token }, signal: AbortSignal.timeout(15000) });
const current = await call("GET");
if (current.status !== 404) {
  if (!current.ok) throw Error("Unable to check the enrolled legacy app");
  const { success, result: app } = await current.json();
  if (!success || app?.id !== id || app.type !== "self_hosted" || app.name !== "Credential Broker" || app.domain !== host ||
      app.destinations?.some(d => d.type !== "public" || d.uri !== host) || app.self_hosted_domains?.some(d => d !== host)) {
    throw Error("App identity or destinations do not match the isolated Credentials gate");
  }
  const directory = mkdtempSync(join(tmpdir(), "credentials-retirement-"));
  const plan = join(directory, "retire.tfplan");
  const address = "cloudflare_zero_trust_access_application.legacy";
  function terraform(args, capture = false) {
    try {
      return execFileSync("terraform", ["-chdir=" + directory, ...args], {
        env: { ...process.env, TF_VAR_account_id: account, TF_IN_AUTOMATION: "true" },
        encoding: "utf8", stdio: ["ignore", capture ? "pipe" : "ignore", "ignore"],
      });
    } catch { throw Error("Credentials retirement failed at Terraform " + args[0]); }
  }
  try {
    for (const file of ["main.tf", ".terraform.lock.hcl"]) {
      copyFileSync(join("infra", "retire-access", file), join(directory, file));
    }
    terraform(["init", "-input=false", "-lockfile=readonly"]);
    terraform(["import", "-input=false", address, "accounts/" + account + "/" + id]);
    terraform(["plan", "-destroy", "-input=false", "-out=" + plan]);
    const changes = JSON.parse(terraform(["show", "-json", plan], true)).resource_changes;
    const change = changes?.[0];
    if (changes?.length !== 1 || change.address !== address ||
        JSON.stringify(change.change.actions) !== '["delete"]' || change.change.before.id !== id ||
        change.change.before.domain !== host || change.change.before.account_id !== account) throw Error("Unexpected retirement plan");
    terraform(["apply", "-input=false", plan]);
  } finally { rmSync(directory, {recursive:true,force:true}); }
}
