// Same transient import pattern as the Métis and FTOPS Access workflows.
import { spawnSync } from "node:child_process";

const { CLOUDFLARE_API_TOKEN: token, TF_VAR_cloudflare_account_id: account, TF_VAR_broker_host: hostname } = process.env;
const dir = "-chdir=infra/production";
const resource = "cloudflare_zero_trust_access_application.broker";
if (!token || !account || !hostname) throw new Error("Required Cloudflare production inputs are missing.");

const origin = "https://api.cloudflare.com/client/v4";
const endpoint = new URL(origin + "/accounts/" + encodeURIComponent(account) + "/access/apps");
const matches = [];
for (let page = 1; ; page++) {
  endpoint.searchParams.set("page", String(page));
  endpoint.searchParams.set("per_page", "50");
  const response = await fetch(endpoint, {
    headers: { Authorization: "Bearer " + token },
    redirect: "error", signal: AbortSignal.timeout(15_000),
  });
  if (!response.ok) throw new Error("Cloudflare Access discovery failed with HTTP " + response.status);
  const payload = await response.json();
  if (!payload.success || !Array.isArray(payload.result)) throw new Error("Cloudflare Access discovery returned invalid data.");
  matches.push(...payload.result.filter((app) => app.domain === hostname ||
    app.destinations?.some((destination) => destination.type === "public" && destination.uri === hostname)));
  if (page >= (payload.result_info?.total_pages ?? 1)) break;
}

if (matches.length > 1 || (matches.length === 1 && (
  matches[0].name !== "Credential Broker" || matches[0].type !== "self_hosted" ||
  !/^[a-f0-9-]{36}$/.test(matches[0].id)
))) throw new Error("An unexpected Access application already owns the broker hostname.");

if (matches.length === 1) {
  const imported = spawnSync("terraform", [
    dir, "import", "-input=false", resource, "accounts/" + account + "/" + matches[0].id,
  ], { stdio: "ignore" });
  if (imported.status !== 0) throw new Error("Existing Access application could not be imported.");
}
