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
  const deleted = await call("DELETE");
  if (!deleted.ok || !(await deleted.json()).success) throw Error("Unable to retire the Credentials gate");
}
