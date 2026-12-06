import { smallBody, type ServiceBindings } from "./service-credential";

export const workspaceKeysPath = "/v1/admin/workspace-oidc-keys";
const bindingName = "WORKSPACE_OIDC_ENCRYPTION_KEY";
const targets = [
  { name: "cabinitron", label: "Cabinitron" },
  { name: "ftops", label: "FTOPS" },
];

type Reply = (
  body: string,
  status?: number,
  type?: string,
  options?: { referrerPolicy: "same-origin" },
) => Response;

function keyStore(env: ServiceBindings, worker: string) {
  return env.SERVICE_CREDENTIALS.getByName("workspace-oidc:" + worker);
}

async function install(request: Request, env: ServiceBindings, subject: string, account: string, page: (content: string, title: string) => string, reply: Reply) {
  if (request.headers.get("Origin") !== new URL(request.url).origin)
    return reply("Access denied", 403);
  if (request.headers.get("Content-Type")?.split(";")[0] !== "application/x-www-form-urlencoded")
    return reply("Expected a form", 415);
  const body = await smallBody(request);
  if (!body) return reply("Invalid form", 400);
  const form = new URLSearchParams(body);
  const target = targets.find(({ name }) => name === form.get("worker"));
  const token = form.get("token") || "";
  if (!target || !/^[A-Za-z0-9_-]{20,512}$/.test(token))
    return reply("Choose a Worker and enter its Cloudflare API token.", 400);

  const endpoint = `https://api.cloudflare.com/client/v4/accounts/${account}/workers/scripts/${target.name}/secrets`;
  const headers = { Authorization: "Bearer " + token, "Content-Type": "application/json" };
  const before = await fetch(endpoint, {
    headers, redirect: "manual", signal: AbortSignal.timeout(10000),
  });
  if (!before.ok) return reply("Cloudflare could not list the selected Worker's secrets.", 502);
  const listing = await before.json<{ success?: boolean; result?: { name?: string }[] }>();
  if (listing.success !== true || !Array.isArray(listing.result))
    return reply("Cloudflare could not confirm the selected Worker's existing secrets.", 502);
  if (listing.result.some(({ name }) => name === bindingName))
    return reply("The Worker already has an encryption key. Its binding was left in place.", 409);

  const credential = keyStore(env, target.name);
  const status = await credential.status();
  if (!status.configured) {
    const key = btoa(String.fromCharCode(...crypto.getRandomValues(new Uint8Array(32))))
      .replaceAll("+", "-").replaceAll("/", "_").replace(/=+$/, "");
    await credential.replace(status.version, { key }, subject);
  }
  const saved = await credential.current();
  if (!saved?.key) return reply("No encryption key is available for that Worker.", 503);

  const result = await fetch(endpoint, {
    method: "PUT", headers, redirect: "manual", signal: AbortSignal.timeout(20000),
    body: JSON.stringify({ type: "secret_text", name: bindingName, text: saved.key }),
  });
  if (!result.ok || (await result.json<{ success?: boolean }>()).success !== true)
    return reply("Cloudflare could not install the key. The saved key is available for retry.", 502);
  return reply(page(
    `<p role="status">Cloudflare installed the ${target.label} key.</p><p><a href="${workspaceKeysPath}">Workspace OIDC encryption keys</a></p>`,
    "Workspace OIDC encryption keys",
  ), 200, "text/html; charset=utf-8", { referrerPolicy: "same-origin" });
}

export async function manageWorkspaceKeys(
  request: Request,
  env: ServiceBindings,
  subject: string,
  account: string | undefined,
  page: (content: string, title: string) => string,
  reply: Reply,
) {
  if (!account || !/^[0-9a-f]{32}$/.test(account))
    return reply("The Cloudflare deployment account is unavailable.", 503);
  if (request.method === "POST") return install(request, env, subject, account, page, reply);
  const sections = await Promise.all(targets.map(async ({ name, label }) => {
    const { configured } = await keyStore(env, name).status();
    return `<div><h3>${label}</h3><p>${configured ? "Key saved in Credentials" : "Key not yet generated"}</p>
<form action="${workspaceKeysPath}" method="post">
<input type="hidden" name="worker" value="${name}">
<p><label>Temporary Cloudflare API token for ${label} <input type="password" name="token" autocomplete="new-password" required></label></p>
<button>Install ${label} key</button>
</form></div>`;
  }));
  return reply(page(
    "<p>Run this after the Worker release finishes. Use a temporary token authorized to edit only that Worker. Credentials saves the generated key and sends it directly to Cloudflare.</p>" +
    sections.join("") + '<p><a href="/">Connected accounts</a></p>',
    "Workspace OIDC encryption keys",
  ), 200, "text/html; charset=utf-8", { referrerPolicy: "same-origin" });
}
