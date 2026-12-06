import {
  deploymentAdmin,
  parsePolicies,
  policyStore,
  provisioner,
} from "./deployment-policy";
import { smallBody, type ServiceBindings } from "./service-credential";

const escape = (s: string) =>
  s.replaceAll("&", "&amp;").replaceAll("<", "&lt;").replaceAll(">", "&gt;");
type Reply = (
  text: string,
  status?: number,
  type?: string,
  options?: { referrerPolicy: "same-origin" },
) => Response;

export async function manageDeployments(
  request: Request,
  env: ServiceBindings,
  subject: string,
  page: (content: string, title: string) => string,
  reply: Reply,
) {
  const key = provisioner(env),
    policies = policyStore(env);
  if (request.method === "POST") {
    if (request.headers.get("Origin") !== new URL(request.url).origin)
      return reply("Access denied", 403);
    if (
      request.headers.get("Content-Type")?.split(";")[0] !==
      "application/x-www-form-urlencoded"
    )
      return reply("Expected a form", 415);
    const body = await smallBody(request, 65536);
    if (!body) return reply("Invalid form", 400);
    const form = new URLSearchParams(body),
      action = form.get("action"),
      version = form.get("version") || "";
    if (!/^\d{1,12}$/.test(version)) return reply("Invalid version", 400);
    let saved;
    if (action === "save-key" || action === "disable-key") {
      const secret = form.get("key") || "";
      if (action === "save-key" && !/^[A-Za-z0-9_-]{20,512}$/.test(secret))
        return reply("Invalid provisioning credential", 400);
      saved = await key.replace(
        Number(version),
        action === "save-key" ? { key: secret } : null,
        subject,
      );
    } else if (action === "save-policies") {
      let config;
      try {
        config = parsePolicies(form.get("policies") || "");
      } catch {
        return reply(
          "Invalid repository policies. Check IDs, workflow paths and Cloudflare rules.",
          400,
        );
      }
      saved = await policies.replace(
        Number(version),
        { policies: JSON.stringify(config) },
        subject,
      );
    } else return reply("Invalid action", 400);
    if (!saved)
      return reply("Configuration changed. Reload before saving.", 409);
    return new Response(null, {
      status: 303,
      headers: { Location: deploymentAdmin, "Cache-Control": "no-store" },
    });
  }
  const [keyStatus, policyStatus] = await Promise.all([
    key.status(),
    policies.status(),
  ]);
  // A concurrent write after this revision makes the submitted edit fail closed.
  const config = await policies.current();
  const revision = (v: number) =>
    `<input type="hidden" name="version" value="${v}">`;
  const form = (v: number, body: string) =>
    `<form action="${deploymentAdmin}" method="post">${revision(v)}${body}</form>`;
  const content =
    `<p>Cloudflare provisioning credential: ${keyStatus.configured ? "configured" : "awaiting enrollment"}</p>` +
    form(
      keyStatus.version,
      '<label>Cloudflare provisioning token <input type="password" name="key" autocomplete="new-password" required></label> <button name="action" value="save-key">Save credential</button>',
    ) +
    (keyStatus.configured
      ? form(
          keyStatus.version,
          '<button name="action" value="disable-key">Remove credential</button>',
        )
      : "") +
    form(
      policyStatus.version,
      `<p><label>Repository deployment policies (JSON)<br><textarea name="policies" rows="14" style="width:100%">${escape(JSON.stringify(JSON.parse(config?.policies || "[]"), null, 2))}</textarea></label></p><button name="action" value="save-policies">Save policies</button>`,
    ) +
    '<p><a href="/">Connected accounts</a></p>';
  return reply(
    page(content, "GitHub deployments"),
    200,
    "text/html; charset=utf-8",
    { referrerPolicy: "same-origin" },
  );
}
