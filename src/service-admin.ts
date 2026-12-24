import { smallBody } from "./service-credential";
import { accounts, directory, type AccessEnv } from "./service-access";

import { resources, observation } from "./observation";

export const servicesPath = "/v1/admin/services";
const stamp = (t: number) => new Date(t).toISOString().slice(0, 16).replace("T", " ") + " UTC";
export async function manageServices(
  request: Request,
  env: AccessEnv,
  subject: string,
  page: (text: string, title: string, extra?: string) => string,
  reply: (
    text: string,
    status?: number,
    type?: string,
    options?: { referrerPolicy: "same-origin" },
  ) => Response,
) {
  const targets = accounts(env);
  const alias = new URL(request.url).searchParams.get("account") ?? "primary";
  const account = targets.get(alias);
  if (!account) return reply("Unknown account", 404);
  const path = servicesPath + "?account=" + alias;
  const store = directory(env, account);
  if (request.method === "POST") {
    if (request.headers.get("Origin") !== new URL(request.url).origin)
      return reply("Access denied", 403);
    if (request.headers.get("Content-Type")?.split(";")[0] !== "application/x-www-form-urlencoded")
      return reply("Expected a form", 415);
    const body = await smallBody(request);
    if (!body) return reply("Invalid form", 400);
    const status = await store.configure(account, subject, body);
    if (status === 303)
      return new Response(null, {
        status,
        headers: { Location: path, "Cache-Control": "no-store" },
      });
    return reply(
      status === 409
        ? "Reload and check for overlapping grants or edits."
        : status === 422
          ? "Cloudflare could not confirm an active account token. Check the account and expiration."
          : "Check names, Worker ID and resource selection.",
      status,
    );
  }
  const { records, revision, grants, events } = await store.catalog();
  const form = (
    id: string,
    action: string,
    body: string,
    button: string,
  ) => `<form method="post" action="${path}">
 <input type="hidden" name="revision" value="${revision}"><input type="hidden" name="record" value="${id}">
 ${body}<button name="action" value="${action}">${button}</button></form>`;
  const save = (id = "", name = "") =>
    form(
      id,
      "save",
      `<p><label>Credential name<br><input required maxlength="64" name="name" value="${name}" placeholder="Infrastructure observer"></label></p>
 <p><label>Cloudflare account token<br><input required type="password" autocomplete="new-password" name="key"></label></p>`,
      id ? "Replace credential" : "Enroll credential",
    );
  const cards = records
    .map((r) => {
      const access = grants.filter((g) => g.credential === r.id);
      const last = events.find(
        (e) =>
          e.credential === r.id &&
          e.version === r.version &&
          e.outcome !== "unauthorized" &&
          e.outcome !== "changed",
      );
      const verified = [
        ...new Set(
          events
            .filter(
              (e) => e.credential === r.id && e.version === r.version && e.outcome !== "changed",
            )
            .flatMap((e) => e.reads),
        ),
      ];
      const health =
        r.expires && r.expires <= Date.now()
          ? "Expired"
          : last?.outcome === "ok"
            ? "Last read succeeded"
            : last
              ? last.outcome.replaceAll("_", " ")
              : "Awaiting first read";
      return `<section class="services"><h2>${r.name}</h2><p>${health} · ${r.expires ? "Expires " + stamp(r.expires) : "No expiration reported"}</p>
   <p>Token verified active on ${stamp(r.verified)} · Version ${r.version}</p><p>Credential ID · ${r.id}</p>
   <p>Recent successful Cloudflare reads · ${verified.join(", ") || "None recorded"}</p>
   <h3>Authorized services</h3>${
     access.length
       ? access
           .map(
             (
               g,
             ) => `<p><strong>${g.label}</strong> · ${g.permission}<br>Worker ID · ${g.consumer}<br>${g.resources.join(", ")}</p>
   <details><summary>Manage grant</summary>${form(r.id, "revoke", '<input type="hidden" name="grant" value="' + g.id + '">', "Revoke grant")}</details>`,
           )
           .join("")
       : "<p>No active grants</p>"
   }
   <details><summary>Grant access</summary>${form(
     r.id,
     "grant",
     `<p><label>Service name<br><input required name="label" maxlength="64" placeholder="cabinitron-review"></label></p>
   <p><label>Deployed Worker ID<br><input required name="consumer"></label></p>
   <p><label>Permission set<br><select name="permission"><option value="${observation}">Deployment observation</option></select></label></p>
   <p>Choose Workers. Each includes its listed container applications and instances.</p>
   ${[...resources].map(([name, apps]) => `<p><label><input type="checkbox" name="resource" value="${name}"> ${name}</label>${apps.length ? "<br><small>" + apps.join(", ") + "</small>" : ""}</p>`).join("")}`,
     "Grant access",
   )}</details>
   <details><summary>Replace or disconnect</summary><p>Replacement keeps all listed grants. Disconnect removes these grants and the saved token. Revoke the old token at Cloudflare too.</p>${save(r.id, r.name)}${form(r.id, "disconnect", "", "Disconnect credential")}</details></section>`;
    })
    .join("");
  const history = events
    .slice(0, 20)
    .map(
      (e) =>
        `<p><strong>${e.outcome.replaceAll("_", " ")}</strong> · ${stamp(e.at)} · ${e.ms} ms · ${e.count} requests<br>Worker · ${e.consumer}<br>${e.permission} · ${e.operation} · ${e.resources.join(", ")}<br>Credential · ${e.credential ?? "None"}${e.version ? " v" + e.version : ""}</p>`,
    )
    .join("");
  const intro = `<p><a href="/">Connected accounts</a></p><p>Cloudflare · ${alias} · ${account}</p><p>${[
    ...targets.keys(),
  ]
    .filter((a) => a !== alias)
    .map((a) => `<a href="${servicesPath}?account=${a}">Switch to ${a}</a>`)
    .join(" · ")}</p>
 <p>Required permissions · Workers Scripts Read and Workers Containers Read. Choose only these two when creating the token. Cloudflare verifies token status. Successful reads confirm access to those operations. The full token policy is unverified.</p>
 <p>The broker permits read-only deployment observation for explicitly granted Workers.</p>
 ${records.length ? "<details><summary>Enroll another credential</summary>" + save() + "</details>" : save()}`;
  return reply(
    page(
      intro,
      "Service credentials",
      cards +
        `<section class="services"><h2>Recent requests</h2>${history || "<p>No requests yet</p>"}</section>`,
    ),
    200,
    "text/html; charset=utf-8",
    { referrerPolicy: "same-origin" },
  );
}
