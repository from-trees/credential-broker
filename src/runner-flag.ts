import { WorkerEntrypoint } from "cloudflare:workers";
import { authenticate, type AccessEnv } from "./service-access";
import { smallBody } from "./service-credential";
import { workerId } from "./delegation";
import { hexId } from "./deployment-policy";

export const runnerAdmin = "/v1/admin/runner-flag";
const key = "ci-runner-concurrency";
const audience = "https://credentials.from-trees.com/runner-flag/v1";
const store = (env: AccessEnv) =>
  env.SERVICE_CREDENTIALS.getByName("cabinitron/runner-flag");
const valid = (n: unknown): n is number =>
  typeof n === "number" && Number.isInteger(n) && n >= 1 && n <= 10;
const appId = (id: unknown): id is string =>
  typeof id === "string" && /^[a-zA-Z0-9_-]{1,80}$/.test(id);

async function api(
  account: string,
  app: string,
  token: string,
  flag: boolean,
  body?: object,
) {
  const response = await fetch(
    "https://api.cloudflare.com/client/v4/accounts/" +
      account +
      "/flagship/apps/" +
      app +
      (flag ? "/flags/" + key : ""),
    {
      method: body ? "PUT" : "GET",
      redirect: "manual",
      signal: AbortSignal.timeout(5000),
      headers: {
        Authorization: "Bearer " + token,
        "Content-Type": "application/json",
      },
      body: body ? JSON.stringify(body) : undefined,
    },
  );
  if (!response.ok) throw Error("Flagship unavailable");
  const data = await response.json<{
    success: boolean;
    result: Record<string, unknown>;
  }>();
  if (!data.success) throw Error("Flagship unavailable");
  return data.result;
}
function read(flag: Record<string, unknown>) {
  const { variations, default_variation, updated_at } = flag;
  if (
    flag.key !== key ||
    flag.enabled !== true ||
    !Array.isArray(flag.rules) ||
    flag.rules.length ||
    !variations ||
    typeof variations !== "object" ||
    Array.isArray(variations) ||
    !Object.values(variations).every(valid) ||
    typeof default_variation !== "string" ||
    !Object.hasOwn(variations, default_variation) ||
    typeof updated_at !== "string" ||
    !Number.isFinite(Date.parse(updated_at))
  )
    throw Error("Invalid global flag");
  return {
    value: (variations as Record<string, number>)[default_variation]!,
    revision: updated_at,
  };
}

// Dedicated audience and owner-enrolled Worker ID. No provider URL, app, key or rule in caller input.
export class RunnerFlag extends WorkerEntrypoint<AccessEnv> {
  async fetch(request: Request) {
    const deny = () =>
      Response.json({ issue: "unauthorized" }, { status: 403 });
    const account = this.env.DEPLOYMENT_ACCOUNT_ID;
    if (
      !hexId(account) ||
      request.url !== "https://credentials.internal/v1/runner-flag" ||
      request.method !== "POST" ||
      request.headers.get("Content-Type") !== "application/json"
    )
      return deny();
    try {
      const caller = await authenticate(account, request, audience);
      if (!caller) return deny();
      const q = JSON.parse((await smallBody(request)) ?? "null");
      const write = q?.operation === "set";
      if (
        !(write
          ? Object.keys(q).sort().join(",") ===
              "expected,operation,revision,value" &&
            valid(q.value) &&
            valid(q.expected) &&
            typeof q.revision === "string"
          : q?.operation === "read" && Object.keys(q).length === 1)
      )
        return deny();
      const saved = await store(this.env).current();
      if (
        !saved ||
        caller !== saved.worker ||
        !appId(saved.app) ||
        !saved.token
      )
        return deny();
      const { app, token } = saved;
      const flag = await api(account, app, token, true);
      const current = read(flag);
      if (!write) return Response.json(current);
      if (q.expected !== current.value || q.revision !== current.revision)
        return Response.json({ issue: "conflict" }, { status: 409 });
      if (q.value === current.value) return Response.json(current);
      // PUT replaces the entire definition. Preserve all editable fields and only switch the default.
      const { description, metadata, variations } = flag;
      const variation = Object.entries(variations as object).find(
        ([, v]) => v === q.value,
      )?.[0];
      const name = variation ?? "runners-" + q.value;
      if (!variation && Object.hasOwn(variations as object, name))
        throw Error("Variation changed");
      const updated = read(
        await api(account, app, token, true, {
          key,
          enabled: true,
          description,
          metadata,
          rules: [],
          default_variation: name,
          variations: { ...(variations as object), [name]: q.value },
        }),
      );
      if (updated.value !== q.value) throw Error("Update unconfirmed");
      return Response.json(updated);
    } catch {
      return Response.json({ issue: "unavailable" }, { status: 503 });
    }
  }
}

export async function manageRunnerFlag(
  request: Request,
  env: AccessEnv,
  actor: string,
  page: (body: string, title: string) => string,
) {
  const fail = (status: number) =>
    new Response("Unable to enroll runner flag. Check access and reload.", {
      status,
    });
  const credential = store(env);
  if (request.method === "POST") {
    const account = env.DEPLOYMENT_ACCOUNT_ID;
    if (
      !hexId(account) ||
      request.headers.get("Origin") !== new URL(request.url).origin ||
      request.headers.get("Content-Type")?.split(";")[0] !==
        "application/x-www-form-urlencoded"
    )
      return fail(403);
    const form = new URLSearchParams((await smallBody(request)) ?? "");
    const version = form.get("version") ?? "";
    if (!/^\d{1,12}$/.test(version)) return fail(400);
    let next = null;
    if (form.get("action") === "save") {
      const token = form.get("token"),
        worker = form.get("worker"),
        app = form.get("app");
      if (
        !workerId(worker) ||
        !appId(app) ||
        !token ||
        !/^[\w-]{20,512}$/.test(token)
      )
        return fail(400);
      const identity = await api(account, app, token, false);
      if (identity.id !== app || identity.name !== "Cabinitron")
        return fail(400);
      next = { token, worker, app };
    } else if (form.get("action") !== "disconnect") return fail(400);
    if (!(await credential.replace(Number(version), next, actor)))
      return fail(409);
    return new Response(null, {
      status: 303,
      headers: { Location: runnerAdmin, "Cache-Control": "no-store" },
    });
  }
  const { version, configured } = await credential.status();
  const hidden = '<input type="hidden" name="version" value="' + version + '">';
  return page(
    "<p>Cabinitron · ci-runner-concurrency · " +
      (configured ? "Configured" : "Awaiting enrollment") +
      "</p>" +
      "<p>Grant only the deployed cabinitron-review Worker access. Use Flagship Read and Write restricted to the Cabinitron app. Enrollment checks app identity without editing flags.</p>" +
      '<form method="post">' +
      hidden +
      '<p><label>Review Worker ID <input name="worker" required></label></p><p><label>Flagship app ID <input name="app" required></label></p><p><label>App token <input type="password" name="token" autocomplete="new-password" required></label></p><button name="action" value="save">Save credential</button></form>' +
      (configured
        ? '<form method="post">' +
          hidden +
          '<button name="action" value="disconnect">Disconnect</button></form>'
        : "") +
      '<a href="/">Connected accounts</a>',
    "CI runner access",
  );
}
