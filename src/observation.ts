// A resource is a Worker and exactly these associated application names.
// Do not infer membership from a prefix or accept a provider path.
export const resources = new Map([
  ["cabinitron", []],
  ["cabinitron-ci", ["cabinitron-ci-sandbox"]],
  [
    "cabinitron-review",
    [
      "cabinitron-review-symbolsandbox",
      "cabinitron-review-repairsandbox",
      "cabinitron-review-sandbox",
    ],
  ],
  [
    "cabinitron-release",
    [
      "cabinitron-release-emergencybuild",
      "cabinitron-release-emergencyupload",
      "cabinitron-release-sandbox",
      "cabinitron-release-westernreleasesandbox",
      "cabinitron-release-previewsandbox",
    ],
  ],
]);
export const observation = "deployment-observation";
export const permission = {
  provider: "cloudflare",
  name: observation,
  mode: "execute",
  operations: ["snapshot", "instances"],
  resources,
  validToken: (v: string) => /^[a-zA-Z0-9_-]{20,512}$/.test(v),
  verify,
  execute: observe,
  requested: (q: Query) => (q.operation === "instances" ? [q.name] : q.workers.map((w) => w.name)),
  subset: (q: Query, names: string[]): Query =>
    q.operation === "instances"
      ? q
      : { ...q, workers: q.workers.filter((w) => names.includes(w.name)) },
  combine(q: Query, results: Result[], denied: boolean): Result {
    if (q.operation === "instances") {
      const { reads, ...page } = results[0]!;
      return page;
    }
    const retryAt = Math.max(...results.map((r) => r.retryAt ?? 0));
    return {
      workers: results.flatMap((r) => r.workers ?? []),
      apps: results.some((r) => r.apps) ? results.flatMap((r) => r.apps ?? []) : undefined,
      issue: retryAt
        ? "rate_limited"
        : (results.find((r) => r.issue)?.issue ?? (denied ? "unauthorized" : undefined)),
      retryAt,
    };
  },
} as const;
type WorkerQuery = { name: string; known: string[] };
export type Query =
  | { operation: "snapshot"; workers: WorkerQuery[] }
  | { operation: "instances"; name: string; app: string; actor: string; cursor: string };
const uuid = (v: unknown): v is string =>
  typeof v === "string" && /^[a-f0-9]{8}(?:-[a-f0-9]{4}){3}-[a-f0-9]{12}$/.test(v);
const actorId = (v: unknown): v is string => typeof v === "string" && /^[a-f0-9]{64}$/.test(v);
const pageToken = (v: unknown): v is string =>
  typeof v === "string" && /^[a-zA-Z0-9._~+/=-]{0,1024}$/.test(v);
const exact = (v: object, keys: string) =>
  v && typeof v === "object" && !Array.isArray(v) && Object.keys(v).sort().join(",") === keys;
export function parseQuery(raw: string): Query | null {
  try {
    const q = JSON.parse(raw);
    if (
      q.operation === "snapshot" &&
      exact(q, "operation,workers") &&
      Array.isArray(q.workers) &&
      q.workers.length > 0 &&
      q.workers.length <= resources.size &&
      q.workers.every(
        (w: WorkerQuery) =>
          exact(w, "known,name") &&
          resources.has(w.name) &&
          Array.isArray(w.known) &&
          w.known.length <= 2 &&
          w.known.every(uuid),
      ) &&
      new Set(q.workers.map((w: WorkerQuery) => w.name)).size === q.workers.length
    )
      return q;
    if (
      q.operation === "instances" &&
      exact(q, "actor,app,cursor,name,operation") &&
      resources.has(q.name) &&
      uuid(q.app) &&
      pageToken(q.cursor) &&
      (q.actor === "" || (!q.cursor && actorId(q.actor)))
    )
      return q;
  } catch {}
  return null;
}
export type Failure =
  | "not_enrolled"
  | "unauthorized"
  | "expired"
  | "permissions"
  | "broker_unavailable"
  | "provider_unavailable"
  | "rate_limited"
  | "partial";
export type Result = {
  issue?: Failure;
  reads?: string[];
  retryAt?: number;
  workers?: unknown[];
  apps?: unknown[];
  items?: unknown[];
  next?: string;
};
const safe = (v: unknown) => (typeof v === "string" && /^[\w. -]{1,128}$/.test(v) ? v : undefined);
const date = (v: unknown) =>
  typeof v === "string" && Number.isFinite(Date.parse(v)) ? new Date(v).toISOString() : undefined;
const image = (v: unknown) =>
  typeof v === "string" && /^[a-z0-9._:/-]{1,512}(@sha256:[a-f0-9]{64})?$/i.test(v) ? v : undefined;
const count = (v: unknown) => (typeof v === "number" && Number.isSafeInteger(v) ? v : undefined);
const bindingTypes = new Set([
  "d1",
  "durable_object_namespace",
  "service",
  "workflow",
  "queue",
  "kv_namespace",
  "r2_bucket",
  "analytics_engine",
  "assets",
  "artifacts",
  "ratelimit",
  "flagship",
  "browser",
  "ai",
  "oidc_token",
]);
function retry(value: string | null) {
  const seconds =
    value && /^\d+$/.test(value) ? Number(value) : (Date.parse(value ?? "") - Date.now()) / 1000;
  return Date.now() + 1000 * Math.min(900, Math.max(30, seconds || 60));
}
async function verify(account: string, token: string) {
  const response = await fetch(
    "https://api.cloudflare.com/client/v4/accounts/" + account + "/tokens/verify",
    {
      redirect: "manual",
      signal: AbortSignal.timeout(5000),
      headers: { Authorization: "Bearer " + token },
    },
  );
  if (response.status === 401 || response.status === 403) return null;
  if (!response.ok) throw Error("Token verification unavailable");
  const data = await response.json<{
    success: boolean;
    result?: { status: string; expires_on?: string };
  }>();
  if (data?.success !== true || data.result?.status !== "active") return null;
  const expires = data.result.expires_on ? Date.parse(data.result.expires_on) : undefined;
  if (expires !== undefined && (!Number.isFinite(expires) || expires <= Date.now())) return null;
  return { expires, verified: Date.now() };
}

// One adapter per authorized credential per request. No shared bearer or response cache.
export async function observe(account: string, key: string, q: Query): Promise<Result> {
  let issue: Failure | undefined,
    retryAt = 0;
  const reads = new Set<string>();
  const read = async (path: string) => {
    if (retryAt) throw Error();
    const r = await fetch("https://api.cloudflare.com/client/v4/accounts/" + account + path, {
      method: "GET",
      redirect: "manual",
      signal: AbortSignal.timeout(5000),
      headers: { Authorization: "Bearer " + key },
    });
    if (!r.ok) {
      if (r.status === 429) retryAt = Math.max(retryAt, retry(r.headers.get("retry-after")));
      if (r.status === 401) issue = "expired";
      if (r.status === 403 && !issue) issue = "permissions";
      throw Error();
    }
    const data = await r.json<{
      success: boolean;
      result: any;
      result_info?: { next_page_token?: string };
    }>();
    if (data?.success !== true || !data.result) throw Error();
    reads.add(
      path.startsWith("/workers/")
        ? path.includes("/versions/")
          ? "versions"
          : "deployments"
        : path.includes("/instances")
          ? "instances"
          : "applications",
    );
    return data;
  };
  const worker = async ({ name, known }: WorkerQuery) => {
    const root = "/workers/scripts/" + name;
    const active = (await read(root + "/deployments")).result.deployments[0];
    const parts: { version_id: string; percentage: number }[] = active.versions;
    if (
      !Array.isArray(parts) ||
      !parts.length ||
      parts.length > 2 ||
      parts.some(
        (v) =>
          !uuid(v.version_id) ||
          !Number.isFinite(v.percentage) ||
          v.percentage <= 0 ||
          v.percentage > 100,
      ) ||
      Math.abs(parts.reduce((s, v) => s + v.percentage, 0) - 100) > 0.001 ||
      new Set(parts.map((v) => v.version_id)).size !== parts.length
    )
      throw Error();
    const versions = await Promise.all(
      parts.map(async ({ version_id: id, percentage }) => {
        if (known.includes(id)) return { id, percentage };
        const detail = (await read(root + "/versions/" + id)).result;
        const tag = detail.annotations?.["workers/tag"],
          runtime = detail.resources?.script_runtime;
        return {
          id,
          percentage,
          head: typeof tag === "string" && /^[a-f0-9]{40}$/.test(tag) ? tag : null,
          compatibility: date(runtime?.compatibility_date)?.slice(0, 10),
          flags: runtime?.compatibility_flags?.filter((f: unknown) => safe(f)),
          bindings: (detail.resources?.bindings ?? [])
            .flatMap((b: { name: string; type: string }) =>
              safe(b.name) && bindingTypes.has(b.type) ? [b.type + " · " + b.name] : [],
            )
            .sort(),
        };
      }),
    );
    return {
      name,
      id: safe(active.id),
      source: safe(active.source),
      created: date(active.created_on),
      versions,
      checked: Date.now(),
    };
  };
  async function apps(names: string[]) {
    const allowed = new Set(names.flatMap((n) => resources.get(n)!));
    const rows = [];
    if (!allowed.size) return [];
    let cursor = "";
    for (let page = 0; page < 5; page++) {
      const data = await read(
        "/containers/applications?per_page=100" +
          (cursor ? "&page_token=" + encodeURIComponent(cursor) : ""),
      );
      for (const a of data.result) {
        if (!allowed.has(a.name) || !uuid(a.id)) continue;
        rows.push({
          name: a.name,
          id: a.id,
          image: image(a.configuration?.image ?? a.defaults?.image),
          active: count(a.health?.instances?.active ?? a.health?.instances?.running),
          updated: date(a.updated_at),
          rollout: safe(a.active_rollout_id),
          health: safe(a.health?.summary ?? a.health?.status),
          checked: Date.now(),
        });
      }
      cursor = data.result_info?.next_page_token ?? "";
      if (!cursor) return rows;
      if (!pageToken(cursor)) throw Error();
    }
    throw Error();
  }
  async function run(): Promise<Result> {
    if (q.operation === "snapshot") {
      const [workers, applications] = await Promise.all([
        Promise.all(q.workers.map((w) => worker(w).catch(() => null))),
        apps(q.workers.map((w) => w.name)).catch(() => undefined),
      ]);
      const missing = q.workers.some((w) =>
        resources.get(w.name)!.some((name) => !applications?.some((a) => a.name === name)),
      );
      return {
        workers: workers.filter(Boolean),
        apps: applications,
        issue:
          workers.includes(null) || !applications
            ? "provider_unavailable"
            : missing
              ? "partial"
              : undefined,
      };
    }
    // Validate the live name-to-ID mapping under this grant before either instance read.
    if (!(await apps([q.name])).some((a) => a.id === q.app)) return { issue: "unauthorized" };
    const path = "/containers/applications/" + q.app;
    const data = await read(
      path +
        (q.actor
          ? "/instances/" + q.actor
          : "/instances-v2?per_page=20" +
            (q.cursor ? "&page_token=" + encodeURIComponent(q.cursor) : "")),
    );
    const items = (q.actor ? [data.result] : data.result)
      .filter(
        (i: any) => i.application_id === q.app && actorId(i.id) && (!q.actor || i.id === q.actor),
      )
      .map((i: any) => ({
        id: i.id,
        state: safe(i.status?.state) ?? "unknown",
        image: image(i.image),
        location: safe(i.location?.name),
        region: safe(i.location?.region),
        started: date(i.started_at),
        updated: date(i.status?.updated_at),
        exit: count(i.status?.exit_code ?? i.last_termination?.exit_code),
        reason: safe(
          i.last_termination?.runtime_reason ?? i.last_termination?.requested_stop_reason,
        ),
        stopped: date(i.last_termination?.stopped_at),
      }));
    const next = data.result_info?.next_page_token;
    return { items, next: pageToken(next) ? next : undefined };
  }
  const output: Result = await run().catch(() => ({ issue: "provider_unavailable" as const }));
  // A revoked token can return the same 403 as a missing read permission.
  if (issue === "permissions" && !retryAt) {
    try {
      if (!(await verify(account, key))) issue = "expired";
    } catch {
      issue = "provider_unavailable";
    }
  }
  // Even a provider echoing the bearer in a projected string must fail closed.
  if (JSON.stringify(output).includes(key)) return { issue: "provider_unavailable" };
  return {
    ...output,
    reads: [...reads].sort(),
    issue: retryAt ? "rate_limited" : (issue ?? output.issue),
    retryAt,
  };
}
