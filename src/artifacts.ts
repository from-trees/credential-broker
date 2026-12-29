import type { ServiceBindings } from "./service-credential";
import { acceptLease } from "./lease";
import { DurableObject, WorkerEntrypoint } from "cloudflare:workers";

type Scope = "read" | "write";
type Application = "metis-execution" | "metis-publisher" | "codex-git";
type Repository = { binding: string; remote: string; scope: Scope; ttl: number };
type CredentialRequest = { taskId: string; repository: string; deadline: number };
type Identity = CredentialRequest & { application: Application; target: Repository };
type Event = { at: number; action: "issued" | "revoked" | "revocation_pending" | "expired" };
type Lease = {
  identity: Identity;
  token?: { id: string; expiresAt: number };
  closed: boolean;
  events: Event[];
};
type Denial = { kind: "denied" | "unavailable" | "closed" };
type Grant = Denial | { kind: "granted"; remote: string; token: string; scope: Scope; expiresAt: number };
const denied: Denial = { kind: "denied" };
const unavailable: Denial = { kind: "unavailable" };
const maxTaskMs = 3_600_000;
const retentionMs = 86_400_000;

export interface ArtifactsBindings {
  ARTIFACTS_POLICIES?: string;
  ARTIFACTS_LEASES: DurableObjectNamespace<ArtifactsLease>;
}

function binding(env: ArtifactsBindings, name: string): Artifacts | undefined {
  if (!/^ARTIFACTS_REPOS_[A-Z0-9_]+$/.test(name)) return;
  const value = (env as unknown as Record<string, Artifacts | undefined>)[name];
  return typeof value?.get === "function" ? value : undefined;
}
const repositoryPattern = /^[A-Za-z0-9][A-Za-z0-9._-]{0,127}\/[A-Za-z0-9][A-Za-z0-9._-]{0,127}$/;
const taskPattern = /^[a-f0-9]{8}(?:-[a-f0-9]{4}){3}-[a-f0-9]{12}$/;

function policy(env: ArtifactsBindings, application: Exclude<Application, "codex-git">, repository: string): Repository | undefined {
  try {
    if (!repositoryPattern.test(repository)) return;
    const applications = JSON.parse(env.ARTIFACTS_POLICIES ?? "{}");
    if (!Object.hasOwn(applications, application)) return;
    const repositories = applications[application];
    if (!Object.hasOwn(repositories, repository)) return;
    const row = repositories[repository];
    const ttl = row.ttl ?? 300;
    const url = new URL(row.remote);
    if (url.protocol !== "https:" || !/^[a-f0-9]{32}\.artifacts\.cloudflare\.net$/.test(url.hostname) ||
        url.href !== 'https://' + url.hostname + '/git/' + repository + '.git') return;
    if (!Number.isInteger(ttl) || ttl < 60 || ttl > 900 || !binding(env, row.binding)) return;
    const scope = row.scope ?? "read";
    if (scope !== "read" && !(scope === "write" && application === "metis-publisher")) return;
    return { binding: row.binding, remote: url.href, scope, ttl };
  } catch {
    return;
  }
}

export function artifactsHealth(env: ArtifactsBindings) {
  if (!env.ARTIFACTS_POLICIES) return "disabled";
  try {
    const applications = JSON.parse(env.ARTIFACTS_POLICIES);
    const entries = Object.entries(applications);
    return entries.length > 0 && entries.every(([application, repositories]) =>
      (application === "metis-execution" || application === "metis-publisher") &&
      repositories && typeof repositories === "object" && Object.keys(repositories).length > 0 &&
      Object.keys(repositories).every(repository => policy(env, application, repository)))
      ? "configured" : "misconfigured";
  } catch {
    return "misconfigured";
  }
}

abstract class ArtifactsApplication extends WorkerEntrypoint<ArtifactsBindings> {
  protected abstract application: Exclude<Application, "codex-git">;
  private lease(taskId: string) {
    return this.env.ARTIFACTS_LEASES.getByName(JSON.stringify([this.application, taskId]));
  }
  async allows(repository: string): Promise<boolean> {
    if (typeof repository !== "string") return false;
    const target = policy(this.env, this.application, repository);
    if (!target || (this.application === "metis-publisher" && target.scope !== "write")) return false;
    try {
      const artifacts = binding(this.env, target.binding);
      if (!artifacts) return false;
      using repo = await artifacts.get(repository.split("/")[1]!);
      return (await repo.info()).remote === target.remote;
    } catch {
      return false;
    }
  }
  async issue(request: CredentialRequest): Promise<Grant> {
    if (!request || typeof request.taskId !== "string" || !taskPattern.test(request.taskId) ||
        typeof request.repository !== "string" || !Number.isSafeInteger(request.deadline) ||
        request.deadline < Date.now() + 60_000 || request.deadline > Date.now() + maxTaskMs) return denied;
    const target = policy(this.env, this.application, request.repository);
    if (!target) return denied;
    try {
      return await this.lease(request.taskId).issue({
        taskId: request.taskId, repository: request.repository, deadline: request.deadline,
        application: this.application, target,
      });
    } catch {
      return unavailable;
    }
  }
  async close(taskId: string): Promise<{ kind: "closed" | "pending" | "denied" }> {
    if (typeof taskId !== "string" || !taskPattern.test(taskId)) return { kind: "denied" };
    try {
      return await this.lease(taskId).close();
    } catch {
      return { kind: "pending" };
    }
  }
}

// Service bindings grant RPC access under a fixed application identity. The
// default HTTP Worker has no route to these classes.
export class MetisArtifactsExecution extends ArtifactsApplication {
  protected application = "metis-execution" as const;
}
export class MetisArtifactsPublisher extends ArtifactsApplication {
  protected application = "metis-publisher" as const;
}

export class ArtifactsLease extends DurableObject<ArtifactsBindings> {
  private operations: Promise<unknown> = Promise.resolve();
  private serial<T>(run: () => Promise<T>): Promise<T> {
    const next = this.operations.then(run);
    this.operations = next.catch(() => {});
    return next;
  }

  private async record(state: Lease, action: Event["action"]) {
    state.events = [...state.events.slice(-31), { at: Date.now(), action }];
    await this.ctx.storage.put("lease", state);
    console.info(JSON.stringify({ provider: "artifacts", action, taskId: state.identity.taskId,
      application: state.identity.application, scope: state.identity.target.scope }));
  }

  private async revoke(state: Lease) {
    const token = state.token;
    if (!token) return true;
    if (token.expiresAt <= Date.now()) {
      delete state.token;
      await this.record(state, "expired");
      return true;
    }
    try {
      const artifacts = binding(this.env, state.identity.target.binding);
      if (!artifacts) throw new Error();
      using repo = await artifacts.get(state.identity.repository.split("/")[1]!);
      if ((await repo.info()).remote !== state.identity.target.remote) throw new Error();
      if (!await repo.revokeToken(token.id)) {
        const { tokens } = await repo.listTokens();
        if (!tokens.some(candidate => candidate.id === token.id && candidate.state === "revoked")) throw new Error();
      }
    } catch {
      await this.record(state, "revocation_pending");
      await this.ctx.storage.setAlarm(Math.min(Date.now() + 30_000, token.expiresAt));
      return false;
    }
    delete state.token;
    await this.record(state, "revoked");
    return true;
  }

  issue(identity: Identity): Promise<Grant> {
    return this.serial(async () => {
      let state = await this.ctx.storage.get<Lease>("lease");
      if (state?.closed || await this.ctx.storage.get("closed")) return { kind: "closed" };
      if (state && JSON.stringify(state.identity) !== JSON.stringify(identity)) return denied;
      const ttl = Math.min(identity.target.ttl, Math.floor((identity.deadline - Date.now() - 1000) / 1000));
      if (ttl < 60) return denied;
      if (!state) {
        state = { identity, closed: false, events: [] };
        await this.ctx.storage.put("lease", state);
        await this.ctx.storage.setAlarm(identity.deadline);
      }
      if (!await this.revoke(state)) return unavailable;
      await this.ctx.storage.setAlarm(identity.deadline);
      const artifacts = binding(this.env, identity.target.binding);
      if (!artifacts) return unavailable;
      try {
        using repo = await artifacts.get(identity.repository.split("/")[1]!);
        if ((await repo.info()).remote !== identity.target.remote) return denied;
        const grant = await repo.createToken(identity.target.scope, ttl);
        const expiresAt = Date.parse(grant.expiresAt);
        await acceptLease(
          { id: grant.id, value: grant.plaintext, scope: grant.scope, expiresAt },
          identity.target.scope,
          Math.min(identity.deadline, Date.now() + ttl * 1000),
          (id) => repo.revokeToken(id),
          async (id, expiresAt) => {
            state.token = { id, expiresAt };
            await this.record(state, "issued");
          },
        );
        return { kind: "granted", token: grant.plaintext, scope: grant.scope, expiresAt, remote: identity.target.remote };
      } catch {
        return unavailable;
      }
    });
  }

  close(): Promise<{ kind: "closed" | "pending" }> {
    return this.serial(async () => {
      const state = await this.ctx.storage.get<Lease>("lease");
      if (!state) {
        await this.ctx.storage.put("closed", true);
      } else {
        state.closed = true;
        await this.ctx.storage.put("lease", state);
        if (!await this.revoke(state)) return { kind: "pending" };
      }
      await this.ctx.storage.setAlarm(Date.now() + retentionMs);
      return { kind: "closed" };
    });
  }

  async alarm() {
    const state = await this.ctx.storage.get<Lease>("lease");
    if (!state || (state.closed && !state.token)) {
      await this.ctx.storage.deleteAll();
    } else {
      await this.close();
    }
  }
}

// A deployment can make a read target eligible, but only an owner can grant access.
export function gitTarget(env: ArtifactsBindings, repository: string) {
  const target = policy(env, "metis-execution", repository);
  if (target?.scope === "read") return { ...target, ttl: 60 };
}

export function gitRepositories(env: ArtifactsBindings) {
  const rows = JSON.parse(env.ARTIFACTS_POLICIES ?? "{}")?.["metis-execution"] ?? {};
  return Object.keys(rows).filter(name => gitTarget(env, name)).sort();
}

export function gitRegistration(env: ServiceBindings, repository: string) {
  return env.SERVICE_CREDENTIALS.getByName("codex-git/" + repository);
}

// Smart HTTP reads only. Never pass a caller-supplied URL, auth header or
// redirect to the Artifacts service. Each exchange owns an independent lease.
export async function artifactsGit(request: Request, env: ArtifactsBindings & ServiceBindings, ctx: ExecutionContext) {
  const failure = (status: number) => new Response(null, { status, headers: { "Cache-Control": "no-store" } });
  const url = new URL(request.url);
  const match = /^\/git\/([^/]+\/[^/]+)\.git\/(info\/refs|git-upload-pack)$/.exec(url.pathname);
  if (!match) return failure(404);
  const repository = match[1]!;
  const discover = match[2] === "info/refs";
  const suffix = discover ? "/info/refs?service=git-upload-pack" : "/git-upload-pack";
  if (url.pathname + url.search !== "/git/" + repository + ".git" + suffix ||
      request.method !== (discover ? "GET" : "POST") ||
      (!discover && request.headers.get("Content-Type") !== "application/x-git-upload-pack-request")) {
    return failure(404);
  }
  const application = "codex-git";
  const target = gitTarget(env, repository);
  const key = /^Bearer ([a-f0-9]{64})$/.exec(request.headers.get("Authorization") ?? "");
  if (!target || !key) return failure(404);
  const hash = await crypto.subtle.digest("SHA-256", new TextEncoder().encode(key[1]));
  const record = await gitRegistration(env, repository).current().catch(() => null);
  if (!record || record.remote !== target.remote || record.binding !== target.binding) return failure(404);
  const expected = record.clientSha256;
  if (!expected || !/^[a-f0-9]{64}$/.test(expected)) return failure(404);
  const bytes = Uint8Array.from(expected.match(/../g)!, pair => parseInt(pair, 16));
  const subtle = crypto.subtle as SubtleCrypto & { timingSafeEqual(a: ArrayBuffer, b: Uint8Array): boolean };
  if (!subtle.timingSafeEqual(hash, bytes)) return failure(404);

  const headers = new Headers({ "Accept-Encoding": "identity" });
  const protocol = request.headers.get("Git-Protocol");
  if (protocol === "version=2" || protocol === "version=1") headers.set("Git-Protocol", protocol);
  if (!discover) {
    headers.set("Content-Type", "application/x-git-upload-pack-request");
    const encoding = request.headers.get("Content-Encoding");
    if (encoding && encoding !== "gzip") return failure(415);
    if (encoding) headers.set("Content-Encoding", encoding);
  }

  const taskId = crypto.randomUUID();
  const lease = env.ARTIFACTS_LEASES.getByName(JSON.stringify([application, taskId]));
  try {
    const grant = await lease.issue({ taskId, application, repository, target, deadline: Date.now() + 120_000 });
    if (grant.kind !== "granted" || grant.scope !== "read") return failure(503);
    headers.set("Authorization", "Bearer " + grant.token);
    const response = await fetch(target.remote + suffix, {
      method: request.method, headers, body: request.body, redirect: "manual", cache: "no-store",
    });
    const type = discover ? "application/x-git-upload-pack-advertisement" : "application/x-git-upload-pack-result";
    if (response.status !== 200 || response.headers.get("Content-Type") !== type) {
      await response.body?.cancel();
      return failure(502);
    }
    return new Response(response.body, { headers: { "Content-Type": type, "Cache-Control": "no-store" } });
  } catch {
    return failure(502);
  } finally {
    // Authorization has completed by the time upstream returns headers.
    // The lease alarm also covers interrupted requests.
    ctx.waitUntil(lease.close());
  }
}
