import { DurableObject, WorkerEntrypoint } from "cloudflare:workers";

type Scope = "read" | "write";
type Application = "metis-execution" | "metis-publisher";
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

function policy(env: ArtifactsBindings, application: Application, repository: string): Repository | undefined {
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
  protected abstract application: Application;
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
        try {
          if (grant.scope !== identity.target.scope || !grant.id || !grant.plaintext ||
              !Number.isFinite(expiresAt) || expiresAt <= Date.now() || expiresAt > identity.deadline) throw new Error();
          state.token = { id: grant.id, expiresAt };
          await this.record(state, "issued");
        } catch {
          await repo.revokeToken(grant.id).catch(() => {});
          return unavailable;
        }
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
