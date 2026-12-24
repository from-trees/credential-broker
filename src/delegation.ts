import { DurableObject } from "cloudflare:workers";
import { keyring, type Envelope, type KeyBindings } from "./crypto";
import { permission, type Query, type Result } from "./observation";

export interface Scope {
  provider: string;
  account: string;
  permission: string;
  resources: string[];
}
export interface Grant extends Scope {
  id: string;
  credential: string;
  consumer: string;
  label: string;
}
interface RecordInfo {
  id: string;
  name: string;
  provider: string;
  account: string;
  version: number;
  expires?: number;
  verified: number;
}
type Stored = RecordInfo & { encrypted: Envelope };
type Config = { revision: number; records: Stored[]; grants: Grant[]; changedBy?: string };
type Event = {
  consumer: string;
  credential?: string;
  permission: string;
  operation: string;
  resources: string[];
  at: number;
  outcome: string;
  ms: number;
  count: number;
  reads: string[];
  version?: number;
};
export const workerId = (v: unknown): v is string =>
  typeof v === "string" &&
  /^[a-f0-9]{8}-?[a-f0-9]{4}-?[a-f0-9]{4}-?[a-f0-9]{4}-?[a-f0-9]{12}$/.test(v);
const label = (v: string) => /^[\w][\w .-]{0,63}$/.test(v);
const initial = (): Config => ({ revision: 0, records: [], grants: [] });
const match = (grant: Grant, consumer: string, scope: Scope) =>
  grant.consumer === consumer &&
  grant.account === scope.account &&
  grant.provider === scope.provider &&
  grant.permission === scope.permission &&
  scope.resources.some((r) => grant.resources.includes(r));

// The caller selects an installed capability, never a policy or a credential.
// Build one plan per distinct record, even for several disjoint grants.
export function authorize(
  config: Pick<Config, "records" | "grants">,
  consumer: string,
  scope: Scope,
) {
  const grants = config.grants.filter((g) => match(g, consumer, scope));
  const plans = config.records.flatMap((record) => {
    if (record.provider !== scope.provider || record.account !== scope.account) return [];
    const names = scope.resources.filter((n) =>
      grants.some((g) => g.credential === record.id && g.resources.includes(n)),
    );
    return names.length ? [{ record, names }] : [];
  });
  return { plans, denied: scope.resources.filter((n) => !plans.some((p) => p.names.includes(n))) };
}

// One named ServiceCredential per provider account. Each secret is sealed separately.
// The namespace is private to the broker. Only the owner route can change the catalog.
export abstract class DelegationStore extends DurableObject<KeyBindings> {
  private async config() {
    return (await this.ctx.storage.get<Config>("catalog")) ?? initial();
  }
  private owner(id: string) {
    return this.ctx.id.toString() + "/" + id;
  }
  async catalog() {
    const { records, grants, revision } = await this.config();
    return {
      records: records.map(({ encrypted, ...publicFields }) => publicFields),
      grants,
      revision,
      events: (await this.ctx.storage.get<Event[]>("history")) ?? [],
    };
  }
  async configure(account: string, actor: string, body: string) {
    const form = new URLSearchParams(body);
    const get = (name: string) => form.get(name) ?? "";
    const config = await this.config();
    if (String(config.revision) !== get("revision")) return 409;
    const action = get("action"),
      id = get("record");
    const record = config.records.find(
      (r) => r.id === id && r.account === account && r.provider === permission.provider,
    );
    if (id && !record) return 400;
    if (action === "save") {
      const name = get("name").trim(),
        token = get("key");
      if (
        !label(name) ||
        !permission.validToken(token) ||
        name.includes(token) ||
        (!record && config.records.length >= 16)
      )
        return 400;
      const status = await permission.verify(account, token);
      if (!status) return 422;
      const recordId = record?.id ?? crypto.randomUUID(),
        version = (record?.version ?? 0) + 1;
      const encrypted = await (
        await keyring<{ token: string }>(this.env)
      ).seal(this.owner(recordId), version, { token });
      config.records = config.records.filter((r) => r !== record);
      config.records.push({
        name,
        id: recordId,
        version,
        encrypted,
        provider: permission.provider,
        account,
        ...status,
      });
    } else if (action === "disconnect" && record) {
      config.records = config.records.filter((r) => r !== record);
      config.grants = config.grants.filter((g) => g.credential !== record.id);
    } else if (action === "revoke" && record) {
      const grant = config.grants.find((g) => g.credential === record.id && g.id === get("grant"));
      if (!grant) return 400;
      config.grants = config.grants.filter((g) => g !== grant);
    } else if (action === "grant" && record) {
      const consumer = get("consumer"),
        service = get("label").trim(),
        selected = [...new Set(form.getAll("resource"))];
      const scope = {
        provider: record.provider,
        account,
        permission: get("permission"),
        resources: selected,
      };
      if (
        !label(service) ||
        !workerId(consumer) ||
        scope.permission !== permission.name ||
        !selected.length ||
        selected.some((r) => !permission.resources.has(r)) ||
        config.grants.length >= 64
      )
        return 400;
      if (config.grants.some((g) => match(g, consumer, scope))) return 409;
      config.grants.push({
        ...scope,
        id: crypto.randomUUID(),
        consumer,
        label: service,
        credential: id,
      });
    } else return 400;
    return this.ctx.storage.transaction(async (tx) => {
      if (((await tx.get<Config>("catalog"))?.revision ?? 0) !== config.revision) return 409;
      await tx.put("catalog", { ...config, revision: config.revision + 1, changedBy: actor });
      return 303;
    });
  }
  async access(account: string, consumer: string | null, q: Query | null): Promise<Result> {
    const start = Date.now(),
      config = await this.config();
    const requested = q ? permission.requested(q) : [];
    const scope = {
      provider: permission.provider,
      account,
      permission: permission.name,
      resources: requested,
    };
    const events: Event[] = [];
    const log = (outcome: string, names: string[], r?: Stored, reads: string[] = []) =>
      events.push({
        at: Date.now(),
        consumer: consumer ?? "unverified",
        credential: r?.id,
        version: r?.version,
        operation: q?.operation ?? "invalid",
        permission: scope.permission,
        resources: names,
        ms: Date.now() - start,
        outcome,
        count: 1,
        reads,
      });
    const execute = async (): Promise<Result> => {
      if (!consumer || !q || !permission.operations.includes(q.operation))
        return { issue: "unauthorized" };
      if (!config.records.length) return { issue: "not_enrolled" };
      const { plans, denied } = authorize(config, consumer, scope);
      if (denied.length) log("unauthorized", denied);
      const results = await Promise.all(
        plans.map(({ record, names }) => {
          const batch = permission.subset(q, names);
          const run = async (): Promise<Result> => {
            if (record.expires && Date.now() >= record.expires) return { issue: "expired" };
            const { token } = await (
              await keyring<{ token: string }>(this.env)
            ).open(this.owner(record.id), record.version, record.encrypted);
            const result = await permission.execute(account, token, batch);
            if (record.expires && Date.now() >= record.expires) return { issue: "expired" };
            return result;
          };
          return run()
            .catch((): Result => ({ issue: "broker_unavailable" }))
            .then((result) => {
              log(result.issue ?? "ok", names, record, result.reads);
              return result;
            });
        }),
      );
      if (!results.length) return { issue: "unauthorized" };
      return permission.combine(q, results, denied.length > 0);
    };
    const result = await execute();
    if (!events.length) log(result.issue ?? "ok", requested);
    // Linearize completion against changes, including replacement while provider I/O was pending.
    return this.ctx.storage.transaction(async (tx) => {
      const changed = ((await tx.get<Config>("catalog"))?.revision ?? 0) !== config.revision;
      const history = (await tx.get<Event[]>("history")) ?? [];
      for (const event of events) {
        if (changed) event.outcome = "changed";
        const prior = history.findIndex(
          (e) =>
            e.consumer === event.consumer &&
            e.credential === event.credential &&
            e.version === event.version &&
            e.operation === event.operation &&
            e.outcome === event.outcome &&
            e.reads.join() === event.reads.join() &&
            e.resources.join() === event.resources.join() &&
            Math.floor(e.at / 300000) === Math.floor(event.at / 300000),
        );
        if (prior >= 0) event.count += history.splice(prior, 1)[0]!.count;
        history.unshift(event);
      }
      await tx.put("history", history.slice(0, 64));
      return changed ? { issue: "partial" as const } : result;
    });
  }
}
