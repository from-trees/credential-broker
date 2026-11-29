import { DurableObject } from "cloudflare:workers";
import { keyring, type Envelope, type KeyBindings } from "./crypto";
import { providerFor, type Provider, type Tokens } from "./provider";

const MINUTE = 60_000;
const MAX_RETRIES = 5;
type Health = "connected" | "retrying" | "reauthorize" | "disconnected";
type EventName = "connected" | "renewed" | "renewal_deferred" | "reauthorize" | "revoked" | "revocation_unconfirmed";
interface RecordState {
  provider: string;
  accountLabel: string;
  applications: string[];
  health: Health;
  version: number;
  attempts: number;
  expiresAt?: number;
  nextAt?: number;
  renewedAt?: number;
  pending?: "renew" | "revoke";
  encrypted?: Envelope;
  events: { at: number; event: EventName }[];
}
const publicStatus = (state: RecordState) => ({
  provider: state.provider, accountLabel: state.accountLabel, health: state.health,
  version: state.version, applications: state.applications, expiresAt: state.expiresAt,
  nextAt: state.nextAt, renewedAt: state.renewedAt, events: state.events,
});

export class Credential extends DurableObject<KeyBindings> {
  private queue: Promise<unknown> = Promise.resolve();

  protected provider(id: string): Provider | undefined {
    return providerFor(id);
  }

  private exclusive<T>(operation: () => Promise<T>): Promise<T> {
    const result = this.queue.then(operation);
    this.queue = result.catch(() => undefined);
    return result;
  }

  private async write(state: RecordState, event?: EventName) {
    const next = event
      ? { ...state, events: [...state.events.slice(-39), { at: Date.now(), event }] }
      : state;
    await this.ctx.storage.transaction(async (txn) => {
      await txn.put("credential", next);
      if (next.nextAt) await txn.setAlarm(next.nextAt);
      else await txn.deleteAlarm();
    });
  }

  private async read() {
    const state = await this.ctx.storage.get<RecordState>("credential");
    // With the serialization queue held, a surviving marker can only come from
    // an interrupted request. A rotating token has no safe replay guarantee.
    if (!state?.pending) return state;
    const revocation = state.pending === "revoke";
    const failed: RecordState = {
      ...state, pending: undefined, health: revocation ? "disconnected" : "reauthorize",
      encrypted: undefined, nextAt: undefined, expiresAt: undefined,
    };
    if (revocation) failed.applications = [];
    await this.write(failed, revocation ? "revocation_unconfirmed" : "reauthorize");
    return this.ctx.storage.get<RecordState>("credential");
  }

  protected async storeEnrollment(provider: string, accountLabel: string, applications: string[], tokens: Tokens) {
    await this.exclusive(async () => {
      if (!this.provider(provider)) throw new Error("provider_unavailable");
      const existing = await this.read();
      if (existing?.encrypted) throw new Error("disconnect_first");
      const version = (existing?.version ?? 0) + 1;
      const encrypted = await (await keyring(this.env)).seal(this.ctx.id.toString(), version, tokens);
      await this.write({
        provider, accountLabel, applications: [...applications], health: "connected", version,
        encrypted, attempts: 0, expiresAt: tokens.expiresAt, nextAt: tokens.refreshAfter,
        events: existing?.events ?? [],
      }, "connected");
    });
  }

  async status() {
    return this.exclusive(async () => {
      const state = await this.read();
      return state ? publicStatus(state) : null;
    });
  }

  private async renew(state: RecordState, provider: Provider) {
    const keys = await keyring(this.env);
    const owner = this.ctx.id.toString();
    const tokens = await keys.open(owner, state.version, state.encrypted!);
    // Commit the watchdog before the outbound request. The replacement and next
    // alarm commit together. Storage retries never repeat the provider request.
    await this.write({ ...state, pending: "renew", nextAt: Date.now() + MINUTE });
    let result;
    try {
      result = await provider.renew(tokens, AbortSignal.timeout(15_000));
    } catch {
      result = { kind: "reauthorize" } as const;
    }
    const now = Date.now();
    if (result.kind === "renewed") {
      const version = state.version + 1;
      const encrypted = await keys.seal(owner, version, result.tokens);
      await this.write({
        ...state, version, encrypted, health: "connected", attempts: 0, renewedAt: now,
        expiresAt: result.tokens.expiresAt, nextAt: result.tokens.refreshAfter,
      }, "renewed");
    } else if (result.kind === "retry" && state.attempts < MAX_RETRIES) {
      const attempts = state.attempts + 1;
      await this.write({
        ...state, attempts, health: "retrying", nextAt: now + MINUTE * 2 ** (attempts - 1),
      }, "renewal_deferred");
    } else {
      await this.write({
        ...state, health: "reauthorize", encrypted: undefined, expiresAt: undefined, nextAt: undefined,
      }, "reauthorize");
    }
  }

  async alarm() {
    await this.exclusive(async () => {
      const state = await this.read();
      if (!state?.encrypted || !state.nextAt || state.nextAt > Date.now()) return;
      const provider = this.provider(state.provider);
      if (!provider) throw new Error("provider_unavailable");
      await this.renew(state, provider);
    });
  }

  async access(application: string) {
    return this.exclusive(async () => {
      let state = await this.read();
      if (!state?.applications.includes(application)) return { kind: "denied" } as const;
      if (!state.encrypted || !this.provider(state.provider)) return { kind: "unavailable" } as const;
      if (state.nextAt && state.nextAt <= Date.now()) {
        await this.renew(state, this.provider(state.provider)!);
        state = await this.read();
      }
      if (!state?.encrypted || !state.expiresAt || state.expiresAt <= Date.now()) {
        return { kind: "unavailable" } as const;
      }
      const tokens = await (await keyring(this.env)).open(this.ctx.id.toString(), state.version, state.encrypted);
      return {
        kind: "granted", accessToken: tokens.accessToken, expiresAt: tokens.expiresAt, version: state.version,
      } as const;
    });
  }

  async disconnect() {
    return this.exclusive(async () => {
      const state = await this.read();
      if (!state || state.health === "disconnected") return;
      const provider = this.provider(state.provider);
      let revoked = false;
      if (state.encrypted && provider) {
        const tokens = await (await keyring(this.env)).open(this.ctx.id.toString(), state.version, state.encrypted);
        await this.write({ ...state, pending: "revoke", nextAt: Date.now() + MINUTE });
        revoked = await provider.revoke(tokens, AbortSignal.timeout(15_000)).catch(() => false);
      }
      await this.write({
        ...state, health: "disconnected", encrypted: undefined, expiresAt: undefined,
        nextAt: undefined, applications: [],
      }, revoked ? "revoked" : "revocation_unconfirmed");
    });
  }
}
