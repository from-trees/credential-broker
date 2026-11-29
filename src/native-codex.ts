import { DurableObject, WorkerEntrypoint } from "cloudflare:workers";
import { decodeJwt } from "jose";
import { keyring, type Envelope, type KeyBindings } from "./crypto";

type Mode = "enroll" | "run";
interface NativeState {
  version: number;
  identity?: string;
  savedAt?: number;
  cache?: Envelope;
  lease?: { id: string; expiresAt: number; mode: Mode };
  lastCommit?: { leaseId: string; digest: string };
}
const MAX_CACHE_BYTES = 64 * 1024;

function cacheIdentity(raw: string) {
  if (typeof raw !== "string" || raw.length > MAX_CACHE_BYTES ||
      new TextEncoder().encode(raw).length > MAX_CACHE_BYTES) throw new Error("invalid_native_cache");
  try {
    const cache = JSON.parse(raw);
    const tokens = cache.tokens;
    if ((cache.auth_mode !== undefined && cache.auth_mode !== "chatgpt") ||
        cache.OPENAI_API_KEY || cache.agent_identity || cache.personal_access_token ||
        ![tokens?.access_token, tokens?.refresh_token, tokens?.id_token, tokens?.account_id]
          .every((value) => typeof value === "string" && value.length > 0)) throw new Error();
    // The native CLI validates the original login. Read its saved identity only
    // to prevent a subsequent replacement from changing user or workspace.
    const subject = decodeJwt(tokens.id_token).sub;
    if (!subject) throw new Error();
    return JSON.stringify([subject, tokens.account_id]);
  } catch {
    throw new Error("invalid_native_cache");
  }
}

async function digest(raw: string) {
  return Array.from(new Uint8Array(await crypto.subtle.digest("SHA-256", new TextEncoder().encode(raw))),
    (byte) => byte.toString(16).padStart(2, "0")).join("");
}

export class NativeCodexCredential extends DurableObject<KeyBindings> {
  #queue: Promise<unknown> = Promise.resolve();

  protected leaseDuration() { return 20 * 60_000; }

  #exclusive<T>(operation: () => Promise<T>): Promise<T> {
    const pending = this.#queue.then(operation);
    this.#queue = pending.catch(() => undefined);
    return pending;
  }

  async #store(state: NativeState) {
    await this.ctx.storage.transaction(async (txn) => {
      await txn.put("native-codex", state);
      if (state.lease) await txn.setAlarm(state.lease.expiresAt);
      else await txn.deleteAlarm();
    });
  }

  async #read(): Promise<NativeState> {
    const state = (await this.ctx.storage.get<NativeState>("native-codex")) ?? { version: 0 };
    if (!state.lease || state.lease.expiresAt > Date.now()) return state;
    // The runner may have rotated the refresh token before it was lost. Never
    // give its pre-checkout copy to another runner on an ambiguous outcome.
    const expired = { ...state, lease: undefined, cache: undefined };
    await this.#store(expired);
    return expired;
  }

  async checkout(mode: Mode) {
    return this.#exclusive(async () => {
      if (mode !== "enroll" && mode !== "run") throw new Error("invalid_native_operation");
      const state = await this.#read();
      if (state.lease) return { kind: "busy" } as const;
      if (mode === "run" && !state.cache) return { kind: "reauthorize" } as const;
      if (mode === "enroll" && state.cache) return { kind: "already_enrolled" } as const;
      const keys = await keyring<string>(this.env);
      const auth = state.cache ? await keys.open(this.ctx.id.toString(), state.version, state.cache) : null;
      const lease = { id: crypto.randomUUID(), mode, expiresAt: Date.now() + this.leaseDuration() };
      await this.#store({ ...state, lease });
      return { kind: "granted", leaseId: lease.id, expiresAt: lease.expiresAt, auth } as const;
    });
  }

  async checkin(leaseId: string, auth: string) {
    return this.#exclusive(async () => {
      const state = await this.#read();
      if (state.lease?.id !== leaseId && state.lastCommit?.leaseId !== leaseId) return false;
      const identity = cacheIdentity(auth);
      const hash = await digest(auth);
      if (state.lastCommit?.leaseId === leaseId) return state.lastCommit.digest === hash;
      if (state.identity && identity !== state.identity) throw new Error("native_account_changed");
      const keys = await keyring<string>(this.env);
      const version = state.lastCommit?.digest === hash && state.cache?.keyId === keys.active
        ? state.version : state.version + 1;
      const cache = version === state.version ? state.cache! : await keys.seal(this.ctx.id.toString(), version, auth);
      await this.#store({ version, identity, savedAt: Date.now(), cache, lastCommit: { leaseId, digest: hash } });
      return true;
    });
  }

  async cancelEnrollment(leaseId: string) {
    return this.#exclusive(async () => {
      const state = await this.#read();
      if (state.lease?.id !== leaseId || state.lease.mode !== "enroll") return false;
      await this.#store({ ...state, lease: undefined });
      return true;
    });
  }

  async status() {
    return this.#exclusive(async () => {
      const state = await this.#read();
      const health = state.lease ? "leased" : state.cache ? "connected" : state.version ? "reauthorize" : "unconnected";
      return { health, version: state.version, savedAt: state.savedAt };
    });
  }

  async alarm() { await this.#exclusive(() => this.#read()); }
}

export interface NativeCodexBindings {
  NATIVE_CODEX?: DurableObjectNamespace<NativeCodexCredential>;
  NATIVE_CODEX_OWNER_SUBJECT?: string;
  ACCESS_ISSUER?: string;
}

export function nativeCredential(env: NativeCodexBindings, subject: string) {
  if (!subject || subject !== env.NATIVE_CODEX_OWNER_SUBJECT || !env.ACCESS_ISSUER) return undefined;
  return env.NATIVE_CODEX?.getByName(JSON.stringify([env.ACCESS_ISSUER, subject]));
}

// This RPC entry point is an explicit capability for the one trusted native
// runner. Only its supervisor should receive the service binding.
export class NativeCodexRunner extends WorkerEntrypoint<NativeCodexBindings> {
  #credential() {
    const credential = nativeCredential(this.env, this.env.NATIVE_CODEX_OWNER_SUBJECT ?? "");
    if (!credential) throw new Error("native_codex_runner_unconfigured");
    return credential;
  }

  async checkout(mode: Mode) { return this.#credential().checkout(mode); }
  async checkin(leaseId: string, auth: string) { return this.#credential().checkin(leaseId, auth); }
  async cancelEnrollment(leaseId: string) { return this.#credential().cancelEnrollment(leaseId); }
}
