import { DurableObject, WorkerEntrypoint } from "cloudflare:workers";
import { decodeJwt } from "jose";
import { keyring, type Envelope, type KeyBindings } from "./crypto";

type Mode = "enroll" | "run";
interface NativeEnvironment extends KeyBindings { NATIVE_CODEX_CONSOLE?: string; }
const enrollmentFailures = [
  "device_login_disabled", "timed_out", "provider_rejected", "connection_failed", "login_failed", "runner_unavailable", "cache_rejected", "exchange_failed",
] as const;
type EnrollmentFailure = typeof enrollmentFailures[number];

interface NativeState {
  version: number;
  identity?: string;
  savedAt?: number;
  nextMaintenance?: number;
  lastMaintenance?: { at: number; ok: boolean };
  cache?: Envelope;
  enrollmentFailure?: EnrollmentFailure;
  lease?: { id: string; expiresAt: number; mode: Mode; managed?: boolean };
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

export class NativeCodexCredential extends DurableObject<NativeEnvironment> {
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
      const due = state.lease
        ? Math.min(state.lease.expiresAt, state.lease.managed ? Date.now() + 2500 : Infinity)
        : state.nextMaintenance;
      if (due) await txn.setAlarm(due);
      else await txn.deleteAlarm();
    });
  }

  async #read(): Promise<NativeState> {
    const state = (await this.ctx.storage.get<NativeState>("native-codex")) ?? { version: 0 };
    if (!state.lease || state.lease.expiresAt > Date.now()) return state;
    // The runner may have rotated the refresh token before it was lost. Never
    // give its pre-checkout copy to another runner on an ambiguous outcome.
    const expired: NativeState = {
      ...state, lease: undefined, cache: undefined, nextMaintenance: undefined,
      enrollmentFailure: state.lease.managed && state.lease.mode === "enroll" ? "timed_out" : undefined,
    };
    await this.#store(expired);
    if (state.lease.managed) await this.stopNativeRunner().catch(() => undefined);
    return expired;
  }

  async #checkout(mode: Mode, managed = false) {
    if (mode !== "enroll" && mode !== "run") throw new Error("invalid_native_operation");
    const state = await this.#read();
    if (state.lease) return { kind: "busy" } as const;
    if (mode === "run" && !state.cache) return { kind: "reauthorize" } as const;
    if (mode === "enroll" && state.cache) return { kind: "already_enrolled" } as const;
    const keys = await keyring<string>(this.env);
    const auth = state.cache ? await keys.open(this.ctx.id.toString(), state.version, state.cache) : null;
    const lease = { id: crypto.randomUUID(), mode, managed, expiresAt: Date.now() + this.leaseDuration() };
    await this.#store({ ...state, lease, enrollmentFailure: undefined });
    return { kind: "granted", leaseId: lease.id, expiresAt: lease.expiresAt, auth } as const;
  }

  async checkout(mode: Mode) { return this.#exclusive(() => this.#checkout(mode)); }

  async #checkin(leaseId: string, auth: string, maintenanceOk?: boolean) {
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
    const savedAt = Date.now();
    let expiry;
    try { expiry = decodeJwt(JSON.parse(auth).tokens.access_token).exp; } catch { /* Native fallback uses cache age. */ }
    const nextMaintenance = this.env.NATIVE_CODEX_CONSOLE === "enabled"
      ? (maintenanceOk === false || (typeof expiry === "number" && expiry * 1000 <= savedAt)
        ? savedAt + 30 * 60_000
        : Math.max(savedAt + 60_000, typeof expiry === "number" ? expiry * 1000 - 4 * 60_000 : savedAt + 24 * 60 * 60_000))
      : undefined;
    const lastMaintenance = maintenanceOk === undefined ? state.lastMaintenance : { at: savedAt, ok: maintenanceOk };
    await this.#store({ version, identity, savedAt, cache, lastMaintenance, nextMaintenance, lastCommit: { leaseId, digest: hash } });
    return true;
  }

  async checkin(leaseId: string, auth: string) { return this.#exclusive(() => this.#checkin(leaseId, auth)); }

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
      return { health, version: state.version, savedAt: state.savedAt, nextMaintenance: state.nextMaintenance, lastMaintenance: state.lastMaintenance };
    });
  }

  protected async nativeRunner(leaseId: string, init?: RequestInit) {
    const runner = this.ctx.container;
    if (!runner) throw new Error("native_runner_unavailable");
    const request = {
      ...init, headers: { "x-native-lease": leaseId, "Content-Type": "application/json" },
    };
    if (init?.method !== "POST") {
      if (!runner.running) throw new Error("native_runner_unavailable");
      return runner.getTcpPort(8080).fetch("http://runner/session", {
        ...request, signal: AbortSignal.timeout(5000),
      });
    }

    // A recent shutdown or rollout can temporarily prevent allocation.
    // Repeated requests use the same lease, including after a lost response.
    const deadline = Date.now() + 60_000;
    let retryDelay = 300;
    while (Date.now() < deadline) {
      try {
        if (!runner.running) {
          runner.start({ enableInternet: true });
          await runner.setInactivityTimeout(90_000);
        }
        const port = runner.getTcpPort(8080);
        const response = await port.fetch("http://runner/session", {
          ...request, signal: AbortSignal.timeout(Math.min(5000, deadline - Date.now())),
        });
        if (response.status === 202 || response.status === 400 || response.status === 403) return response;
        await response.body?.cancel();
      } catch {
        // Allocation and port readiness can both fail while the runner starts.
      }
      const remaining = deadline - Date.now();
      if (remaining > 0) await scheduler.wait(Math.min(retryDelay, remaining));
      retryDelay = Math.min(retryDelay * 2, 2000);
    }
    throw new Error("native_runner_unavailable");
  }

  protected async stopNativeRunner() {
    if (this.ctx.container?.running) await this.ctx.container.destroy();
  }

  async #startManaged(mode: Mode) {
    const lease = await this.#checkout(mode, true);
    if (lease.kind !== "granted") return lease.kind;
    const response = await this.nativeRunner(lease.leaseId, {
      method: "POST", body: JSON.stringify({ mode: mode === "enroll" ? "enroll" : "maintain", auth: lease.auth }),
    });
    if (response.status !== 202) throw new Error("native_runner_unavailable");
    return "started";
  }

  async startConsole() {
    return this.#exclusive(async () => {
      if (this.env.NATIVE_CODEX_CONSOLE !== "enabled") return "unavailable";
      try {
        return await this.#startManaged("enroll");
      } catch (error) {
        const state = await this.#read();
        if (!state.lease?.managed || state.lease.mode !== "enroll") throw error;
        await this.#store({ ...state, lease: undefined, enrollmentFailure: "runner_unavailable" });
        await this.stopNativeRunner().catch(() => undefined);
        return "failed";
      }
    });
  }

  async #pollManaged(state: NativeState) {
    const lease = state.lease;
    if (!lease?.managed) return { state: "idle" } as const;
    const response = await this.nativeRunner(lease.id);
    if (!response.ok) return { state: "starting" } as const;
    const payload = await response.json<{ state: string; output?: string; auth?: string; ok?: boolean; reason?: EnrollmentFailure }>();
    if (payload.state === "running") {
      return { state: "running", output: lease.mode === "enroll" ? payload.output : undefined } as const;
    }
    let failure = payload.reason && enrollmentFailures.includes(payload.reason) ? payload.reason : "login_failed";
    if (payload.state === "finished" && typeof payload.auth === "string") {
      try {
        const saved = await this.#checkin(lease.id, payload.auth, lease.mode === "run" ? payload.ok === true : undefined);
        if (saved) {
          await this.stopNativeRunner().catch(() => undefined);
          return { state: "connected" } as const;
        }
      } catch (error) {
        if (!(error instanceof Error) || !["invalid_native_cache", "native_account_changed"].includes(error.message)) throw error;
      }
      failure = "cache_rejected";
    }
    const enrollmentFailure = lease.mode === "enroll" ? failure : undefined;
    // A lost maintenance process may already have rotated the refresh token.
    await this.#store({
      ...state, lease: undefined, nextMaintenance: undefined, enrollmentFailure,
      cache: lease.mode === "run" ? undefined : state.cache,
    });
    await this.stopNativeRunner().catch(() => undefined);
    return { state: "failed", reason: enrollmentFailure } as const;
  }

  async consoleStatus() {
    return this.#exclusive(async () => {
      const state = await this.#read();
      if (state.lease?.mode !== "enroll" || !state.lease.managed) {
        if (state.enrollmentFailure) return { state: "failed", reason: state.enrollmentFailure } as const;
        return { state: state.cache ? "connected" : "idle" } as const;
      }
      return this.#pollManaged(state).catch(() => ({ state: "starting" } as const));
    });
  }

  async alarm() {
    await this.#exclusive(async () => {
      const state = await this.#read();
      if (state.lease?.managed) {
        try {
          const result = await this.#pollManaged(state);
          if (result.state === "running" || result.state === "starting") await this.#store(state);
        } catch {
          await this.#store(state);
        }
      } else if (state.cache && !state.lease && state.nextMaintenance &&
        state.nextMaintenance <= Date.now() && this.env.NATIVE_CODEX_CONSOLE === "enabled") {
        try { await this.#startManaged("run"); }
        catch { /* The persisted lease lets the alarm recover an interrupted launch. */ }
      }
    });
  }
}

export interface NativeCodexBindings {
  NATIVE_CODEX?: DurableObjectNamespace<NativeCodexCredential>;
  NATIVE_CODEX_OWNER_SUBJECT?: string;
  NATIVE_CODEX_CONSOLE?: string;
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
