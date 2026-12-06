import { DurableObject, WorkerEntrypoint } from "cloudflare:workers";
import { decodeJwt } from "jose";
import type { NativeCodexPool } from "./native-pool";
import { keyring, type Envelope, type KeyBindings } from "./crypto";

type Mode = "enroll" | "run";
interface NativeEnvironment extends KeyBindings { NATIVE_CODEX_CONSOLE?: string; }
const enrollmentFailures = [
  "device_login_disabled", "timed_out", "provider_rejected", "connection_failed", "login_failed", "runner_unavailable", "cache_rejected", "exchange_failed",
] as const;
type EnrollmentFailure = typeof enrollmentFailures[number];
type SessionLossReason = "runner_lease_expired" | "validation_lease_expired" | "maintenance_lease_expired"
  | "refresh_rejected" | "cache_rejected" | "maintenance_result_missing";
type SessionLoss = { at: number; reason: SessionLossReason; requestId?: string };

interface NativeState {
  version: number;
  identity?: string;
  savedAt?: number;
  nextMaintenance?: number;
  lastMaintenance?: { at: number; ok: boolean };
  lastProbe?: { at: number; outcome: "verified" | "validation_failed" | "reauthorize" };
  sessionLoss?: SessionLoss;
  lastResolvedLoss?: SessionLoss & { restoredAt: number };
  pendingVerification?: SessionLoss;
  cache?: Envelope;
  cacheDigest?: string;
  enrollmentFailure?: EnrollmentFailure;
  lease?: { id: string; expiresAt: number; mode: Mode; managed?: boolean; requestId?: string; validationFor?: string };
  waiters?: { id: string; lastSeen: number }[];
  validation?: { requestId: string; ok: boolean; at: number };
  lastCommit?: { leaseId: string; digest: string };
  lastTaskReturn?: { leaseId: string; requestId: string; digest: string };
  checkpoint?: { sequence: number; digest: string };
}
const MAX_CACHE_BYTES = 64 * 1024;
const WAIT_HEARTBEAT_MS = 15_000;
const WAIT_ABANDONED_MS = 120_000;
const RECOVERY_RETRY_MS = 5 * 60_000;
const VALIDATION_FRESH_MS = 60_000;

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

  protected leaseDuration(queued = false) { return (queued ? 45 : 20) * 60_000; }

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
    if (!state.lease) {
      // The validator may have been disabled when the recovery alarm fired.
      if (state.pendingVerification && this.env.NATIVE_CODEX_CONSOLE === "enabled" &&
          await this.ctx.storage.getAlarm() === null) {
        await this.ctx.storage.setAlarm(Math.max(Date.now(), state.nextMaintenance ?? 0));
      }
      return state;
    }
    if (state.lease.expiresAt > Date.now()) return state;
    const lease = state.lease;
    // End custody immediately. Only the broker's native check may use the
    // retained cache until it has verified the latest persisted checkpoint.
    const pendingVerification: SessionLoss | undefined = lease.mode === "run" && state.cache ? state.pendingVerification ?? {
      at: lease.expiresAt, requestId: lease.requestId ?? lease.validationFor,
      reason: !lease.managed ? "runner_lease_expired"
        : lease.validationFor ? "validation_lease_expired" : "maintenance_lease_expired",
    } : undefined;
    const expired: NativeState = {
      ...state, lease: undefined, validation: undefined, checkpoint: undefined,
      cacheDigest: state.checkpoint?.digest ?? state.cacheDigest ?? state.lastCommit?.digest,
      pendingVerification,
      nextMaintenance: pendingVerification ? Date.now() + (lease.managed ? RECOVERY_RETRY_MS : 0) : undefined,
      enrollmentFailure: lease.managed && lease.mode === "enroll" ? "timed_out" : undefined,
    };
    await this.#store(expired);
    if (state.lease.managed) await this.stopNativeRunner().catch(() => undefined);
    return expired;
  }

  async #checkout(mode: Mode, managed = false, requestId?: string, validationFor?: string) {
    if (mode !== "enroll" && mode !== "run") throw new Error("invalid_native_operation");
    const state = await this.#read();
    if (state.lease || (state.pendingVerification && !managed)) return { kind: "busy" } as const;
    if (mode === "run" && !state.cache) return { kind: "reauthorize" } as const;
    if (mode === "enroll" && state.cache) return { kind: "already_enrolled" } as const;
    const keys = await keyring<string>(this.env);
    const auth = state.cache ? await keys.open(this.ctx.id.toString(), state.version, state.cache) : null;
    const lease = { id: crypto.randomUUID(), mode, managed, requestId, validationFor, expiresAt: Date.now() + this.leaseDuration(!!requestId) };
    await this.#store({
      ...state, lease, enrollmentFailure: undefined, validation: undefined, checkpoint: undefined,
      waiters: requestId ? state.waiters?.filter((waiter) => waiter.id !== requestId) : state.waiters,
    });
    return { kind: "granted", leaseId: lease.id, expiresAt: lease.expiresAt, auth } as const;
  }

  async checkout(mode: Mode) { return this.#exclusive(() => this.#checkout(mode)); }

  async waitForCredential(requestId: string) {
    if (!/^[a-f0-9]{8}(?:-[a-f0-9]{4}){3}-[a-f0-9]{12}$/i.test(requestId)) {
      throw new Error("invalid_credential_request");
    }
    while (true) {
      const result = await this.#exclusive(async () => {
        const state = await this.#read();
        const now = Date.now();
        const waiters = (state.waiters ?? []).filter((entry) => now - entry.lastSeen < WAIT_ABANDONED_MS);
        const index = waiters.findIndex((entry) => entry.id === requestId);
        if (state.lease?.requestId === requestId && state.cache) {
          // Resume the same grant after an ambiguous service-binding response.
          const keys = await keyring<string>(this.env);
          const auth = await keys.open(this.ctx.id.toString(), state.version, state.cache);
          return { kind: "granted", leaseId: state.lease.id, expiresAt: state.lease.expiresAt, auth } as const;
        }
        if (state.pendingVerification) {
          if (index >= 0) await this.#store({ ...state, waiters: waiters.filter((entry) => entry.id !== requestId) });
          return { kind: "validation_failed" } as const;
        }
        if (!state.cache || this.env.NATIVE_CODEX_CONSOLE !== "enabled") {
          if (index >= 0) await this.#store({ ...state, waiters: waiters.filter((entry) => entry.id !== requestId) });
          return { kind: "reauthorize" } as const;
        }
        if (index < 0) waiters.push({ id: requestId, lastSeen: now });
        else if (now - waiters[index]!.lastSeen >= WAIT_HEARTBEAT_MS) waiters[index] = { id: requestId, lastSeen: now };
        if (waiters.length !== state.waiters?.length ||
            waiters.some((entry, position) => entry.lastSeen !== state.waiters?.[position]?.lastSeen)) {
          await this.ctx.storage.put("native-codex", { ...state, waiters });
        }
        if (state.lease || waiters[0]?.id !== requestId) return { kind: "waiting" } as const;

        const validation = state.validation;
        if (validation && validation.requestId === requestId && now - validation.at < VALIDATION_FRESH_MS) {
          if (validation.ok) {
            const grant = await this.#checkout("run", false, requestId);
            if (grant.kind === "granted" || grant.kind === "reauthorize") return grant;
            return { kind: "waiting" } as const;
          }
          await this.#store({ ...state, waiters: waiters.slice(1) });
          return { kind: "validation_failed" } as const;
        }
        try {
          if (await this.#startManaged("run", requestId) === "runner_unavailable") {
            await this.#store({ ...state, waiters: waiters.slice(1) });
            return { kind: "validation_failed" } as const;
          }
        } catch {
          // An uncertain validation may have rotated the token. The persisted
          // operation and its alarm own recovery, so never issue the old cache.
        }
        return { kind: "waiting" } as const;
      });
      if (result.kind !== "waiting") return result;
      await scheduler.wait(500);
    }
  }

  async #checkin(leaseId: string, auth: string, maintenanceOk?: boolean) {
    const state = await this.#read();
    if (state.lease?.id !== leaseId && state.lastCommit?.leaseId !== leaseId) return false;
    const identity = cacheIdentity(auth);
    const hash = await digest(auth);
    if (state.lastCommit?.leaseId === leaseId) return state.lastCommit.digest === hash;
    if (state.identity && identity !== state.identity) throw new Error("native_account_changed");
    const keys = await keyring<string>(this.env);
    const version = (state.cacheDigest ?? state.checkpoint?.digest ?? state.lastCommit?.digest) === hash && state.cache?.keyId === keys.active
      ? state.version : state.version + 1;
    const cache = version === state.version ? state.cache! : await keys.seal(this.ctx.id.toString(), version, auth);
    const savedAt = Date.now();
    let expiry;
    try { expiry = decodeJwt(JSON.parse(auth).tokens.access_token).exp; } catch { /* Native fallback uses cache age. */ }
    const verified = maintenanceOk === true && (typeof expiry !== "number" || expiry * 1000 > savedAt);
    const pendingVerification = verified ? undefined : state.pendingVerification;
    const nextMaintenance = pendingVerification ? savedAt + RECOVERY_RETRY_MS : this.env.NATIVE_CODEX_CONSOLE === "enabled"
      ? (maintenanceOk === false || (typeof expiry === "number" && expiry * 1000 <= savedAt)
        ? savedAt + 30 * 60_000
        : Math.max(savedAt + 60_000, typeof expiry === "number" ? expiry * 1000 - 4 * 60_000 : savedAt + 24 * 60 * 60_000))
      : undefined;
    const lastMaintenance = maintenanceOk === undefined || state.lease?.validationFor
      ? state.lastMaintenance : { at: savedAt, ok: maintenanceOk };
    const validation = state.lease?.validationFor
      ? { requestId: state.lease.validationFor, at: savedAt, ok: verified }
      : undefined;
    const lastTaskReturn = state.lease?.requestId
      ? { leaseId, requestId: state.lease.requestId, digest: hash } : state.lastTaskReturn;
    const resolvedLoss = verified ? state.pendingVerification : state.lease?.mode === "enroll" ? state.sessionLoss : undefined;
    await this.#store({
      pendingVerification, cacheDigest: hash,
      waiters: state.waiters, validation, version, identity, savedAt, cache, lastMaintenance, nextMaintenance,
      lastResolvedLoss: resolvedLoss ? { ...resolvedLoss, restoredAt: savedAt } : state.lastResolvedLoss,
      lastProbe: maintenanceOk === undefined ? (state.lease?.mode === "enroll" ? undefined : state.lastProbe)
        : { at: savedAt, outcome: verified ? "verified" : "validation_failed" },
      lastCommit: { leaseId, digest: hash }, lastTaskReturn,
    });
    return true;
  }

  async checkpoint(leaseId: string, sequence: number, auth: string) {
    return this.#exclusive(async () => {
      const state = await this.#read();
      if (!Number.isSafeInteger(sequence) || sequence < 1 || state.lease?.id !== leaseId ||
          !state.lease.requestId || state.lease.managed) return false;
      if (cacheIdentity(auth) !== state.identity) throw new Error("native_account_changed");
      const hash = await digest(auth);
      if (state.checkpoint && sequence <= state.checkpoint.sequence) {
        return sequence === state.checkpoint.sequence && hash === state.checkpoint.digest;
      }
      if (state.checkpoint && hash === state.lastCommit?.digest && hash !== state.checkpoint.digest) return false;
      const keys = await keyring<string>(this.env);
      const currentHash = state.cacheDigest ?? state.checkpoint?.digest ?? state.lastCommit?.digest;
      const version = currentHash === hash && state.cache?.keyId === keys.active ? state.version : state.version + 1;
      const cache = version === state.version ? state.cache! : await keys.seal(this.ctx.id.toString(), version, auth);
      await this.#store({ ...state, cache, cacheDigest: hash, version, savedAt: Date.now(), checkpoint: { sequence, digest: hash } });
      return true;
    });
  }

  async returnStatus(requestId: string, leaseId: string) {
    return this.#exclusive(async () => {
      const state = await this.#read();
      if (state.lastTaskReturn?.requestId === requestId && state.lastTaskReturn.leaseId === leaseId) return "returned" as const;
      if (state.lease?.requestId === requestId && state.lease.id === leaseId) return "active" as const;
      return "unknown" as const;
    });
  }

  async checkin(leaseId: string, auth: string, sequence?: number, requestId?: string) {
    return this.#exclusive(async () => {
      const state = await this.#read();
      if (requestId !== undefined) {
        const last = state.lastTaskReturn;
        if (last?.leaseId === leaseId && last.requestId === requestId) return last.digest === await digest(auth);
        if (state.lease?.id !== leaseId || state.lease.requestId !== requestId) return false;
      }
      if (state.lease?.id === leaseId && state.checkpoint) {
        if (!Number.isSafeInteger(sequence) || sequence! < state.checkpoint.sequence) return false;
        const hash = await digest(auth);
        if (sequence === state.checkpoint.sequence && hash !== state.checkpoint.digest) return false;
        if (hash === state.lastCommit?.digest && hash !== state.checkpoint.digest) return false;
      }
      return this.#checkin(leaseId, auth);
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
      const health = state.lease ? "leased" : state.pendingVerification ? "verifying" : state.cache ? "connected" : state.version ? "reauthorize" : "unconnected";
      const lease = state.lease;
      const operation: "task" | "validation" | "enrollment" | "maintenance" | undefined = lease?.requestId ? "task" : lease?.validationFor ? "validation"
        : lease?.mode === "enroll" ? "enrollment" : lease ? "maintenance" : undefined;
      return { health, operation, leaseExpiresAt: lease?.expiresAt, version: state.version, savedAt: state.savedAt,
        nextMaintenance: state.nextMaintenance, lastMaintenance: state.lastMaintenance, lastProbe: state.lastProbe,
        pendingVerification: state.pendingVerification, sessionLoss: state.sessionLoss, lastResolvedLoss: state.lastResolvedLoss };
    });
  }

  protected async prepareNativeRunner() {
    const runner = this.ctx.container;
    if (!runner) return false;
    const deadline = Date.now() + 60_000;
    let retryDelay = 300;
    while (Date.now() < deadline) {
      try {
        if (!runner.running) {
          runner.start({ enableInternet: true });
          await runner.setInactivityTimeout(90_000);
        }
        const response = await runner.getTcpPort(8080).fetch("http://runner/ready", {
          signal: AbortSignal.timeout(Math.min(5000, Math.max(1, deadline - Date.now()))),
        });
        if (response.ok && (await response.json<{ ready?: boolean }>()).ready === true) return true;
        await response.body?.cancel().catch(() => undefined);
      } catch {
        // A deployment or placement limit can keep the container from answering.
      }
      const remaining = deadline - Date.now();
      if (remaining > 0) await scheduler.wait(Math.min(retryDelay, remaining));
      retryDelay = Math.min(retryDelay * 2, 2000);
    }
    return false;
  }

  protected async nativeRunner(leaseId: string, init?: RequestInit) {
    const runner = this.ctx.container;
    if (!runner?.running) throw new Error("native_runner_unavailable");
    // An uncertain POST can already have rotated the cache. Only poll that
    // lease afterwards, including when the container disappears.
    return runner.getTcpPort(8080).fetch("http://runner/session", {
      ...init, headers: { "x-native-lease": leaseId, "Content-Type": "application/json" },
      signal: AbortSignal.timeout(5000),
    });
  }

  protected async stopNativeRunner() {
    if (this.ctx.container?.running) await this.ctx.container.destroy();
  }

  async #startManaged(mode: Mode, validationFor?: string) {
    if (mode === "run" && !await this.prepareNativeRunner()) return "runner_unavailable";
    const lease = await this.#checkout(mode, true, undefined, validationFor);
    if (lease.kind !== "granted") return lease.kind;
    if (mode === "enroll" && !await this.prepareNativeRunner()) throw new Error("native_runner_unavailable");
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
    const payload = await response.json<{ state: string; output?: string; auth?: string; ok?: boolean; reason?: EnrollmentFailure | "refresh_rejected" }>();
    if (payload.state === "running") {
      return { state: "running", output: lease.mode === "enroll" ? payload.output : undefined } as const;
    }
    if (lease.mode === "run" && payload.state === "failed" && payload.reason === "refresh_rejected") {
      if ((await this.#read()).lease?.id !== lease.id) return { state: "idle" } as const;
      const at = Date.now();
      const requestId = lease.validationFor ?? state.pendingVerification?.requestId;
      await this.#store({ ...state, lease: undefined, cache: undefined, cacheDigest: undefined, pendingVerification: undefined, nextMaintenance: undefined,
        lastProbe: { at, outcome: "reauthorize" },
        sessionLoss: { at, reason: "refresh_rejected", ...(requestId ? { requestId } : {}) } });
      await this.stopNativeRunner().catch(() => undefined);
      return { state: "failed" } as const;
    }
    let failure = payload.reason && payload.reason !== "refresh_rejected" && enrollmentFailures.includes(payload.reason) ? payload.reason : "login_failed";
    if (payload.state === "finished" && typeof payload.auth === "string") {
      try {
        const saved = await this.#checkin(lease.id, payload.auth, lease.mode === "run" ? payload.ok === true : undefined);
        if (!saved) return { state: "idle" } as const;
        await this.stopNativeRunner().catch(() => undefined);
        return { state: "connected" } as const;
      } catch (error) {
        if (!(error instanceof Error) || !["invalid_native_cache", "native_account_changed"].includes(error.message)) throw error;
      }
      failure = "cache_rejected";
    }
    const enrollmentFailure = lease.mode === "enroll" ? failure : undefined;
    // A missing or malformed result is inconclusive. Retry the last sealed
    // cache even if the process failed to return a rotated copy.
    const at = Date.now();
    const pendingVerification: SessionLoss | undefined = lease.mode === "run" ? state.pendingVerification ?? {
      at, reason: failure === "cache_rejected" ? "cache_rejected" : "maintenance_result_missing",
      requestId: lease.validationFor,
    } : undefined;
    await this.#store({
      ...state, lease: undefined, enrollmentFailure, pendingVerification,
      lastProbe: pendingVerification ? { at, outcome: "validation_failed" } : state.lastProbe,
      nextMaintenance: pendingVerification ? at + RECOVERY_RETRY_MS : undefined,
    });
    await this.stopNativeRunner().catch(() => undefined);
    return { state: "failed", reason: enrollmentFailure } as const;
  }

  async consoleStatus() {
    return this.#exclusive(async () => {
      const state = await this.#read();
      if (state.lease?.mode !== "enroll" || !state.lease.managed) {
        if (state.pendingVerification) return { state: "verifying" } as const;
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
        try {
          if (await this.#startManaged("run") === "runner_unavailable") {
            await this.#store({ ...state, nextMaintenance: Date.now() + RECOVERY_RETRY_MS });
          }
        } catch {
          // A lost launch reply leaves a managed lease with its own polling alarm.
          const current = await this.#read();
          if (!current.lease && current.cache) await this.#store({ ...current, nextMaintenance: Date.now() + RECOVERY_RETRY_MS });
        }
      }
    });
  }
}

export interface NativeCodexBindings {
  NATIVE_CODEX?: DurableObjectNamespace<NativeCodexCredential>;
  NATIVE_CODEX_POOL?: DurableObjectNamespace<NativeCodexPool>;
  NATIVE_CODEX_SESSION_LIMIT?: string;
  NATIVE_CODEX_OWNER_SUBJECT?: string;
  NATIVE_CODEX_CONSOLE?: string;
  CREDENTIAL_NAMESPACE?: string;
}

export function nativeSessionLimit(env: NativeCodexBindings) {
  const limit = Number(env.NATIVE_CODEX_SESSION_LIMIT ?? "3");
  return Number.isSafeInteger(limit) && limit >= 1 && limit <= 16 ? limit : 3;
}

export function nativeCredential(env: NativeCodexBindings, subject: string, slot = 1) {
  if (!subject || subject !== env.NATIVE_CODEX_OWNER_SUBJECT || !env.CREDENTIAL_NAMESPACE ||
      !Number.isInteger(slot) || slot < 1 || slot > 16) return undefined;
  // Preserve the original Durable Object name for the existing enrollment.
  const name = slot === 1 ? [env.CREDENTIAL_NAMESPACE, subject] : [env.CREDENTIAL_NAMESPACE, subject, slot];
  return env.NATIVE_CODEX?.getByName(JSON.stringify(name));
}

// Only the explicitly configured private runtime supervisor receives this binding.
export class NativeCodexRunner extends WorkerEntrypoint<NativeCodexBindings> {
  #pool() {
    if (!this.env.NATIVE_CODEX_OWNER_SUBJECT || !this.env.CREDENTIAL_NAMESPACE || !this.env.NATIVE_CODEX_POOL) {
      throw new Error("native_codex_runner_unconfigured");
    }
    return this.env.NATIVE_CODEX_POOL.getByName(JSON.stringify([this.env.CREDENTIAL_NAMESPACE, this.env.NATIVE_CODEX_OWNER_SUBJECT]));
  }

  async waitForCredential(requestId: string, queueWaitMs?: number) { return this.#pool().waitForCredential(requestId, queueWaitMs); }
  async latestAvailableCredentialAt() { return this.#pool().latestAvailableCredentialAt(); }
  async checkpoint(requestId: string, slot: number, leaseId: string, sequence: number, auth: string) {
    return this.#pool().checkpoint(requestId, slot, leaseId, sequence, auth);
  }

  async checkin(requestId: string, slot: number, leaseId: string, auth: string, sequence?: number) {
    return this.#pool().checkin(requestId, slot, leaseId, auth, sequence);
  }
  async returnStatus(requestId: string, slot: number, leaseId: string) {
    return this.#pool().returnStatus(requestId, slot, leaseId);
  }
}
