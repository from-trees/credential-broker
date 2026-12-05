import { DurableObject } from "cloudflare:workers";
import { nativeCredential, nativeSessionLimit, type NativeCodexBindings } from "./native-codex";

type FailedCheckout = "reauthorize" | "validation_failed";
type RequestSlot = {
  id: string;
  seenAt: number;
  slot?: number;
  reservedUntil?: number;
  leaseId?: string;
  skippedSlots?: number[];
  lastFailure?: FailedCheckout;
};

export class NativeCodexPool extends DurableObject<NativeCodexBindings> {
  #pending: Promise<unknown> = Promise.resolve();

  // A scheduling hint only. The normal exclusive checkout still validates the chosen session.
  async latestAvailableCredentialAt(): Promise<number | null> {
    if (this.env.NATIVE_CODEX_CONSOLE !== "enabled") return null;
    const slots = Array.from({ length: nativeSessionLimit(this.env) }, (_, i) =>
      nativeCredential(this.env, this.env.NATIVE_CODEX_OWNER_SUBJECT ?? "", i + 1)?.status());
    const states = await Promise.allSettled(slots);
    let latest = 0;
    for (const state of states) {
      if (state.status !== "fulfilled") continue;
      const session = state.value;
      if (session?.health === "connected" && session.lastProbe?.outcome !== "validation_failed" &&
          Number.isSafeInteger(session.savedAt) && session.savedAt! > latest) latest = session.savedAt!;
    }
    return latest || null;
  }

  async #exclusive<T>(action: () => Promise<T>): Promise<T> {
    const work = this.#pending.then(action);
    this.#pending = work.catch(() => undefined);
    return work;
  }

  async #reserve(id: string, deadline: number) {
    return this.#exclusive(async () => {
      const now = Date.now();
      const limit = nativeSessionLimit(this.env);
      const all = (await this.ctx.storage.get<RequestSlot[]>("requests")) ?? [];
      const before = JSON.stringify(all);
      const requests = all.filter((entry) => entry.slot === undefined
        ? now - entry.seenAt < 120_000
        : (entry.reservedUntil ?? 0) > now);
      let request = requests.find((entry) => entry.id === id);
      if (request?.slot !== undefined) return { kind: "reserved", slot: request.slot } as const;
      if (!request) {
        request = { id, seenAt: now };
        requests.push(request);
      } else if (now - request.seenAt >= 15_000) request.seenAt = now;

      let result: { kind: "waiting" | "busy" | FailedCheckout } | { kind: "reserved"; slot: number } = { kind: "waiting" };
      if (requests.find((entry) => entry.slot === undefined) === request) {
        const slots = await Promise.all(Array.from({ length: limit }, async (_, index) => {
          const slot = index + 1;
          if (request.skippedSlots?.includes(slot)) return { slot, health: undefined };
          const credential = nativeCredential(this.env, this.env.NATIVE_CODEX_OWNER_SUBJECT ?? "", slot);
          try {
            const health = (await credential?.status())?.health;
            const previous = requests.find((entry) => entry.slot === slot);
            // The credential may have committed the return before the pool
            // received its acknowledgement. Reclaim only on a matching receipt.
            if (health === "connected" && previous?.leaseId &&
                await credential?.returnStatus(previous.id, previous.leaseId) === "returned") {
              return { slot, health, returned: previous };
            }
            return { slot, health };
          } catch {
            return { slot, health: "unavailable" };
          }
        }));
        for (const { returned } of slots) {
          if (returned) requests.splice(requests.indexOf(returned), 1);
        }
        const canServeOrRecover = slots.some(({ health }) =>
          health === "connected" || health === "leased" || health === "verifying");
        if (slots.some(({ health }) => health === "unavailable") && !canServeOrRecover) {
          throw new Error("native_codex_slots_unavailable");
        }
        const available = slots.find(({ slot, health }) => health === "connected" &&
          !requests.some((entry) => entry.slot === slot));
        if (available) {
          request.slot = available.slot;
          // Bounds a reservation whose checkout reply never arrives. The actual lease expiry replaces it on grant.
          request.reservedUntil = now + 22 * 60_000;
          result = { kind: "reserved", slot: available.slot };
        } else if (!canServeOrRecover) {
          requests.splice(requests.indexOf(request), 1);
          result = { kind: request.lastFailure ?? "reauthorize" };
        }
      }
      // Only withdraw an unassigned waiter. A reserved request must finish
      // validation or replay its grant even when the caller's queue budget expires.
      if (result.kind === "waiting" && Date.now() >= deadline) {
        requests.splice(requests.indexOf(request), 1);
        result = { kind: "busy" };
      }
      if (before !== JSON.stringify(requests)) {
        await this.ctx.storage.put("requests", requests);
      }
      return result;
    });
  }

  async #skipSlot(id: string, slot: number, failure: FailedCheckout) {
    await this.#exclusive(async () => {
      const requests = (await this.ctx.storage.get<RequestSlot[]>("requests")) ?? [];
      const entry = requests.find((request) => request.id === id && request.slot === slot && !request.leaseId);
      if (!entry) return;
      entry.slot = undefined;
      entry.reservedUntil = undefined;
      entry.seenAt = Date.now();
      entry.skippedSlots = [...(entry.skippedSlots ?? []), slot];
      entry.lastFailure = failure;
      await this.ctx.storage.put("requests", requests);
    });
  }

  async waitForCredential(requestId: string, queueWaitMs?: number) {
    if (!/^[a-f0-9]{8}(?:-[a-f0-9]{4}){3}-[a-f0-9]{12}$/i.test(requestId)) {
      throw new Error("invalid_credential_request");
    }
    if (queueWaitMs !== undefined && (!Number.isSafeInteger(queueWaitMs) || queueWaitMs < 0 || queueWaitMs > 120_000)) {
      throw new Error("invalid_queue_wait");
    }
    const deadline = queueWaitMs === undefined ? Infinity : Date.now() + queueWaitMs;
    while (true) {
      const reservation = await this.#reserve(requestId, deadline);
      if (reservation.kind === "busy" || reservation.kind === "reauthorize" || reservation.kind === "validation_failed") return reservation;
      if (reservation.kind === "reserved") {
        const credential = nativeCredential(this.env, this.env.NATIVE_CODEX_OWNER_SUBJECT ?? "", reservation.slot);
        const result = await credential?.waitForCredential(requestId) ?? { kind: "reauthorize" } as const;
        if (result.kind === "granted") {
          await this.#exclusive(async () => {
            const requests = (await this.ctx.storage.get<RequestSlot[]>("requests")) ?? [];
            const entry = requests.find(({ id }) => id === requestId);
            if (!entry || entry.slot !== reservation.slot) throw new Error("credential_reservation_expired");
            entry.leaseId = result.leaseId;
            entry.reservedUntil = result.expiresAt;
            await this.ctx.storage.put("requests", requests);
          });
          return { ...result, slot: reservation.slot };
        }
        await this.#skipSlot(requestId, reservation.slot, result.kind);
        continue;
      }
      await scheduler.wait(500);
    }
  }

  async checkpoint(requestId: string, slot: number, leaseId: string, sequence: number, auth: string) {
    const requests = (await this.ctx.storage.get<RequestSlot[]>("requests")) ?? [];
    if (!requests.some((entry) => entry.id === requestId && entry.slot === slot && entry.leaseId === leaseId)) return false;
    const credential = nativeCredential(this.env, this.env.NATIVE_CODEX_OWNER_SUBJECT ?? "", slot);
    return await credential?.checkpoint(leaseId, sequence, auth) ?? false;
  }

  async checkin(requestId: string, slot: number, leaseId: string, auth: string, sequence?: number) {
    const reservation = await this.#exclusive(async () =>
      ((await this.ctx.storage.get<RequestSlot[]>("requests")) ?? []).find((entry) => entry.id === requestId));
    if (reservation && (reservation.slot !== slot || reservation.leaseId !== leaseId)) return false;
    const credential = nativeCredential(this.env, this.env.NATIVE_CODEX_OWNER_SUBJECT ?? "", slot);
    if (!credential || !await credential.checkin(leaseId, auth, sequence, requestId)) return false;
    await this.#forgetReturned(requestId, slot, leaseId);
    return true;
  }

  async returnStatus(requestId: string, slot: number, leaseId: string) {
    const credential = nativeCredential(this.env, this.env.NATIVE_CODEX_OWNER_SUBJECT ?? "", slot);
    const status = await credential?.returnStatus(requestId, leaseId) ?? "unknown";
    if (status === "returned") await this.#forgetReturned(requestId, slot, leaseId);
    return status;
  }

  async #forgetReturned(requestId: string, slot: number, leaseId: string) {
    await this.#exclusive(async () => {
      const requests = (await this.ctx.storage.get<RequestSlot[]>("requests")) ?? [];
      const remaining = requests.filter((entry) => entry.id !== requestId || entry.slot !== slot || entry.leaseId !== leaseId);
      if (remaining.length !== requests.length) await this.ctx.storage.put("requests", remaining);
    });
  }
}
