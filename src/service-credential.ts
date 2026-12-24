import { DelegationStore } from "./delegation";
import { WorkerEntrypoint } from "cloudflare:workers";
import { keyring, type Envelope, type KeyBindings } from "./crypto";

interface StoredCredential {
  version: number;
  encrypted?: Envelope;
}
type SecretFields = Record<string, string>;
export interface ServiceBindings extends KeyBindings {
  SERVICE_CREDENTIALS: DurableObjectNamespace<ServiceCredential>;
}

// Existing single-credential objects keep their keys. Account catalogs use separate names in this private namespace.
export class ServiceCredential extends DelegationStore {
  async status() {
    const saved = await this.ctx.storage.get<StoredCredential>("credential");
    return { version: saved?.version ?? 0, configured: !!saved?.encrypted };
  }

  async replace(version: number, value: SecretFields | null, actor: string) {
    const next = version + 1;
    const encrypted = value
      ? await (await keyring<SecretFields>(this.env)).seal(this.ctx.id.toString(), next, value)
      : undefined;
    return this.ctx.storage.transaction(async (tx) => {
      const current = await tx.get<StoredCredential>("credential");
      if ((current?.version ?? 0) !== version) return false;
      await tx.put("credential", {
        version: next,
        changedAt: Date.now(),
        changedBy: actor,
        ...(encrypted ? { encrypted } : {}),
      });
      return true;
    });
  }

  async current() {
    const saved = await this.ctx.storage.get<StoredCredential>("credential");
    if (!saved?.encrypted) return null;
    return (await keyring<SecretFields>(this.env)).open(
      this.ctx.id.toString(),
      saved.version,
      saved.encrypted,
    );
  }
}

export const resendCredential = (env: ServiceBindings) => env.SERVICE_CREDENTIALS.getByName("resend");
export const validMailbox = (value: unknown): value is string =>
  typeof value === "string" &&
  value.length <= 254 &&
  value.indexOf("@") <= 64 &&
  /^[a-z0-9!#$%&'*+/=?^_`{|}~-]+(?:\.[a-z0-9!#$%&'*+/=?^_`{|}~-]+)*@(?:[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?\.)+[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?$/i.test(
    value,
  ) &&
  !/\s/.test(value);

export async function smallBody(request: Request, limit = 4096) {
  const reader = request.body?.getReader();
  if (!reader) return null;
  const buffer = new Uint8Array(limit);
  let size = 0;
  for (;;) {
    const { done, value } = await reader.read();
    if (done) return new TextDecoder().decode(buffer.subarray(0, size));
    if (size + value.length > buffer.length) {
      await reader.cancel();
      return null;
    }
    buffer.set(value, size);
    size += value.length;
  }
}

const result = (status: number) => new Response(null, { status, headers: { "Cache-Control": "no-store" } });

// Accessible only through a named service binding. Sender and message template belong to the broker.
export class CustosMail extends WorkerEntrypoint<ServiceBindings> {
  async fetch(request: Request) {
    const path = new URL(request.url).pathname;
    if (path !== "/codes" && path !== "/ready") return result(404);
    try {
      if (path === "/ready" && request.method === "GET") {
        return result((await resendCredential(this.env).current()) ? 204 : 503);
      }
      if (path !== "/codes" || request.method !== "POST") return result(405);
      if (request.headers.get("Content-Type") !== "application/json") return result(415);
      const body = await smallBody(request);
      if (!body) return result(400);
      let message;
      try {
        message = JSON.parse(body);
      } catch {
        return result(400);
      }
      if (
        !validMailbox(message?.to) ||
        typeof message.code !== "string" ||
        !/^\d{6}$/.test(message.code) ||
        typeof message.requestId !== "string" ||
        !/^[A-Za-z0-9_-]{43}$/.test(message.requestId)
      )
        return result(400);
      const credential = await resendCredential(this.env).current();
      if (!credential) return result(503);
      const response = await fetch("https://api.resend.com/emails", {
        method: "POST",
        redirect: "manual",
        signal: AbortSignal.timeout(10000),
        headers: {
          Authorization: "Bearer " + credential.key,
          "Content-Type": "application/json",
          "Idempotency-Key": "custos/" + message.requestId,
        },
        body: JSON.stringify({
          from: credential.sender,
          to: [message.to],
          subject: "Your From Trees sign-in code",
          text: `Your Custos sign-in code is ${message.code}. It expires in 10 minutes. If you did not request this code, you can ignore this email.`,
        }),
      });
      return result(response.ok ? 204 : 503);
    } catch {
      return result(503);
    }
  }
}
