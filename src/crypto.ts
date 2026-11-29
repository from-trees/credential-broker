import type { Tokens } from "./provider";

type Secret = { get(): Promise<string> };
export interface KeyBindings {
  KEYRING?: string;
  KEYRING_STORE?: Secret;
}
export interface Envelope {
  keyId: string;
  iv: Uint8Array<ArrayBuffer>;
  ciphertext: ArrayBuffer;
}

export async function keyring(env: KeyBindings) {
  const raw = env.KEYRING_STORE ? await env.KEYRING_STORE.get() : env.KEYRING;
  const config = JSON.parse(raw ?? "null") as { active: string; keys: Record<string, string> } | null;
  if (!config || typeof config.active !== "string" || !Object.hasOwn(config.keys, config.active)) {
    throw new Error("keyring_unavailable");
  }
  const importKey = async (id: string) => {
    const encoded = Object.hasOwn(config.keys, id) ? config.keys[id] : undefined;
    if (typeof encoded !== "string") throw new Error("key_unavailable");
    const bytes = Uint8Array.from(atob(encoded), (character) => character.charCodeAt(0));
    if (bytes.length !== 32) throw new Error("key_unavailable");
    return crypto.subtle.importKey("raw", bytes, "AES-GCM", false, ["encrypt", "decrypt"]);
  };
  const aad = (owner: string, id: string, version: number) =>
    new TextEncoder().encode(JSON.stringify(["broker/tokens/v1", owner, id, version]));
  return {
    active: config.active,
    async seal(owner: string, version: number, tokens: Tokens): Promise<Envelope> {
      const id = config.active;
      const iv = crypto.getRandomValues(new Uint8Array(12));
      const plaintext = new TextEncoder().encode(JSON.stringify(tokens));
      const ciphertext = await crypto.subtle.encrypt(
        { name: "AES-GCM", iv, additionalData: aad(owner, id, version) }, await importKey(id), plaintext,
      );
      return { keyId: id, iv, ciphertext };
    },
    async open(owner: string, version: number, envelope: Envelope): Promise<Tokens> {
      const { keyId, iv, ciphertext } = envelope;
      const plaintext = await crypto.subtle.decrypt(
        { name: "AES-GCM", iv, additionalData: aad(owner, keyId, version) }, await importKey(keyId), ciphertext,
      );
      return JSON.parse(new TextDecoder().decode(plaintext)) as Tokens;
    },
  };
}
