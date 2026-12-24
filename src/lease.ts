// Existing provider-specific lease DOs own serialization, durable expiry alarms and revocation.
// Require the provider's actual grant to match the authorized scope and maximum lifetime.
export async function acceptLease<
  T extends { id: string; expiresAt: number; scope: string; value: string },
>(
  issued: T,
  scope: string,
  deadline: number,
  revoke: (id: string) => Promise<unknown>,
  persist: (id: string, expiresAt: number) => Promise<void>,
) {
  try {
    if (
      !issued.id ||
      !issued.value ||
      issued.scope !== scope ||
      !Number.isFinite(issued.expiresAt) ||
      issued.expiresAt <= Date.now() ||
      issued.expiresAt > deadline
    ) {
      throw Error("Invalid provider lease");
    }
    await persist(issued.id, issued.expiresAt);
    return issued;
  } catch {
    if (issued.id) await revoke(issued.id);
    throw Error("Lease not accepted");
  }
}
