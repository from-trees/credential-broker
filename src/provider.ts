export interface Tokens {
  accessToken: string;
  refreshToken: string;
  expiresAt: number;
  refreshAfter: number;
  providerState?: string;
}

export type Renewal =
  | { kind: "renewed"; tokens: Tokens }
  | { kind: "retry" } // Only if the provider confirms it did not rotate.
  | { kind: "reauthorize" };

export interface Provider {
  renew(tokens: Readonly<Tokens>, signal: AbortSignal): Promise<Renewal>;
  revoke(tokens: Readonly<Tokens>, signal: AbortSignal): Promise<boolean>;
}

export function providerFor(_id: string): Provider | undefined {
  // Hosted ChatGPT Business authorization requires a supported provider contract.
  return undefined;
}
