// These provider codes specifically reject the refresh credential. General HTTP
// or network errors do not establish that the operator needs to sign in again.
export function refreshRejected(diagnostic) {
  return /\brefresh_token_(?:revoked|reused|expired)\b/i.test(diagnostic);
}
