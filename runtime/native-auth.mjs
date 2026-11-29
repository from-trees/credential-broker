import { spawn } from "node:child_process";
import { constants } from "node:fs";
import { mkdtemp, open, rm, writeFile } from "node:fs/promises";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { setTimeout as pause } from "node:timers/promises";

async function readCache(path) {
  const file = await open(path, constants.O_RDONLY | constants.O_NOFOLLOW);
  try {
    const info = await file.stat();
    if (!info.isFile() || info.size > 64 * 1024) throw new Error("invalid_native_cache");
    return await file.readFile("utf8");
  } finally {
    await file.close();
  }
}

// Only a trusted supervisor should call this. The executor must resolve after
// its native child has exited and no longer has access to the session.
export async function withNativeCodexCache(custody, mode, execute) {
  const lease = await custody.checkout(mode);
  if (lease.kind !== "granted") return { kind: lease.kind };
  const home = await mkdtemp(join(tmpdir(), "broker-native-codex-"));
  const path = join(home, "auth.json");
  const env = {
    PATH: process.env.PATH ?? "/usr/bin:/bin",
    HOME: home,
    CODEX_HOME: home,
    LANG: "C.UTF-8",
    TERM: process.env.TERM ?? "dumb",
  };

  try {
    if (lease.auth) await writeFile(path, lease.auth, { mode: 0o600, flag: "wx" });
    const result = await execute({ home, env });
    if (mode === "enroll" && result !== 0) {
      await custody.cancelEnrollment(lease.leaseId);
      return { kind: "login_failed" };
    }

    // Codex may successfully refresh even when the task fails. Check the
    // native cache back in before returning the task result.
    const auth = await readCache(path);
    for (let attempt = 0; attempt < 3; attempt++) {
      try {
        if (await custody.checkin(lease.leaseId, auth)) return { kind: "saved", result };
        break;
      } catch {
        if (attempt < 2) await pause(150 * 2 ** attempt);
      }
    }
    return { kind: "checkin_failed", result };
  } finally {
    await rm(home, { recursive: true, force: true });
  }
}

// Invoke only from an operator's trusted console. Codex owns the device
// exchange and shows its one-time code directly in the operator terminal.
export function authorizeNativeCodex(custody) {
  return withNativeCodexCache(custody, "enroll", ({ env }) => new Promise((resolve, reject) => {
    const child = spawn("codex", [
      "-c", 'forced_login_method="chatgpt"', "-c", 'cli_auth_credentials_store="file"',
      "login", "--device-auth",
    ], { env, stdio: "inherit", timeout: 16 * 60_000, killSignal: "SIGKILL" });
    child.once("error", () => reject(new Error("native_codex_start_failed")));
    child.once("close", (code) => resolve(code ?? 1));
  }));
}
