import { refreshRejected } from "./health.mjs";
import { spawn } from "node:child_process";
import { createServer } from "node:http";
import { constants } from "node:fs";
import { mkdtemp, open, rm, writeFile } from "node:fs/promises";
import { join } from "node:path";
import { tmpdir } from "node:os";

let operation;
const maxCacheBytes = 65536;
const maxOutputBytes = 12000;
const commands = {
  enroll: ["login", "--device-auth"],
  maintain: ["cloud", "list", "--limit", "1", "--json"],
};

function send(response, status, value) {
  response.writeHead(status, { "Content-Type": "application/json", "Cache-Control": "no-store" });
  response.end(JSON.stringify(value));
}

async function readCache(path) {
  const handle = await open(path, constants.O_RDONLY | constants.O_NOFOLLOW);
  try {
    const stat = await handle.stat();
    if (!stat.isFile() || stat.size > maxCacheBytes) throw new Error();
    return await handle.readFile("utf8");
  } finally {
    await handle.close();
  }
}

async function readInput(request) {
  const chunks = [];
  let length = 0;
  for await (const chunk of request) {
    length += chunk.length;
    if (length > 2 * maxCacheBytes) throw new Error();
    chunks.push(chunk);
  }
  return JSON.parse(Buffer.concat(chunks).toString("utf8"));
}

function enrollmentFailure(stderr, exit) {
  if (/device code login is not enabled|ChatGPT login is disabled/i.test(stderr)) return "device_login_disabled";
  if (/device code exchange failed/i.test(stderr)) return "exchange_failed";
  if (/device auth timed out/i.test(stderr) || exit === null) return "timed_out";
  if (/device (?:code request|auth) failed with status [45][0-9]{2}/i.test(stderr)) return "provider_rejected";
  if (/certificate|error sending request|connection (?:refused|reset)|dns error/i.test(stderr)) return "connection_failed";
  return "login_failed";
}

async function launch(current, auth) {
  const home = await mkdtemp(join(tmpdir(), "codex-broker-"));
  try {
    if (auth) await writeFile(join(home, "auth.json"), auth, { mode: 0o600, flag: "wx" });
    const interactive = current.mode === "enroll";
    let stderr = "";
    const child = spawn("codex", [
      "-c", 'cli_auth_credentials_store="file"', "-c", 'forced_login_method="chatgpt"',
      ...commands[current.mode],
    ], {
      cwd: home, env: { PATH: process.env.PATH, HOME: home, CODEX_HOME: home, SSL_CERT_FILE: "/etc/ssl/certs/ca-certificates.crt", LANG: "C.UTF-8", TERM: "dumb" },
      stdio: ["ignore", interactive ? "pipe" : "ignore", "pipe"],
      timeout: interactive ? 16 * 60_000 : 120_000, killSignal: "SIGKILL",
    });
    child.stdout?.setEncoding("utf8");
    child.stdout?.on("data", (chunk) => {
      // Keep the native prompt and its warnings together. Never log this buffer.
      if (current.output.length + chunk.length <= maxOutputBytes) current.output += chunk;
      else child.kill("SIGKILL");
    });
    child.stderr?.setEncoding("utf8");
    child.stderr?.on("data", (chunk) => {
      stderr = (stderr + chunk).slice(-maxOutputBytes);
    });
    const exit = await new Promise((resolve, reject) => {
      child.once("error", reject);
      child.once("close", (code) => resolve(code));
    });
    if (exit === null || (interactive && exit !== 0)) {
      current.result = { state: "failed", reason: interactive ? enrollmentFailure(stderr, exit) : undefined };
    } else if (!interactive && exit !== 0 &&
        refreshRejected(stderr)) {
      // Forward a fixed category only. A timeout, a 401 by itself, and a
      // transient service failure do not prove the refresh credential is dead.
      current.result = { state: "failed", reason: "refresh_rejected" };
    } else {
      const cache = await readCache(join(home, "auth.json"));
      current.result = { state: "finished", auth: cache, ok: exit === 0 };
    }
  } catch {
    current.result = { state: "failed" };
  } finally {
    await rm(home, { recursive: true, force: true });
  }
}

createServer(async (request, response) => {
  try {
    if (request.method === "GET" && request.url === "/ready") return send(response, 200, { ready: true });
    const id = request.headers["x-native-lease"];
    if (typeof id !== "string" || !/^[a-f0-9-]{36}$/.test(id)) return send(response, 403, {});
    if (request.method === "GET" && request.url === "/session") {
      if (operation?.id !== id) return send(response, 404, {});
      return send(response, 200, operation.result ?? { state: "running", output: operation.output });
    }
    if (request.method !== "POST" || request.url !== "/session") return send(response, 404, {});
    if (operation?.id === id) return send(response, 202, {});
    if (operation && !operation.result) return send(response, 409, {});
    const { mode, auth } = await readInput(request);
    if (operation?.id === id) return send(response, 202, {});
    if (operation && !operation.result) return send(response, 409, {});
    if (mode !== "enroll" && mode !== "maintain") return send(response, 400, {});
    if (mode === "maintain" && (typeof auth !== "string" || auth.length > maxCacheBytes)) return send(response, 400, {});
    const current = { id, mode, output: "" };
    operation = current;
    void launch(current, mode === "maintain" ? auth : undefined).catch(() => {
      current.result = { state: "failed" };
    });
    return send(response, 202, {});
  } catch {
    return send(response, 400, {});
  }
}).listen(8080, "0.0.0.0");
