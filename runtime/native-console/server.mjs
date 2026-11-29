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

async function launch(current, auth) {
  const home = await mkdtemp(join(tmpdir(), "codex-broker-"));
  try {
    if (auth) await writeFile(join(home, "auth.json"), auth, { mode: 0o600, flag: "wx" });
    const interactive = current.mode === "enroll";
    const child = spawn("codex", [
      "-c", 'cli_auth_credentials_store="file"', "-c", 'forced_login_method="chatgpt"',
      ...commands[current.mode],
    ], {
      cwd: home, env: { PATH: process.env.PATH, HOME: home, CODEX_HOME: home, LANG: "C.UTF-8", TERM: "dumb" },
      stdio: ["ignore", interactive ? "pipe" : "ignore", "ignore"],
      timeout: interactive ? 16 * 60_000 : 120_000, killSignal: "SIGKILL",
    });
    child.stdout?.setEncoding("utf8");
    child.stdout?.on("data", (chunk) => {
      // Keep the native prompt and its warnings together. Never log this buffer.
      if (current.output.length + chunk.length <= maxOutputBytes) current.output += chunk;
      else child.kill("SIGKILL");
    });
    const exit = await new Promise((resolve, reject) => {
      child.once("error", reject);
      child.once("close", (code) => resolve(code));
    });
    if (exit === null || (interactive && exit !== 0)) {
      current.result = { state: "failed" };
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
    if (operation) return send(response, operation.id === id ? 202 : 409, {});
    const { mode, auth } = await readInput(request);
    if (operation) return send(response, operation.id === id ? 202 : 409, {});
    if (mode !== "enroll" && mode !== "maintain") return send(response, 400, {});
    if (mode === "maintain" && (typeof auth !== "string" || auth.length > maxCacheBytes)) return send(response, 400, {});
    operation = { id, mode, output: "" };
    void launch(operation, mode === "maintain" ? auth : undefined).catch(() => {
      operation.result = { state: "failed" };
    });
    return send(response, 202, {});
  } catch {
    return send(response, 400, {});
  }
}).listen(8080, "0.0.0.0");
