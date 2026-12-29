import {runnerAdmin, manageRunnerFlag} from "./runner-flag";
export {RunnerFlag} from "./runner-flag";
import { manageServices, servicesPath } from "./service-admin";
export { ServiceObservations } from "./service-access";
import { WorkerEntrypoint } from "cloudflare:workers";
import { beginLogin, callbackPath, finishLogin, identify, logout, signedOut, signedOutPath, type OwnerBindings } from "./owner-login";
import { resendCredential, smallBody, validMailbox, type ServiceBindings } from "./service-credential";
export { CustosMail, ServiceCredential } from "./service-credential";
import { deploymentRequest, type DeploymentBindings } from "./deployment";
import { deploymentAdmin, deploymentAudience } from "./deployment-policy";
import { manageDeployments } from "./deployment-admin";
import { manageWorkspaceKeys, workspaceKeysPath } from "./workspace-key-admin";
export { DeploymentLease } from "./deployment";
import { Credential } from "./credential";
import { nativeCredential, nativeSessionLimit, type NativeCodexBindings } from "./native-codex";

import { gitRegistration, gitRepositories, gitTarget, artifactsGit, artifactsHealth, type ArtifactsBindings } from "./artifacts";

export { ArtifactsLease, MetisArtifactsExecution, MetisArtifactsPublisher } from "./artifacts";
export { Credential };
export { NativeCodexPool } from "./native-pool";
export { NativeCodexCredential, NativeCodexRunner } from "./native-codex";
interface Env extends OwnerBindings, NativeCodexBindings, ArtifactsBindings, DeploymentBindings {
  CREDENTIALS: DurableObjectNamespace<Credential>;
}
function reply(
  body: BodyInit | null, status = 200, type = "text/plain; charset=utf-8",
  { nonce, referrerPolicy = "no-referrer" }: { nonce?: string; referrerPolicy?: "no-referrer" | "same-origin" } = {},
) {
  return new Response(body, {
    status, headers: {
      "Content-Type": type, "Cache-Control": "no-store", "X-Content-Type-Options": "nosniff",
      "Referrer-Policy": referrerPolicy, "X-Frame-Options": "DENY",
      "Content-Security-Policy": "default-src 'none'; style-src 'unsafe-inline'; frame-ancestors 'none'; base-uri 'none'; form-action 'self'" +
        (nonce ? " ; script-src 'nonce-" + nonce + "'; connect-src 'self'" : ""),
      "Permissions-Policy": "camera=(), microphone=(), geolocation=()",
    },
  });
}

function layout(heading: string, body: string) { return `<!doctype html>
<html lang="en"><meta charset="utf-8"><meta name="viewport" content="width=device-width,initial-scale=1">
<title>Credential Broker</title>
<style>
:root{font:16px/1.55 system-ui,sans-serif;color:#1e2f25;background:#f4f3eb}
body{margin:0}header,main{max-width:48rem;margin:auto;padding:1.25rem}
header{font-weight:700;border-bottom:1px solid #cbd1c7}
main{padding-top:clamp(2rem,10vw,5rem)}h1{font-size:clamp(2rem,7vw,3.3rem);line-height:1.1;margin:0 0 1.5rem;letter-spacing:-.035em}
section{background:#fff;border:1px solid #cbd1c7;border-radius:1rem;padding:clamp(1.25rem,4vw,2rem)}
h2{font-size:1.25rem;margin:0}p{max-width:55ch;margin:.5rem 0 0}
button{font:inherit;color:white;background:#1e4936;border:0;border-radius:.5rem;padding:.7rem 1rem;margin-top:1rem}
.codex-session+.codex-session{margin-top:1.2rem;padding-top:1rem;border-top:1px solid #cbd1c7}
.codex-session h3{margin:.6rem 0 0}
#native-output{-webkit-user-select:text;user-select:text}
#device-actions button{margin:0 .6rem 0 0}
#device-actions a{display:inline-block;padding:.7rem 0}
pre{white-space:pre-wrap;overflow-wrap:anywhere;background:#eef1ea;padding:1rem;border-radius:.5rem}
.services{overflow-wrap:anywhere}.services details{margin-top:1rem}
.services summary{cursor:pointer;color:#1e4936;font-weight:600}
.services input,.services select{max-width:100%;box-sizing:border-box;font:inherit}
</style>
<header>Credential Broker</header><main><h1>${heading}</h1>${body}</main></html>`; }

function page(contents: string, title = "Codex · ChatGPT Business", extra = "") {
  return layout("Connected accounts", `<section${title === "Service credentials" ? ' class="services"' : ""}><h2>${title}</h2>
${contents}
</section>${extra}<form action="/auth/logout" method="post"><button>Sign out</button></form>`);
}

function signedOutPage(returnTo: string) {
  const signIn = returnTo + (returnTo.includes("?") ? "&amp;" : "?") + "signin=1";
  return reply(layout("You’re signed out of Credentials",
    `<a href="${signIn}">Sign in to Credentials</a>`), 200, "text/html; charset=utf-8");
}

const consolePath = "/v1/admin/native-console";
function consoleUrl(slot: number) { return slot === 1 ? consolePath : consolePath + "?slot=" + slot; }
const sessionLossDescriptions = {
  runner_lease_expired: "The runner's lease expired before the broker confirmed the credential return.",
  validation_lease_expired: "The checkout validation deadline passed before the broker received a final result.",
  maintenance_lease_expired: "The scheduled refresh deadline passed before the broker received a final result.",
  refresh_rejected: "The provider rejected the refresh credential.",
  cache_rejected: "The broker could not accept the authorization returned by its validation or refresh process.",
  maintenance_result_missing: "The validation or refresh process ended without returning usable authorization.",
};
function sessionLossDescription(loss?: { reason: keyof typeof sessionLossDescriptions; at: number }) {
  if (!loss) return "";
  const time = new Intl.DateTimeFormat("en-US", {
    timeZone: "America/Los_Angeles", dateStyle: "medium", timeStyle: "long",
  }).format(loss.at);
  return "<p>" + sessionLossDescriptions[loss.reason] + " " + time + ".</p>";
}

function startForm(slot: number) {
  return '<form method="post" action="' + consoleUrl(slot) +
    '"><button>Run codex login --device-auth</button></form>';
}

const deviceApprovalUrl = "https://auth.openai.com/codex/device";
// Match the pinned CLI's code line only when its original warning is present.
const devicePromptCode = /^2\. Enter this one-time code \(expires in 15 minutes\)\r?\n[ \t]+([A-Z0-9]+-[A-Z0-9]+)\r?\n\r?\nContinue only if you started this login in Codex\. If a website or another person gave you this code, cancel\.$/m;

function consolePage(slot: number) {
  const nonce = crypto.randomUUID();
  const script = `<script nonce="${nonce}">
const output = document.getElementById("native-output");
const statusLine = document.getElementById("console-status");
const actions = document.getElementById("device-actions");
const copy = document.getElementById("copy-code");
const copyStatus = document.getElementById("copy-status");
const approvalUrl = ${JSON.stringify(deviceApprovalUrl)};
let deviceCode;
copy.addEventListener("click", async () => {
  const code = deviceCode;
  if (!code) return;
  try {
    await navigator.clipboard.writeText(code);
    if (deviceCode === code) copyStatus.textContent = "Code copied.";
  } catch {
    if (deviceCode === code) copyStatus.textContent = "Touch and hold the code in the console to copy it.";
  }
});
function showPrompt(text) {
  if (output.textContent !== text) output.textContent = text;
  const match = text.split(/\\r?\\n/).some(line => line.trim() === approvalUrl)
    ? text.match(${devicePromptCode}) : null;
  if (deviceCode !== match?.[1]) copyStatus.textContent = "";
  deviceCode = match?.[1];
  actions.hidden = !deviceCode;
}
const failures = {
  device_login_disabled: "Codex reported that device-code sign-in is unavailable. Check the device-code setting in your ChatGPT Business workspace.",
  timed_out: "The device-code login expired.",
  provider_rejected: "The sign-in service rejected the Codex device-code request.",
  connection_failed: "Codex could not connect securely to the sign-in service.",
  cache_rejected: "Codex returned a session the broker could not save for this account.",
  exchange_failed: "Codex could not exchange the device approval for a session.",
  runner_unavailable: "The broker could not start the native Codex container.",
};
async function poll() {
  try {
    const response = await fetch(${JSON.stringify(consoleUrl(slot))}, {cache:"no-store"});
    if (!response.ok) throw new Error("status_unavailable");
    const session = await response.json();
    showPrompt(session.state === "running" ? (session.output ?? "") : "");
    if (session.state === "verifying") statusLine.textContent = "The broker is verifying the saved authorization.";
    if (session.state === "running") statusLine.textContent = "Native Codex is running.";
    if (session.state === "connected" || session.state === "failed" || session.state === "idle") {
      statusLine.textContent = session.state === "connected"
        ? "Codex authorization saved."
        : (failures[session.reason] ?? "The native login ended.") + " Return to Connected accounts to try again.";
      return;
    }
  } catch {
    showPrompt("");
    statusLine.textContent = "Waiting for the console. Keep this page open to see the native Codex prompt.";
  }
  window.setTimeout(poll, 2000);
}
poll();
</script>`;
  return reply(page('<p>This is the output of the Codex process you started. Follow its instructions and warnings.</p>' +
    '<p id="console-status" role="status">Starting the native Codex console…</p>' +
    '<pre id="native-output" aria-label="Native Codex output"></pre>' +
    '<div id="device-actions" hidden><button id="copy-code" type="button">Copy code</button>' +
    '<a href="' + deviceApprovalUrl + '" target="_blank" rel="noopener noreferrer">Open OpenAI sign-in</a>' +
    '<p id="copy-status" role="status"></p></div>' +
    '<p><a href="/">Connected accounts</a></p>' + script), 200, "text/html; charset=utf-8", { nonce, referrerPolicy: "same-origin" });
}

const mailPath = "/v1/admin/resend";

async function manageResend(request: Request, env: Env, subject: string) {
  const credential = resendCredential(env);
  if (request.method === "POST") {
    if (request.headers.get("Origin") !== new URL(request.url).origin) return reply("Access denied", 403);
    if (request.headers.get("Content-Type")?.split(";")[0] !== "application/x-www-form-urlencoded") return reply("Expected a form", 415);
    const body = await smallBody(request);
    if (!body) return reply("Invalid form", 400);
    const form = new URLSearchParams(body);
    const revision = form.get("version");
    if (!revision || !/^\d{1,12}$/.test(revision)) return reply("Invalid version", 400);
    const action = form.get("action");
    let value = null;
    if (action === "save") {
      const key = form.get("key"), sender = form.get("sender")?.trim();
      if (!key || !/^re_[A-Za-z0-9_-]{8,200}$/.test(key) || !validMailbox(sender)) return reply("Enter the Resend key and a verified sender address.", 400);
      value = {key, sender};
    } else if (action !== "disconnect") return reply("Invalid action", 400);
    if (!await credential.replace(Number(revision), value, subject)) return reply("The credential changed. Reload before editing.", 409);
    return new Response(null, { status:303, headers:{ Location:mailPath, "Cache-Control":"no-store" } });
  }
  const status = await credential.status();
  const revision = '<input type="hidden" name="version" value="' + status.version + '">';
  const content = '<p>' + (status.configured ? "Configured" : "Awaiting enrollment") + ' · Custos sign-in email</p>' +
    '<form action="' + mailPath + '" method="post">' + revision + '<input type="hidden" name="action" value="save">' +
    '<p><label>Verified sender address <input type="email" name="sender" required></label></p>' +
    '<p><label>Resend sending key <input type="password" autocomplete="new-password" name="key" required></label></p>' +
    '<button>' + (status.configured ? "Replace credential" : "Save credential") + '</button></form>' +
    (status.configured ? '<form action="' + mailPath + '" method="post">' + revision +
    '<input type="hidden" name="action" value="disconnect"><button>Disconnect Resend</button></form>' : "") +
    '<p><a href="/">Connected accounts</a></p>';
  return reply(page(content, "Resend"), 200, "text/html; charset=utf-8", { referrerPolicy:"same-origin" });
}

export default class Broker extends WorkerEntrypoint<Env> {
  async fetch(request: Request) {
    const url = new URL(request.url);
    if (url.origin === deploymentAudience) return deploymentRequest(request, this.env);
    if (url.protocol !== "https:" || url.host !== this.env.ADMIN_HOST) return reply("Not found", 404);
    if (url.pathname.startsWith("/git/")) return artifactsGit(request, this.env, this.ctx);
    if (url.pathname === callbackPath && request.method === "GET") return finishLogin(request, this.env);
    if (url.pathname === "/auth/logout" && request.method === "POST") return logout(request);
    if (url.pathname === signedOutPath && request.method === "GET") {
      if (await identify(request, this.env)) return new Response(null, { status: 303, headers: { Location: "/", "Cache-Control": "no-store" } });
      return signedOutPage("/");
    }
    const ownerPage = [gitAdmin, runnerAdmin, mailPath, deploymentAdmin, servicesPath, workspaceKeysPath].includes(url.pathname);
    if (request.method !== "GET" && (request.method !== "POST" || (url.pathname !== consolePath && !ownerPage))) {
      return reply("Method not allowed", 405);
    }
    if (url.pathname !== "/" && url.pathname !== "/v1/admin/status" && url.pathname !== consolePath && !ownerPage) {
      return reply("Not found", 404);
    }
    const identity = await identify(request, this.env);
    if (!identity) {
      if (request.method === "GET" && (url.pathname === "/" || request.headers.get("Sec-Fetch-Mode") === "navigate")) {
        const slot = url.searchParams.get("slot");
        const returnTo = url.pathname + (slot && /^\d{1,2}$/.test(slot) ? "?slot=" + slot : "");
        const loggedOut = signedOut(request);
        if (loggedOut && url.searchParams.get("signin") !== "1") return signedOutPage(returnTo);
        return beginLogin(this.env, returnTo, loggedOut);
      }
      return reply("Access denied", 403);
    }
    if (ownerPage) {
      if (identity.role !== "owner") return reply("Access denied", 403);
      try {
        if (url.pathname === gitAdmin) return await manageGit(request, this.env, identity.subject);
        if (url.pathname === runnerAdmin) {
          const result=await manageRunnerFlag(request,this.env,identity.subject,page);
          return typeof result==="string"?reply(result,200,"text/html; charset=utf-8",{referrerPolicy:"same-origin"}):result;
        }
        if (url.pathname === servicesPath) return await manageServices(request, this.env, identity.subject, page, reply);
        if (url.pathname === workspaceKeysPath)
          return await manageWorkspaceKeys(request, this.env, identity.subject, this.env.DEPLOYMENT_ACCOUNT_ID, page, reply);
        return url.pathname === mailPath ? await manageResend(request, this.env, identity.subject) :
          await manageDeployments(request, this.env, identity.subject, page, reply);
      } catch { return reply("Credential service unavailable", 503); }
    }
    const limit = nativeSessionLimit(this.env);
    const slot = Number(url.searchParams.get("slot") ?? "1");
    if (!Number.isInteger(slot) || slot < 1 || slot > limit) return reply("Not found", 404);
    const credential = identity.role === "owner" ? nativeCredential(this.env, identity.subject, slot) : undefined;
    const enabled = this.env.NATIVE_CODEX_CONSOLE === "enabled" && !!credential;
    try {
      if (url.pathname === consolePath) {
        if (!enabled || !credential) return reply("Access denied", 403);
        if (request.method === "POST") {
          if (request.headers.get("Origin") !== url.origin) return reply("Access denied", 403);
          const result = await credential.startConsole();
          return result === "started" || result === "busy" || result === "failed" ? consolePage(slot) : reply("Enrollment is unavailable", 409);
        }
        const session = await credential.consoleStatus();
        // Strip only ANSI display styling. Leave the native prompt text, including warnings, intact.
        const output = "output" in session && typeof session.output === "string"
          ? session.output.replace(/\x1b\[[0-9;]*m/g, "") : undefined;
        return reply(JSON.stringify({ state: session.state, output, reason: "reason" in session ? session.reason : undefined }), 200, "application/json");
      }
      const native = await credential?.status();
      const sessions = enabled ? await Promise.all(Array.from({ length: limit }, async (_, index) => {
        const number = index + 1;
        const state = number === slot ? native : await nativeCredential(this.env, identity.subject, number)?.status();
        return { slot: number, ...state };
      })) : [];
      if (url.pathname === "/") {
        const operations = { task: "Checked out by an execution runner", validation: "Validating authorization",
          enrollment: "Signing in", maintenance: "Refreshing authorization" };
        const signInNeeded = sessions.length > 0 && sessions.every(session => session.health === "reauthorize" || session.health === "unconnected");
        const description = !enabled ? "<p>The cloud Codex console is unavailable.</p>" :
          (signInNeeded ? "<p>All configured sessions need sign-in before work can start.</p>" : "") +
          sessions.map((session) => '<div class="codex-session"><h3>Session ' + session.slot + '</h3>' +
            (session.pendingVerification ? sessionLossDescription(session.pendingVerification) +
              "<p>The broker is verifying the saved authorization before this session can serve another task.</p>" :
             session.health === "connected" ? (session.lastProbe?.outcome === "validation_failed"
              ? "<p>Last authorization check failed. The broker will validate again before checkout.</p>"
              : "<p>Codex authorization is saved.</p>") :
             session.health === "reauthorize" ? "<p>Sign in again to use this session.</p>" +
               sessionLossDescription(session.sessionLoss) + startForm(session.slot) :
              session.health === "leased" && session.operation && session.leaseExpiresAt
                ? "<p>" + operations[session.operation] + ".</p><p>Lease expires " +
                  new Intl.DateTimeFormat("en-US", { timeZone: "America/Los_Angeles", dateStyle: "medium", timeStyle: "long" })
                    .format(session.leaseExpiresAt) + ".</p>" +
                  (session.operation === "enrollment" ? startForm(session.slot) : "") :
              "<p>Start a separate Codex login for this session.</p>" + startForm(session.slot)) +
            (session.lastResolvedLoss ? "<details><summary>Previous session incident</summary>" +
              sessionLossDescription(session.lastResolvedLoss) + "</details>" : "") + "</div>").join("");
        // The browser needs the same-origin form POST's Origin for the CSRF check.
        return reply(page(description, "Codex · ChatGPT Business", identity.role === "owner" ?
          '<section><h2>Service credentials</h2><a href="' + servicesPath + '">Manage accounts and service access</a><p><a href="' + gitAdmin + '">Codex Git access</a></p><p><a href="' + runnerAdmin + '">CI runner access</a></p></section><section><h2>Resend</h2><a href="' + mailPath + '">Manage sending credential</a></section><section><h2>GitHub deployments</h2><a href="' + deploymentAdmin + '">Manage deployment credentials and policies</a></section><section><h2>Workspace OIDC</h2><a href="' + workspaceKeysPath + '">Install workspace encryption keys</a></section>' : ""), 200, "text/html; charset=utf-8", { referrerPolicy: "same-origin" });
      }
      const account = await this.env.CREDENTIALS.getByName(identity.namespace).status();
      return reply(JSON.stringify({
        enrollment: enabled ? "native_console" : "unavailable", account, native,
        artifacts: artifactsHealth(this.env),
        ...(enabled ? { sessions } : {}),
      }), 200, "application/json");
    } catch {
      return reply("Status unavailable", 503);
    }
  }
}

const gitAdmin = "/v1/admin/codex-git";

async function manageGit(request: Request, env: Env, actor: string) {
  const html = (content: string) => reply(page(content, "Codex Git access"), 200,
    "text/html; charset=utf-8", { referrerPolicy: "same-origin" });
  const back = '<p><a href="/">Connected accounts</a></p>';
  if (request.method === "POST") {
    if (request.headers.get("Origin") !== new URL(request.url).origin) return reply("Access denied", 403);
    if (request.headers.get("Content-Type")?.split(";")[0] !== "application/x-www-form-urlencoded")
      return reply("Expected a form", 415);
    const form = new URLSearchParams(await smallBody(request) ?? "");
    const repo = form.get("repository") ?? "";
    const version = form.get("version") ?? "";
    const action = form.get("action");
    const target = gitTarget(env, repo);
    if (!target || !/^\d{1,12}$/.test(version)) return reply("Invalid repository or revision", 400);

    let key = "";
    let value = null;
    if (action === "generate") {
      const hex = (bytes: Uint8Array) => Array.from(bytes, b => b.toString(16).padStart(2, "0")).join("");
      key = hex(crypto.getRandomValues(new Uint8Array(32)));
      const clientSha256 = hex(new Uint8Array(await crypto.subtle.digest("SHA-256", new TextEncoder().encode(key))));
      value = { clientSha256, remote: target.remote, binding: target.binding };
    } else if (action !== "revoke") return reply("Invalid action", 400);
    if (!await gitRegistration(env, repo).replace(Number(version), value, actor))
      return reply("Access changed. Reload before editing.", 409);
    if (key) return html(`<p>Read access granted for <strong>${repo}</strong>.</p>
      <p>Copy this key now. You cannot view it again.</p><pre>${key}</pre>
      <p>Save it as the Codex Cloud HTTP secret <code>CODEX_GIT_KEY</code> restricted to
      <code>${new URL(request.url).hostname}</code>. Keep it out of chat and repository files.</p>
      <p><a href="${gitAdmin}">Return to Codex Git access</a></p>`);
    return new Response(null, { status: 303, headers: { Location: gitAdmin, "Cache-Control": "no-store" } });
  }

  // Only validated repository slugs from the read allowlist are interpolated.
  const cards = await Promise.all(gitRepositories(env).map(async repo => {
    const { version, configured } = await gitRegistration(env, repo).status();
    const fields = `<input type="hidden" name="repository" value="${repo}">
      <input type="hidden" name="version" value="${version}">`;
    return `<div class="codex-session services"><h3>${repo}</h3>
      <p>${configured ? "Registered. Replacing the key immediately disables the previous key." : "No key registered."}</p>
      <form method="post">${fields}<button name="action" value="generate">${configured ? "Rotate key" : "Generate key"}</button></form>
      ${configured ? `<form method="post">${fields}<button name="action" value="revoke">Revoke access</button></form>` : ""}</div>`;
  }));
  return html("<p>Codex Cloud can clone and fetch each registered repository. Pushes are blocked.</p>" +
    (cards.join("") || "<p>No Artifacts repositories are configured for read access.</p>") + back);
}
