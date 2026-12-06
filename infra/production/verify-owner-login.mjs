// Public, unauthenticated probes. Stop at the email form before issuing any codes.
import assert from "node:assert/strict";
import { createHash, randomBytes } from "node:crypto";
import { readFileSync } from "node:fs";

const custos = "https://signin.from-trees.com";
const fresh = () => randomBytes(32).toString("base64url");
const callback = team => team + "/cdn-cgi/access/callback";

async function checkLoginForm(response) {
  assert.equal(response.status, 200, "Custos rejected the authorization request");
  assert.match(response.headers.get("content-type") ?? "", /text\/html/i);
  if (!(await response.text()).includes('action="/login/start"')) throw Error("Expected the Custos email sign-in form");
}

export async function verifyOwnerLogin(mode, { team, host, clientId }, request = fetch) {
  if (!/^https:\/\/[a-z0-9-]+\.cloudflareaccess\.com$/.test(team)) throw Error("Invalid Access team issuer");
  const get = url => request(url, { redirect: "manual", signal: AbortSignal.timeout(15000) });
  if (mode === "registration") {
    if (!clientId) throw Error("Missing Custos client ID");
    const url = new URL("/authorize", custos);
    url.search = new URLSearchParams({
      client_id: clientId, redirect_uri: callback(team), response_type: "code", scope: "openid email",
      state: fresh(), nonce: fresh(), code_challenge_method: "S256",
      code_challenge: createHash("sha256").update(fresh()).digest("base64url"),
    }).toString();
    return checkLoginForm(await get(url));
  }
  if (mode !== "redirect" || !/^[a-z0-9.-]+\.[a-z]+$/.test(host)) throw Error("Invalid owner login probe");
  let url = new URL("https://" + host);
  for (let hops = 0; hops < 10; hops++) {
    const response = await get(url);
    if (url.origin === custos) {
      const p = url.searchParams;
      if (url.pathname !== "/authorize" || p.get("redirect_uri") !== callback(team) ||
          p.get("response_type") !== "code" || p.get("code_challenge_method") !== "S256" ||
          !p.get("client_id") || !p.get("state") || !/^[\w-]{43}$/.test(p.get("code_challenge") ?? "") ||
          !["openid", "email"].every(s => p.get("scope")?.split(" ").includes(s))) {
        throw Error("Unexpected Custos authorization request");
      }
      return checkLoginForm(response);
    }
    const location = response.headers.get("location");
    if (!location || ![301, 302, 303, 307, 308].includes(response.status)) throw Error("Owner login did not redirect to Custos");
    url = new URL(location, url);
    if (![team, custos].includes(url.origin) || url.username || url.password) throw Error("Unexpected owner login origin");
  }
  throw Error("Owner login exceeded the redirect limit");
}

if (import.meta.main) {
  await verifyOwnerLogin(process.argv[2], {
    team: process.env.BROKER_ACCESS_ISSUER, host: process.env.TF_VAR_broker_host,
    clientId: process.argv[2] === "registration" ? readFileSync(0, "utf8").trim() : undefined,
  });
  console.log("Verified Custos owner login " + process.argv[2]);
}
