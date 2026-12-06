import type { JWTPayload } from "jose";
import type { ServiceBindings } from "./service-credential";

export const githubIssuer = "https://token.actions.githubusercontent.com";
export const deploymentHost = "deploy-credentials.from-trees.com";
export const deploymentAudience = "https://" + deploymentHost;
export const deploymentAdmin = "/v1/admin/deployments";
export const provisioner = (env: ServiceBindings) =>
  env.SERVICE_CREDENTIALS.getByName("cloudflare-token-provisioner");
export const policyStore = (env: ServiceBindings) =>
  env.SERVICE_CREDENTIALS.getByName("github-deployment-policies");
export const hexId = (v: unknown): v is string =>
  typeof v === "string" && /^[a-f0-9]{32}$/.test(v);
const numericId = (v: unknown): v is string =>
  typeof v === "string" && /^[1-9][0-9]{0,19}$/.test(v);
const record = (v: unknown): v is Record<string, unknown> =>
  typeof v === "object" && v !== null && !Array.isArray(v);

interface Permission {
  effect: "allow" | "deny";
  permission_groups: { id: string }[];
  resources: Record<string, string | Record<string, string>>;
}
export interface DeploymentPolicy {
  repository: string;
  repositoryId: string;
  ownerId: string;
  workflow: string;
  policies: Permission[];
}

function resources(value: unknown) {
  if (!record(value) || !Object.keys(value).length) return false;
  return Object.entries(value).every(
    ([resource, scope]) =>
      /^com\.cloudflare\.[A-Za-z0-9_.:-]+$/.test(resource) &&
      (scope === "*" ||
        (record(scope) &&
          Object.keys(scope).length > 0 &&
          Object.entries(scope).every(
            ([key, v]) => /^[A-Za-z0-9_.:-]+$/.test(key) && v === "*",
          ))),
  );
}
export function parsePolicies(raw: string): DeploymentPolicy[] {
  const input: unknown = JSON.parse(raw);
  if (!Array.isArray(input))
    throw Error("Expected an array of deployment policies.");
  const ids = new Set<string>();
  for (const p of input) {
    if (
      !record(p) ||
      !Object.keys(p).every((k) =>
        ["repository", "repositoryId", "ownerId", "workflow", "policies"].includes(k),
      ) ||
      !numericId(p.repositoryId) ||
      ids.has(p.repositoryId) ||
      !numericId(p.ownerId) ||
      typeof p.repository !== "string" ||
      !/^[\w.-]+\/[\w.-]+$/.test(p.repository) ||
      typeof p.workflow !== "string" ||
      !/^\.github\/workflows\/[\w.-]+\.ya?ml$/.test(p.workflow) ||
      !Array.isArray(p.policies) ||
      !p.policies.length ||
      !p.policies.some((rule) => rule?.effect === "allow") ||
      !p.policies.every(
        (rule) =>
          record(rule) &&
          ["allow", "deny"].includes(String(rule.effect)) &&
          Object.keys(rule).every((k) =>
            ["effect", "permission_groups", "resources"].includes(k),
          ) &&
          resources(rule.resources) &&
          Array.isArray(rule.permission_groups) &&
          rule.permission_groups.length &&
          rule.permission_groups.every(
            (g) => record(g) && hexId(g.id) && Object.keys(g).length === 1,
          ),
      )
    ) {
      throw Error(
        "Invalid repository identity, workflow or Cloudflare permissions.",
      );
    }
    ids.add(p.repositoryId);
  }
  return input;
}
export function matchDeployment(
  claims: JWTPayload,
  policies: DeploymentPolicy[],
) {
  const policy = policies.find((p) => p.repositoryId === claims.repository_id);
  if (!policy) return;
  const [owner, repo] = policy.repository.split("/");
  const workflow =
    policy.repository + "/" + policy.workflow + "@refs/heads/main";
  const subjects = [
    "repo:" + policy.repository + ":environment:production",
    "repo:" +
      owner +
      "@" +
      policy.ownerId +
      "/" +
      repo +
      "@" +
      policy.repositoryId +
      ":environment:production",
  ];
  if (
    claims.aud !== deploymentAudience ||
    !subjects.includes(claims.sub || "") ||
    claims.repository !== policy.repository ||
    claims.repository_owner_id !== policy.ownerId ||
    claims.repository_owner !== owner ||
    claims.environment !== "production" ||
    claims.ref !== "refs/heads/main" ||
    claims.event_name !== "push" ||
    claims.workflow_ref !== workflow ||
    (claims.job_workflow_ref !== undefined &&
      claims.job_workflow_ref !== workflow) ||
    typeof claims.sha !== "string" ||
    !/^[a-f0-9]{40}$/.test(claims.sha) ||
    claims.workflow_sha !== claims.sha ||
    !numericId(claims.run_id) ||
    !numericId(claims.run_attempt)
  )
    return;
  return {
    policy,
    run: claims.run_id,
    attempt: claims.run_attempt,
    sha: claims.sha,
    workflow,
  };
}
