import { createHash } from "node:crypto";

export function resolveOwnerLinks(adminRoles, links, ownerEmail) {
  const owners = Object.keys(adminRoles).filter(id => adminRoles[id] === "owner");
  if (owners.length !== 1) throw new Error("Expected a single existing owner grant.");
  const subjects = new Map(Object.keys(adminRoles).map(subject => [
    createHash("sha256").update(subject).digest("hex"), subject,
  ]));
  const identities = Object.create(null);
  const linked = new Set();
  for (const [sub, link] of Object.entries(links)) {
    const subject = subjects.get(link?.subjectHash);
    if (!/^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$/.test(sub) || !subject || linked.has(subject) ||
        typeof link.email !== "string" || !/^[^@\s]+@[^@\s]+$/.test(link.email) ||
        (subject === owners[0] && link.email !== ownerEmail)) {
      throw new Error("Invalid Custos identity link to an existing Credentials user.");
    }
    identities[sub] = { subject, email: link.email };
    linked.add(subject);
  }
  if (!linked.has(owners[0])) throw new Error("The existing owner requires an explicit Custos identity link.");
  return { identities, owner: owners[0] };
}
