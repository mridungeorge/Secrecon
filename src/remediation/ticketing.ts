import type { Finding } from "../types";

/**
 * Hand a finding to the team's ticketing system (Jira Cloud or Freshdesk).
 * This sends information outside SecRecon, so the API route requires a scope
 * approver to trigger it, per finding, and records what was sent and where.
 * The ticket carries the finding as shown in the console: evidence is already
 * masked, and no secret or full account name is added here.
 */
type Fetch = (url: string, init?: RequestInit) => Promise<Response>;
export interface Ticket { system: "jira" | "freshdesk"; key: string; url: string }

export function ticketingConfigured(env: Record<string, string | undefined> = process.env): "jira" | "freshdesk" | null {
  if (env.JIRA_BASE_URL && env.JIRA_EMAIL && env.JIRA_API_TOKEN && env.JIRA_PROJECT_KEY) return "jira";
  if (env.FRESHDESK_DOMAIN && env.FRESHDESK_API_KEY && env.TICKET_REQUESTER_EMAIL) return "freshdesk";
  return null;
}

export function ticketBody(f: Finding, scopeId: string): { summary: string; text: string } {
  const ids = [...(f.mapping.attack ?? []), ...(f.mapping.atlas ?? []), ...(f.mapping.owaspLlm ?? []), ...(f.mapping.owaspWeb ?? []), ...(f.mapping.ism ?? [])];
  return {
    summary: `[SecRecon][${f.severity.toUpperCase()}] ${f.title}`.slice(0, 250),
    text: [
      `Asset: ${f.assetRef}`,
      `Scope: ${scopeId}`,
      `Severity: ${f.severity}${f.intel?.kev.length ? " (exploited in the wild: CISA KEV)" : ""}`,
      ids.length ? `References: ${ids.join(", ")}` : "",
      "",
      f.description,
      "",
      "Evidence (masked):",
      ...f.evidence.slice(0, 20).map((e) => `- ${e}`),
      "",
      "Raised from SecRecon. Changes need approval in SecRecon before they are applied.",
    ].filter((l, i, a) => l !== "" || a[i - 1] !== "").join("\n"),
  };
}

export async function createTicket(f: Finding, scopeId: string, env: Record<string, string | undefined> = process.env, fetchImpl: Fetch = fetch): Promise<Ticket> {
  const system = ticketingConfigured(env);
  if (!system) throw new Error("no ticketing system is configured (set the JIRA_* or FRESHDESK_* variables)");
  const { summary, text } = ticketBody(f, scopeId);
  if (system === "jira") {
    const base = env.JIRA_BASE_URL!.replace(/\/+$/, "");
    if (!/^https:\/\/[\w.-]+$/.test(base)) throw new Error("JIRA_BASE_URL must be an https origin");
    const res = await fetchImpl(`${base}/rest/api/3/issue`, {
      method: "POST",
      headers: { "content-type": "application/json", accept: "application/json", authorization: `Basic ${Buffer.from(`${env.JIRA_EMAIL}:${env.JIRA_API_TOKEN}`).toString("base64")}` },
      body: JSON.stringify({ fields: {
        project: { key: env.JIRA_PROJECT_KEY }, issuetype: { name: env.JIRA_ISSUE_TYPE || "Task" }, summary, labels: ["secrecon"],
        description: { type: "doc", version: 1, content: text.split("\n\n").map((para) => ({ type: "paragraph", content: [{ type: "text", text: para || " " }] })) },
      } }),
      signal: AbortSignal.timeout(20_000),
    });
    if (!res.ok) throw new Error(`Jira returned HTTP ${res.status}`);
    const key = ((await res.json()) as { key: string }).key;
    return { system, key, url: `${base}/browse/${key}` };
  }
  const domain = env.FRESHDESK_DOMAIN!;
  if (!/^[a-z0-9-]+$/i.test(domain)) throw new Error("FRESHDESK_DOMAIN is the subdomain only, e.g. 'acme' for acme.freshdesk.com");
  const base = `https://${domain}.freshdesk.com`;
  const res = await fetchImpl(`${base}/api/v2/tickets`, {
    method: "POST",
    headers: { "content-type": "application/json", authorization: `Basic ${Buffer.from(`${env.FRESHDESK_API_KEY}:X`).toString("base64")}` },
    body: JSON.stringify({ subject: summary, description: text.replace(/\n/g, "<br>"), email: env.TICKET_REQUESTER_EMAIL, priority: f.severity === "critical" ? 4 : f.severity === "high" ? 3 : 2, status: 2, tags: ["secrecon"] }),
    signal: AbortSignal.timeout(20_000),
  });
  if (!res.ok) throw new Error(`Freshdesk returned HTTP ${res.status}`);
  const id = String(((await res.json()) as { id: number }).id);
  return { system, key: id, url: `${base}/a/tickets/${id}` };
}
