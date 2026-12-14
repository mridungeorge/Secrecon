import type { Drift } from "./drift";

/**
 * Outbound alerts for unattended runs: a webhook (Slack-compatible JSON) and/or
 * email through Resend. An alert carries titles, severities and asset names
 * only. Evidence is never included, so nothing masked or sensitive leaves in a
 * notification; the reader opens SecRecon for detail.
 */
type Fetch = (url: string, init?: RequestInit) => Promise<Response>;
export interface AlertResult { channel: "webhook" | "email"; ok: boolean; detail: string }

export function alertText(scopeId: string, drift: Drift, consoleUrl?: string): { subject: string; body: string } {
  const assets = drift.alertable.filter((f) => f.candidate);
  const worse = new Set(drift.worsened.map((f) => f.id));
  const findings = drift.alertable.filter((f) => !f.candidate);
  const subject = `SecRecon: ${findings.length} new or worsened high-severity finding(s), ${assets.length} new asset(s) on ${scopeId}`;
  const lines = [
    subject,
    "",
    ...findings.map((f) => `[${f.severity.toUpperCase()}${worse.has(f.id) ? ", WORSE THAN LAST RUN" : ""}] ${f.title} (${f.assetRef})`),
    ...assets.map((f) => `[NEW ASSET] ${f.title.replace("Unlisted asset: ", "")} (not in scope, not scanned)`),
    "",
    `${drift.resolved.length} finding(s) resolved since the last run.`,
    "No action was taken automatically. Review and approve changes in SecRecon." + (consoleUrl ? ` ${consoleUrl}` : ""),
  ];
  return { subject, body: lines.join("\n") };
}

export async function sendAlerts(scopeId: string, drift: Drift, env: Record<string, string | undefined> = process.env, fetchImpl: Fetch = fetch): Promise<AlertResult[]> {
  if (!drift.alertable.length) return [];
  const { subject, body } = alertText(scopeId, drift, env.SECRECON_PUBLIC_URL);
  const out: AlertResult[] = [];
  const attempt = async (channel: AlertResult["channel"], url: string, init: RequestInit) => {
    try {
      if (!url.startsWith("https://")) throw new Error("destination must be https");
      const res = await fetchImpl(url, { ...init, signal: AbortSignal.timeout(15_000) });
      out.push({ channel, ok: res.ok, detail: `HTTP ${res.status}` });
    } catch (e) {
      out.push({ channel, ok: false, detail: (e as Error).message });
    }
  };
  if (env.ALERT_WEBHOOK) {
    await attempt("webhook", env.ALERT_WEBHOOK, { method: "POST", headers: { "content-type": "application/json" }, body: JSON.stringify({ text: body }) });
  }
  if (env.RESEND_API_KEY && env.ALERT_EMAIL_TO && env.ALERT_EMAIL_FROM) {
    await attempt("email", "https://api.resend.com/emails", {
      method: "POST",
      headers: { "content-type": "application/json", authorization: `Bearer ${env.RESEND_API_KEY}` },
      body: JSON.stringify({ from: env.ALERT_EMAIL_FROM, to: env.ALERT_EMAIL_TO.split(",").map((s) => s.trim()), subject, text: body }),
    });
  }
  return out;
}
