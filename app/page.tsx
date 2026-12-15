"use client";
import { useCallback, useEffect, useMemo, useRef, useState } from "react";
import DomainScan from "./DomainScan";
import { assistantUrl, findingPrompt, runPrompt, type Assistant } from "@/lib/aiPrompt";
import { redact } from "@/src/redactText";
import { ComplianceView, IdentityRiskCard, TrendView, type Drift, type E8Report, type IdentityRisk } from "./Views";
import { Count, Empty, Gauge, Icon, Meter, PlayIcon, Route, SEVS, SevBar, SevChip, countSev, sevClass, sevRank, sevSummary, withTransition, type Sev } from "./ui";

interface Finding {
  id: string;
  checkId: string;
  assetRef: string;
  title: string;
  description: string;
  severity: Sev;
  evidence: string[];
  mapping: { attack?: string[]; atlas?: string[]; owaspLlm?: string[]; owaspWeb?: string[]; owaspAgentic?: string[]; nistAiRmf?: string[]; ism?: string[] };
  cves?: string[];
  intel?: { kev: string[]; epss?: number };
  candidate?: boolean;
  /** How sure the assessor is, set by the check that produced the finding (never by a model). */
  confidence?: "low" | "medium" | "high";
}
interface ActionItem {
  id: string;
  findingId: string;
  title: string;
  tier: string;
  owasp: string[];
  plan: string;
  assetRef?: string;
  state: "pending" | "approved" | "declined";
  remediator?: string;
  applied?: string;
  appliedDetail?: string;
}
interface DetectionRule {
  format: string;
  title: string;
  body: string;
  coversChecks: string[];
}
interface CoverageRow {
  checkId: string;
  title: string;
  severity: Sev;
  covered: boolean;
  by: string[];
}
interface AttackChain {
  title: string;
  narrative: string;
  findingIds: string[];
  attack: string[];
  atlas: string[];
  severity: Sev;
}
interface Analysis {
  source: string;
  chains: AttackChain[];
  summary: { headline: string; executiveSummary: string; priorities: string[] };
  remediations?: { findingId: string; origin?: "agent" | "builtin" }[];
  tailored?: number;
  warnings: string[];
}
interface Snapshot {
  analysis?: Analysis;
  findings: Finding[];
  actions: ActionItem[];
  detections: DetectionRule[];
  coverage: CoverageRow[];
  posture: number | null;
  /** Served by the engine, so the console never states a version or a weight of its own. */
  frameworks?: { attackEnterprise: string; atlas: string; owaspLlm: string };
  postureWeights?: Record<string, number>;
  scopeId?: string;
  startedAt?: string;
  finishedAt?: string;
  trigger?: string;
  drift?: Drift;
  compliance?: E8Report;
  identityRisk?: IdentityRisk;
  /** A recorded example run, not a live result. */
  sample?: { recordedAt: string };
  /** Set when the server runs as a public demo (no accounts; one workspace per browser). */
  publicMode?: { retentionDays: number } | null;
  /** An engagement holds this workspace's lock (possibly started from another tab or left running after a disconnect). */
  running?: boolean;
  progress?: { startedAt: string; i: number | null; phase: string | null } | null;
}
interface ScopeInfo {
  key: string;
  kind: "selftest" | "estate" | "domain";
  label: string;
  scopeId: string;
  owner: string;
  signatory: string;
  expiresAt: string;
  allowValidation: boolean;
  inference: string;
  approvers: string[];
  cadence?: string;
  allowPortScan?: boolean;
  assets: { kind: string; type: string; value: string; labOnly: boolean }[];
}
interface TraceLine {
  cls: string;
  ag?: string;
  text: string;
}
const PHASE_NAMES = ["Authorize", "Inventory", "Assess", "Correlate", "Validate", "Defend", "Report", "Approve"];
/** The public intro's scrolling ticker: what SecRecon actually does, no claims beyond the code. */
const TICKER = [
  "Read-only checks", "DNS ownership proof", "MITRE ATT&CK v20.1", "MITRE ATLAS v2026.11",
  "OWASP LLM Top 10", "D3FEND hardening", "Attack chains", "Evidence-checked AI",
  "Essential Eight view", "Human approval gate", "Append-only audit log", "No weaponised exploits",
];

type View = "dashboard" | "engagements" | "domains" | "scope" | "findings" | "compliance" | "trend" | "approvals" | "detections";
const NAV: { group: string; items: [View, string][] }[] = [
  { group: "", items: [["dashboard", "Dashboard"]] },
  { group: "Assess", items: [["engagements", "Engagements"], ["domains", "Scan a domain"], ["scope", "Scope"]] },
  { group: "Results", items: [["findings", "Findings"], ["compliance", "Compliance"], ["trend", "Trend"]] },
  { group: "Respond", items: [["approvals", "Approvals"], ["detections", "Detections"]] },
];
const PAGES: Record<View, { title: string; lede: string }> = {
  dashboard: { title: "Dashboard", lede: "Where the estate stands, what links together, and what needs your decision." },
  engagements: { title: "Engagements", lede: "Run an assessment of one scope and watch each phase as it happens." },
  domains: { title: "Scan a domain", lede: "Prove you own a domain, then run a read-only scan of it. Nothing is scanned without proof of ownership." },
  scope: { title: "Scope and authorisation", lede: "Nothing runs outside these manifests. Each needs a valid attestation, and every real asset must pass the ownership check." },
  findings: { title: "Findings", lede: "Every weakness found, with its evidence, framework mappings and proposed fix." },
  compliance: { title: "Compliance", lede: "ASD Essential Eight indication, with the ISM controls the evidence touches." },
  trend: { title: "Trend", lede: "How this scope changes between runs, and when it is re-scanned." },
  approvals: { title: "Approvals", lede: "Changes are proposed, never auto-applied. You approve first; applying is a second, separate step, and only where a reversible fix exists." },
  detections: { title: "Detections", lede: "For each finding, would a generated rule catch an attempt to use it?" },
};
/** Which part of the estate a check belongs to, from its id prefix. */
const SURFACES: Record<string, string> = {
  ai: "AI agents", web: "Web surface", identity: "Identity and access", repo: "Code and secrets", appsec: "Application security",
  dns: "Email and DNS", network: "Network", cloud: "Cloud", host: "Hosts",
};
const surfaceOf = (checkId: string) => SURFACES[checkId.split(".")[0] ?? ""] ?? "Other";
const clock = (iso?: string) => (iso ? new Date(iso).toLocaleTimeString([], { hour: "2-digit", minute: "2-digit" }) : "");
const took = (a?: string, b?: string) => {
  if (!a || !b) return "";
  const s = Math.round((Date.parse(b) - Date.parse(a)) / 1000);
  return s >= 60 ? `${Math.floor(s / 60)} min ${s % 60} s` : `${s} s`;
};

/** Hand a finding (or a run) to a general AI assistant for a second opinion. Nothing is sent until a button is pressed. */
function AskAI({ prompt, what }: { prompt: string; what: string }) {
  const [note, setNote] = useState("");
  const copy = async () => { try { await navigator.clipboard.writeText(prompt); return true; } catch { return false; } };
  const ask = (a: Assistant) => {
    const name = a === "claude" ? "Claude" : "ChatGPT";
    const url = assistantUrl(a, prompt);
    window.open(url, "_blank", "noopener,noreferrer");
    copy().then((ok) => setNote(url.includes("?q=") ? `Opened ${name} with the prompt filled in.` : ok ? `The prompt is long, so it was copied: paste it into ${name}.` : `Opened ${name}. Copy the prompt with the button and paste it there.`));
  };
  return (
    <div className="askai">
      <div className="btnrow">
        <button className="btn ghost sm" onClick={() => ask("claude")}>Open in Claude</button>
        <button className="btn ghost sm" onClick={() => ask("chatgpt")}>Open in ChatGPT</button>
        <button className="btn ghost sm" onClick={() => copy().then((ok) => setNote(ok ? "Prompt copied." : "Copy failed: your browser blocked the clipboard."))}>Copy prompt</button>
      </div>
      <p className="fineprint">Opens a new tab with {what}, secrets removed. That service&apos;s own privacy terms apply.</p>
      {note && <p role="status" className="muted">{note}</p>}
    </div>
  );
}

/** "Fix with Claude": the SiteRecon / RepoRecon section with the full prompt, open links and downloads. */
function FixWithClaude({ prompt, findings }: { prompt: string; findings: Finding[] }) {
  const [note, setNote] = useState("");
  const copy = async () => { try { await navigator.clipboard.writeText(prompt); return true; } catch { return false; } };
  const open = (a: Assistant) => {
    window.open(assistantUrl(a, prompt), "_blank", "noopener,noreferrer");
    copy().then((ok) => setNote(ok ? "Prompt copied. If the chat opens blank, paste it." : "Opened. Copy the prompt with the button and paste it."));
  };
  const download = (name: string, type: string, body: string) => {
    const url = URL.createObjectURL(new Blob([body], { type }));
    const a = Object.assign(document.createElement("a"), { href: url, download: name });
    a.click(); setTimeout(() => URL.revokeObjectURL(url), 1000);
  };
  const json = () => JSON.stringify(findings.map(({ id, checkId, assetRef, title, description, severity, evidence, mapping, cves, confidence }) => ({ id, checkId, assetRef, title, description, severity, evidence: evidence.map(redact), mapping, cves, confidence })), null, 2);
  return (
    <section className="panel fixai" id="fix-with-claude" aria-labelledby="fixai-h">
      <div className="sechead"><h2 id="fixai-h">Fix with Claude</h2><span className="sub">{findings.length} finding{findings.length === 1 ? "" : "s"}</span></div>
      <p className="prose">A prompt built from the findings above. Paste it into Claude, or ChatGPT, to get the exact changes.</p>
      <textarea className="promptbox" readOnly value={prompt} aria-label="Fix prompt" rows={9} spellCheck={false} />
      <div className="btnrow">
        <button className="btn" onClick={() => copy().then((ok) => setNote(ok ? "Prompt copied." : "Copy failed: your browser blocked the clipboard. Select the text above and copy it."))}>Copy prompt</button>
        <button className="btn ghost" onClick={() => open("claude")}>Open in Claude</button>
        <button className="btn ghost" onClick={() => open("chatgpt")}>Open in ChatGPT</button>
        <button className="btn ghost" onClick={() => download("secrecon-fix-prompt.md", "text/markdown", prompt + "\n")}>Download Markdown</button>
        <button className="btn ghost" onClick={() => download("secrecon-findings.json", "application/json", json() + "\n")}>Download JSON</button>
      </div>
      <p className="fineprint">If a link opens a blank chat, the prompt is already on your clipboard, so just paste it. Secrets are removed before anything is copied. Claude and ChatGPT have their own privacy terms.</p>
      {note && <p role="status" className="muted">{note}</p>}
    </section>
  );
}

function Badges({ f }: { f: Finding }) {
  const m = f.mapping;
  const all: [string, string][] = [
    ...(m.attack ?? []).map((x) => ["atk", `ATT&CK ${x}`] as [string, string]),
    ...(m.atlas ?? []).map((x) => ["atl", x] as [string, string]),
    ...[...(m.owaspLlm ?? []), ...(m.owaspWeb ?? []), ...(m.owaspAgentic ?? [])].map((x) => ["owasp", `OWASP ${x}`] as [string, string]),
    ...(m.nistAiRmf ?? []).map((x) => ["", `NIST AI RMF ${x}`] as [string, string]),
    ...(m.ism ?? []).map((x) => ["", x] as [string, string]),
  ];
  if (!all.length) return null;
  return <div className="meta">{[...new Map(all.map((b) => [b[1], b])).values()].map(([c, t]) => (<span key={t} className={"badge " + c}>{t}</span>))}</div>;
}

function AttackChains({ a, findings, onOpen }: { a: Analysis; findings: Finding[]; onOpen: (id: string) => void }) {
  const byId = new Map(findings.map((f) => [f.id, f]));
  if (!a.chains.length) {
    const why = a.warnings.filter((w) => /^analyst/i.test(w));
    return (
      <section className="panel" aria-labelledby="chains-h">
        <div className="sechead"><h2 id="chains-h">Attack chains</h2></div>
        <p className="prose">
          {a.source === "deterministic"
            ? "No model is routed for this scope, so findings were not correlated into chains."
            : why.length
              ? "None this run: the analyst agent did not return an answer, so no chains are shown. The findings themselves are unaffected."
              : "The analyst agent linked no findings into a chain in this run."}
        </p>
        {why.length > 0 && <ul className="tight mono">{why.map((w, i) => (<li key={i}>{w}</li>))}</ul>}
      </section>
    );
  }
  return (
    <section aria-labelledby="chains-h">
      <div className="sechead"><h2 id="chains-h">Attack chains</h2><span className="sub">Routes an attacker could take by combining findings. Written by an AI model as possibilities, not observed. Select a waypoint to check the finding.</span></div>
      <div className="chains">
        {a.chains.map((c, i) => (
          <article key={i} className={"chain " + sevClass(c.severity)}>
            <header>
              <SevChip s={c.severity} />
              <h3>{c.title}</h3>
              <span className="count tnum">{new Set(c.findingIds).size} findings</span>
            </header>
            <Route>
              {[...new Set(c.findingIds)].map((id, n) => {
                const f = byId.get(id);
                return (
                  <li key={id} style={{ ["--i" as string]: Math.min(n, 4) }}>
                    <button className="waypoint" onClick={() => onOpen(id)}>
                      <span className={"wp-n " + sevClass(f?.severity ?? "low")}>{n + 1}</span>
                      <span className="wp-t">{f?.title ?? id}</span>
                    </button>
                  </li>
                );
              })}
            </Route>
            <p className="prose">{c.narrative}</p>
            <div className="meta">
              {[...new Set(c.attack)].map((x) => (<span key={"a" + x} className="badge atk">ATT&CK {x}</span>))}
              {[...new Set(c.atlas)].map((x) => (<span key={"t" + x} className="badge atl">{x}</span>))}
            </div>
          </article>
        ))}
      </div>
    </section>
  );
}

/** "nvidia:nvidia/main-model (+ nvidia/backup)" → "main-model + backup": the main model first, and a backup only when it answered. */
function modelLabel(source: string): string {
  const [main, backup] = source.split(" (+ ");
  return backup ? `${main!.split("/").pop()} + backup` : main!.split("/").pop()!;
}

export default function Console() {
  const [view, setViewRaw] = useState<View>("dashboard");
  const [introDomain, setIntroDomain] = useState("");
  const [pendingDomain, setPendingDomain] = useState<string | undefined>(undefined);
  const clearPendingDomain = useCallback(() => setPendingDomain(undefined), []);
  /** Changing section is a joined transition, and each section starts at its top. */
  const setView = useCallback((v: View) => withTransition(() => { setViewRaw(v); window.scrollTo(0, 0); }), []);
  const [snap, setSnap] = useState<Snapshot>({ findings: [], actions: [], detections: [], coverage: [], posture: null });
  const [lines, setLines] = useState<TraceLine[]>([]);
  const [phase, setPhase] = useState<Record<number, "run" | "done">>({});
  const [running, setRunning] = useState(false);
  const [open, setOpen] = useState<Record<string, boolean>>({});
  const conRef = useRef<HTMLDivElement>(null);
  const [scopes, setScopes] = useState<ScopeInfo[]>([]);
  const [scopeKey, setScopeKey] = useState("selftest");
  const [sevFilter, setSevFilter] = useState<"all" | Exclude<Sev, "info">>("all");
  const [surfaceFilter, setSurfaceFilter] = useState("all");
  const [query, setQuery] = useState("");
  const [tab, setTab] = useState<"pending" | "approved" | "declined" | "all">("pending");
  const [focusId, setFocusId] = useState<string | null>(null);

  /** `joined`: apply the new state as a view transition (rows leaving a list close up instead of vanishing). */
  const refresh = useCallback(async (joined = false) => {
    const [state, sc] = await Promise.all([fetch("/api/state", { cache: "no-store" }), fetch("/api/scope", { cache: "no-store" })]);
    const next = state.ok ? await state.json() : null;
    const nextScopes = sc.ok ? await sc.json() : null;
    const apply = () => { if (next) setSnap(next); if (nextScopes) setScopes(nextScopes); };
    if (joined) withTransition(apply); else apply();
  }, []);
  useEffect(() => {
    refresh();
  }, [refresh]);
  const poll = useCallback(() => { refresh(); }, [refresh]);
  useEffect(() => {
    conRef.current?.scrollTo(0, conRef.current.scrollHeight);
  }, [lines]);
  // A run this tab is not streaming (another tab, or one that outlived a disconnect): poll until it saves.
  const background = !!snap.running && !running;
  useEffect(() => {
    if (!background) return;
    const id = setInterval(poll, 5000);
    return () => clearInterval(id);
  }, [background, refresh]);
  // After jumping to a finding from a chain, bring it into view.
  useEffect(() => {
    if (!focusId || view !== "findings") return;
    const el = document.getElementById("f-" + focusId);
    el?.scrollIntoView({ block: "center" });
    el?.querySelector<HTMLButtonElement>(".linkbtn")?.focus({ preventScroll: true });
    setFocusId(null);
  }, [focusId, view]);

  /** No scopeId → bundled self-test; scopeId → a verified domain (server re-checks ownership). */
  const run = useCallback((scopeId?: string) => {
    if (running) return;
    setRunning(true);
    setLines([]);
    setPhase({});
    setViewRaw("engagements");
    if (scopeId) setScopeKey(scopeId);
    const es = new EventSource("/api/engagement" + (scopeId ? `?scope=${encodeURIComponent(scopeId)}` : ""));
    es.onmessage = (m) => {
      const ev = JSON.parse(m.data);
      if (ev.t === "phase") setPhase((p) => ({ ...p, [ev.i]: ev.state }));
      else if (ev.t === "line") setLines((l) => [...l, { cls: ev.cls, ag: ev.ag, text: ev.text }]);
      else if (ev.t === "error") {
        setLines((l) => [...l, { cls: "critc", text: "error: " + ev.message }]);
        es.close();
        setRunning(false);
        refresh();
      }
      else if (ev.t === "done") {
        es.close();
        setRunning(false);
        refresh();
      }
    };
    es.onerror = () => {
      es.close();
      setRunning(false);
    };
  }, [running, refresh]);

  /** Load the recorded example run: real results at once, clearly labelled as a recording. */
  const [sampleErr, setSampleErr] = useState<string | null>(null);
  const openSample = useCallback(async () => {
    setSampleErr(null);
    const res = await fetch("/api/sample", { method: "POST" });
    if (!res.ok) { setSampleErr((await res.json().catch(() => ({}))).error ?? `could not load the example (${res.status})`); return; }
    await refresh(true);
  }, [refresh]);

  const [msg, setMsg] = useState<Record<string, string>>({});
  const [ticketing, setTicketing] = useState<string | null>(null);
  useEffect(() => {
    fetch("/api/tickets").then((r) => (r.ok ? r.json() : null)).then((j) => setTicketing(j?.system ?? null)).catch(() => {});
  }, []);
  /** Apply (or rehearse) one approved change. The server enforces every rule; this only asks. */
  const remediate = useCallback(async (a: ActionItem, mode: "apply" | "rehearse") => {
    if (mode === "apply" && !window.confirm(`Apply this change now?\n\n${a.title}\n\nThe current setting is saved first and restored automatically if the re-test fails.`)) return;
    setMsg((m) => ({ ...m, [a.id]: "working…" }));
    const res = await fetch("/api/remediation", { method: "POST", headers: { "content-type": "application/json" }, body: JSON.stringify({ actionId: a.id, mode }) });
    const j = await res.json().catch(() => ({}));
    setMsg((m) => ({ ...m, [a.id]: res.ok ? `${j.state}: ${j.detail}` : `refused: ${j.error ?? res.status}` }));
    refresh();
  }, [refresh]);
  const raiseTicket = useCallback(async (f: Finding) => {
    if (!window.confirm(`Send this finding to ${ticketing}?\n\n${f.title}\n\nThe masked evidence shown here is included.`)) return;
    const res = await fetch("/api/tickets", { method: "POST", headers: { "content-type": "application/json" }, body: JSON.stringify({ findingId: f.id }) });
    const j = await res.json().catch(() => ({}));
    setMsg((m) => ({ ...m, [f.id]: res.ok ? `ticket ${j.key} created` : `not sent: ${j.error ?? res.status}` }));
  }, [ticketing]);
  const setCadence = useCallback(async (key: string, cadence: string) => {
    const res = await fetch("/api/scope", { method: "POST", headers: { "content-type": "application/json" }, body: JSON.stringify({ key, cadence }) });
    if (!res.ok) window.alert((await res.json().catch(() => ({}))).error ?? "could not change the schedule");
    refresh();
  }, [refresh]);

  const decide = useCallback(
    async (actionId: string, decision: "approved" | "declined") => {
      await fetch("/api/approvals", {
        method: "POST",
        headers: { "content-type": "application/json" },
        body: JSON.stringify({ actionId, decision }),
      });
      refresh(true);
    },
    [refresh],
  );

  const builtinPlan = new Set(
    snap.analysis && snap.analysis.source !== "deterministic"
      ? (snap.analysis.remediations ?? []).filter((r) => r.origin === "builtin").map((r) => r.findingId)
      : [],
  );
  const discovered = snap.findings.filter((f) => f.candidate);
  const shown = useMemo(() => snap.findings.filter((f) => !f.candidate).sort((a, b) => sevRank(b.severity) - sevRank(a.severity)), [snap.findings]);
  const activeScope = scopes.find((sc) => sc.scopeId === snap.scopeId) ?? scopes.find((sc) => sc.key === scopeKey);
  const runScope = scopes.find((sc) => sc.key === scopeKey);
  const counts = countSev(shown);
  const pendingActions = snap.actions.filter((a) => a.state === "pending");
  const pending = pendingActions.length;
  const caught = snap.coverage.filter((r) => r.covered).length;
  const cov = snap.coverage.length ? Math.round((caught / snap.coverage.length) * 100) : null;
  const hasRun = snap.findings.length > 0;
  // The dial takes its colour from what was found, not from a quality band the console made up.
  const tone = !hasRun ? "" : counts.critical ? "crit" : shown.length === 0 ? "good" : "";
  const fwLine = snap.frameworks ? `ATT&CK ${snap.frameworks.attackEnterprise} / ATLAS ${snap.frameworks.atlas} / OWASP LLM ${snap.frameworks.owaspLlm}` : null;
  const w = snap.postureWeights;
  // The example run took its time elsewhere; only a run of this workspace says how long a run here takes.
  const lastRunTook = snap.sample ? null : took(snap.startedAt, snap.finishedAt);
  const actionFor = (id: string) => snap.actions.find((a) => a.findingId === id && a.title.startsWith("Harden: "));

  // Exposure by surface: one row per part of the estate, worst first.
  const surfaces = useMemo(() => {
    const m = new Map<string, Finding[]>();
    for (const f of shown) m.set(surfaceOf(f.checkId), [...(m.get(surfaceOf(f.checkId)) ?? []), f]);
    return [...m.entries()].map(([name, fs]) => ({ name, total: fs.length, counts: countSev(fs) })).sort((a, b) => b.counts.critical - a.counts.critical || b.total - a.total);
  }, [shown]);
  const maxSurface = Math.max(1, ...surfaces.map((s) => s.total));

  const filtered = shown.filter(
    (f) =>
      (sevFilter === "all" || f.severity === sevFilter || (sevFilter === "low" && f.severity === "info")) &&
      (surfaceFilter === "all" || surfaceOf(f.checkId) === surfaceFilter) &&
      (!query.trim() || (f.title + " " + f.checkId + " " + f.assetRef).toLowerCase().includes(query.trim().toLowerCase())),
  );
  const tabCount = { pending, approved: snap.actions.filter((a) => a.state === "approved").length, declined: snap.actions.filter((a) => a.state === "declined").length, all: snap.actions.length };
  const tabbed = snap.actions.filter((a) => tab === "all" || a.state === tab);

  // The phase a run has reached: from this tab's stream, or from the server when it runs elsewhere.
  const liveIdx = running ? Math.max(-1, ...Object.keys(phase).map(Number)) : background ? (snap.progress?.i ?? -1) : -1;
  const phaseState = (i: number): "" | "run" | "done" => (running ? (phase[i] ?? "") : background && liveIdx >= 0 ? (i < liveIdx ? "done" : i === liveIdx ? "run" : "") : (phase[i] ?? ""));
  const busy = running || background;
  const openFinding = (id: string) => {
    setSevFilter("all"); setSurfaceFilter("all"); setQuery("");
    setOpen((o) => ({ ...o, [id]: true }));
    setView("findings");
    setFocusId(id);
  };
  const navCount: Partial<Record<View, { n: string; alert?: boolean }>> = {
    findings: hasRun ? { n: String(shown.length) } : undefined,
    approvals: pending ? { n: String(pending), alert: true } : undefined,
  };
  const page = PAGES[view];

  return (
    <div id="app">
      <aside className="side">
        <div className="brand">
          <div className="logo">S</div>
          <div>
            <b>SecRecon</b>
            <small>Defence-only AI security</small>
          </div>
        </div>
        <nav aria-label="Sections">
          {NAV.map((g) => (
            <div key={g.group || "top"} className="navgroup">
              {g.group && <div className="navlabel">{g.group}</div>}
              {g.items.map(([k, l]) => (
                <button key={k} className={view === k ? "active" : ""} aria-current={view === k ? "page" : undefined} onClick={() => setView(k)}>
                  <Icon name={k} />
                  <span>{l}</span>
                  {navCount[k] && <span className={"navcount tnum" + (navCount[k]!.alert ? " alert" : "")}>{navCount[k]!.n}</span>}
                </button>
              ))}
            </div>
          ))}
        </nav>
        <div className="foot">
          <span className="mono" title={snap.analysis?.source}>{snap.analysis ? (snap.analysis.source === "deterministic" ? "no model routed" : modelLabel(snap.analysis.source)) : "idle"}</span>
          <span>v{process.env.NEXT_PUBLIC_APP_VERSION}</span>
        </div>
      </aside>

      <div className="col">
        <header className="topbar">
          <div className="title">
            <h1>{page.title}</h1>
            <p>{page.lede}</p>
          </div>
          <div className="actions">
            <label className="scopepick">
              <span>Scope</span>
              <select value={scopeKey} onChange={(e) => setScopeKey(e.target.value)} disabled={busy}>
                {scopes.map((sc) => (<option key={sc.key} value={sc.key}>{sc.label}</option>))}
              </select>
            </label>
            <button className="btn" onClick={() => run(scopeKey)} disabled={busy || scopes.length === 0}>
              <PlayIcon />{busy ? "Running" : "Run engagement"}
            </button>
          </div>
          {busy && (
            <div className="runstrip" role="status">
              <span className="live" />
              <span>
                {background ? "An engagement is running in the background" : "Engagement running"}
                {liveIdx >= 0 ? `: step ${liveIdx + 1} of ${PHASE_NAMES.length}, ${PHASE_NAMES[liveIdx]}` : ""}
                {background && snap.progress ? `, started ${clock(snap.progress.startedAt)}` : ""}
              </span>
              {view !== "engagements" && <button className="textbtn" onClick={() => setView("engagements")}>Watch it</button>}
              <div className="runbar"><i style={{ transform: `scaleX(${Math.max(0.04, (liveIdx + 1) / PHASE_NAMES.length)})` }} /></div>
            </div>
          )}
        </header>

        <main>
          {snap.publicMode && view === "dashboard" && (
            <section className="intro" aria-labelledby="intro-h">
              <p className="intro-tag"><span className="intro-dot" aria-hidden="true" />Security recon</p>
              <h2 id="intro-h">SecRecon</h2>
              <p className="intro-sub">Defence-only AI security for systems you own</p>
              <p className="intro-lede">Read-only, evidence-based security checks. Verify a domain you own for a web and DNS scan, or run the self-test on bundled lab targets, where AI agents propose possible attack chains. Findings quote their evidence and are mapped to MITRE ATT&amp;CK, ATLAS, OWASP and D3FEND, and each fix is a proposal a named person approves.</p>
              <div className="ticker">
                {[0, 1].map((copy) => (
                  <ul key={copy} aria-hidden={copy === 1 ? true : undefined}>
                    {TICKER.map((t) => <li key={t}>{t}</li>)}
                  </ul>
                ))}
              </div>
              <form className="intro-form" onSubmit={(e) => { e.preventDefault(); const d = introDomain.trim(); if (d) { setPendingDomain(d); setView("domains"); } }}>
                <label className="sr-only" htmlFor="intro-domain">Domain you own</label>
                <input id="intro-domain" value={introDomain} onChange={(e) => setIntroDomain(e.target.value)} placeholder="yourdomain.com" autoComplete="off" spellCheck={false} maxLength={300} inputMode="url" />
                <button className="btn" type="submit" disabled={!introDomain.trim()}>Check my domain</button>
              </form>
              <div className="intro-actions">
                <button className="btn ghost" onClick={() => run("selftest")} disabled={busy}><PlayIcon />Or run the self-test live</button>
              </div>
              <p className="intro-fine">Free, no account. Results stay in this browser and are deleted after {snap.publicMode.retentionDays} days without use. A domain is scanned only after you prove you own it with a DNS record. Fixes are proposed here, never applied.</p>
            </section>
          )}
          {snap.publicMode && view !== "dashboard" && (
            <p className="pubnote" role="note">
              Public demo, no account needed. Your results are visible only in this browser and are deleted after {snap.publicMode.retentionDays} days without use. You can scan a domain only after proving you own it with a DNS record. Fixes are proposed here but never applied.
            </p>
          )}
          {snap.sample && (
            <p className="pubnote" role="note">
              You are looking at a recorded example: a real self-test run on the bundled lab targets, finished {new Date(snap.sample.recordedAt).toLocaleString()}. Nothing here describes your systems. <button className="linkbtn inline" onClick={() => run("selftest")} disabled={busy}>Run it live</button> to watch the same work happen.
            </p>
          )}
          {view === "dashboard" && !hasRun && (
            <div className="firstrun">
              <h2>No engagement has run yet</h2>
              <p className="prose">An engagement assesses one authorised scope from end to end. The bundled self-test runs against deliberately weak local targets, so it is safe to start now.</p>
              <Route>
                <li><span className="waypoint static"><span className="wp-n">1</span><span className="wp-t">Authorise<small>Scope and attestation are checked before anything runs</small></span></span></li>
                <li><span className="waypoint static"><span className="wp-n">2</span><span className="wp-t">Assess and correlate<small>Findings are linked into attack chains and mapped to frameworks</small></span></span></li>
                <li><span className="waypoint static"><span className="wp-n">3</span><span className="wp-t">Review and approve<small>Fixes are proposed; nothing changes until you approve it</small></span></span></li>
              </Route>
              <div className="btnrow">
                <button className="btn" onClick={openSample} disabled={busy}>Open an example run</button>
                <button className="btn ghost" onClick={() => run("selftest")} disabled={busy}><PlayIcon />Run it live (about 6 minutes)</button>
              </div>
              <p className="fineprint">The example is a recorded self-test run on the bundled lab targets, shown exactly as it came out. A live run does the same work in front of you.</p>
              {sampleErr && <p className="fineprint" role="alert">{sampleErr}</p>}
            </div>
          )}

          {view === "dashboard" && hasRun && (
            <>
              <div className="hero">
                <section className="panel posture" aria-labelledby="posture-h">
                  <div className="sechead"><h2 id="posture-h">Posture</h2><span className="sub mono">{snap.scopeId}</span></div>
                  <div className="posture-body">
                    <div className="dial">
                      <Gauge value={snap.posture} tone={tone} />
                      {w && <p className="basis">100 less {w.critical} per critical, {w.high} per high, {w.medium} per medium and {w.low} per low finding, floored at 0</p>}
                    </div>
                    <div className="mix">
                      <div className="statline"><b className="tnum"><Count n={shown.length} /></b><span>open findings</span></div>
                      <SevBar counts={counts} />
                      <dl className="facts">
                        <div><dt>Last run</dt><dd>{clock(snap.finishedAt) || "just now"}{snap.startedAt && snap.finishedAt ? `, took ${took(snap.startedAt, snap.finishedAt)}` : ""}</dd></div>
                        <div><dt>Since previous run</dt><dd>{!snap.drift || snap.drift.firstRun ? "first run of this scope" : `${snap.drift.added.length} new, ${snap.drift.resolved.length} resolved, ${snap.drift.worsened.length} worse`}</dd></div>
                        {fwLine && <div><dt>Frameworks</dt><dd className="mono">{fwLine}</dd></div>}
                      </dl>
                    </div>
                  </div>
                </section>

                <section className="panel decide" aria-labelledby="decide-h">
                  <div className="sechead"><h2 id="decide-h">Needs your decision</h2></div>
                  <div className="statline"><b className="tnum"><Count n={pending} /></b><span>{pending === 1 ? "proposed fix is waiting" : "proposed fixes are waiting"}</span></div>
                  <ul className="queue">
                    {pendingActions.slice(0, 3).map((a) => (<li key={a.id}>{a.title.replace(/^Harden: /, "")}</li>))}
                    {pending > 3 && <li className="more">and {pending - 3} more</li>}
                    {pending === 0 && <li className="more">Nothing is waiting for approval.</li>}
                  </ul>
                  <button className="btn ghost" onClick={() => { setTab("pending"); setView("approvals"); }}>Review approvals<Icon name="arrow" size={14} /></button>
                  <div className="covline">
                    <div className="row"><span>Detection coverage</span><b className="tnum">{cov ?? 0}%</b></div>
                    <Meter value={cov ?? 0} label={`Detection coverage ${cov ?? 0} percent`} tone={cov === 100 ? "good" : ""} />
                    <small>{caught} of {snap.coverage.length} findings have a generated detection rule</small>
                  </div>
                </section>
              </div>

              <div className="pair">
                <section className="panel" aria-labelledby="surface-h">
                  <div className="sechead"><h2 id="surface-h">Exposure by surface</h2><span className="sub">Select a row to see its findings</span></div>
                  <ul className="surfaces">
                    {surfaces.map((s) => (
                      <li key={s.name}>
                        <button onClick={() => { setSurfaceFilter(s.name); setSevFilter("all"); setQuery(""); setView("findings"); }}>
                          <span className="s-name">{s.name}</span>
                          <span className="s-bar" style={{ width: `${(s.total / maxSurface) * 100}%` }}><SevBar counts={s.counts} legend={false} /></span>
                          <span className="s-n tnum">{s.total}</span>
                          <span className="s-sum">{sevSummary(s.counts, ", ")}</span>
                        </button>
                      </li>
                    ))}
                  </ul>
                </section>
                <IdentityRiskCard risk={snap.identityRisk} />
              </div>

              {snap.analysis && (
                <section className="panel brief" aria-labelledby="brief-h">
                  <div className="sechead"><h2 id="brief-h">Analyst brief</h2><span className="sub mono">{snap.analysis.source}</span></div>
                  <div className="brief-body">
                    <div>
                      <h3>{snap.analysis.summary.headline}</h3>
                      <p className="prose">{snap.analysis.summary.executiveSummary}</p>
                    </div>
                    <div>
                      <div className="label">Priorities, in order</div>
                      <ol className="priorities">{snap.analysis.summary.priorities.map((p, i) => (<li key={i}>{p}</li>))}</ol>
                    </div>
                  </div>
                  {snap.analysis.source !== "deterministic" && (
                    <p className="fineprint">
                      This brief and the attack chains are written by an AI model. Every CVE, version, host, address, port, technique id and count in them is checked against the recorded evidence, and text that fails is removed. The reasoning itself is not machine-checked: treat it as advice and confirm it in Findings.
                    </p>
                  )}
                  {snap.analysis.source !== "deterministic" && snap.analysis.tailored != null && (
                    <p className="fineprint">
                      Fix steps: {snap.analysis.tailored} of {shown.length} findings written by the blue-team agent
                      {snap.analysis.tailored < shown.length ? "; the rest use built-in guidance (marked in Approvals)." : "."}
                    </p>
                  )}
                  {snap.analysis.warnings.length > 0 && (
                    <div className="warnings">
                      <div className="label">What the agents could not do, or the guard removed</div>
                      <ul className="tight">{snap.analysis.warnings.map((w, i) => (<li key={i}>{w}</li>))}</ul>
                    </div>
                  )}
                </section>
              )}

              {snap.analysis && <AttackChains a={snap.analysis} findings={snap.findings} onOpen={openFinding} />}
            </>
          )}

          {view === "engagements" && (
            <>
              <ol className="course" aria-label="Engagement phases">
                {PHASE_NAMES.map((n, i) => (
                  <li key={n} className={"phase " + phaseState(i)} aria-current={phaseState(i) === "run" ? "step" : undefined}>
                    <span className="n">{i + 1}</span>
                    <span className="t">{n}</span>
                  </li>
                ))}
              </ol>
              <div className="tracewrap">
                <section className="panel term" aria-labelledby="trace-h">
                  <div className="sechead"><h2 id="trace-h">Live trace</h2><span className="sub tnum">{lines.length} lines</span></div>
                  <div className="console" ref={conRef} tabIndex={0} role="log" aria-label="Engagement trace">
                    {lines.length === 0 && <span className="dim">{background ? "This run was started elsewhere, so its trace is not streamed here. Results appear when it finishes." : "Idle. Choose a scope above and select Run engagement."}</span>}
                    {lines.map((l, i) => (
                      <div key={i}>
                        {l.ag && <span className="ag">{l.ag}</span>}
                        <span className={l.cls}>{l.text}</span>
                      </div>
                    ))}
                  </div>
                </section>
                <section className="panel" aria-labelledby="runscope-h">
                  <div className="sechead"><h2 id="runscope-h">Selected scope</h2></div>
                  {runScope ? (
                    <dl className="facts stack">
                      <div><dt>Scope</dt><dd className="mono">{runScope.scopeId}</dd></div>
                      <div><dt>Assets</dt><dd>{runScope.assets.length} in scope{runScope.assets.every((a) => a.labOnly) ? ", all lab-only" : ""}</dd></div>
                      <div><dt>Active probes</dt><dd>{runScope.allowValidation ? "allowed on authorised assets" : "off (read-only)"}</dd></div>
                      <div><dt>AI inference</dt><dd className="mono">{runScope.inference}</dd></div>
                      <div><dt>Attestation</dt><dd>{runScope.signatory}, expires {runScope.expiresAt.slice(0, 10)}</dd></div>
                      <div><dt>Approvers</dt><dd className="mono">{runScope.approvers.join(", ")}</dd></div>
                    </dl>
                  ) : <p className="muted">No scope available.</p>}
                  <p className="fineprint">{lastRunTook ? `The last run of this workspace took ${lastRunTook}. ` : ""}You can leave this page; a run keeps going and saves its results.</p>
                </section>
              </div>
            </>
          )}

          {view === "domains" && <DomainScan onScan={run} running={busy} initialDomain={pendingDomain} onInitialUsed={clearPendingDomain} />}

          {view === "findings" && (
            <>
              {!hasRun ? <Empty title="No findings yet"><p>Run an engagement to assess a scope.</p></Empty> : (
                <>
                  <div className="toolbar">
                    <div className="seg" role="group" aria-label="Filter by severity">
                      <button className={sevFilter === "all" ? "on" : ""} aria-pressed={sevFilter === "all"} onClick={() => setSevFilter("all")}>All <b className="tnum">{shown.length}</b></button>
                      {SEVS.map((s) => (
                        <button key={s} className={sevFilter === s ? "on" : ""} aria-pressed={sevFilter === s} onClick={() => setSevFilter(s)} disabled={!counts[s]}>
                          <i className={"dot " + sevClass(s)} />{s[0]!.toUpperCase() + s.slice(1)} <b className="tnum">{counts[s]}</b>
                        </button>
                      ))}
                    </div>
                    <select aria-label="Filter by surface" value={surfaceFilter} onChange={(e) => setSurfaceFilter(e.target.value)}>
                      <option value="all">All surfaces</option>
                      {surfaces.map((s) => (<option key={s.name} value={s.name}>{s.name} ({s.total})</option>))}
                    </select>
                    <label className="search">
                      <Icon name="search" size={14} />
                      <input type="search" aria-label="Search findings" placeholder="Search" value={query} onChange={(e) => setQuery(e.target.value)} />
                    </label>
                    <a className="btn ghost sm" href="/api/findings?format=csv">Export CSV</a>
                  </div>
                  <p className="resultcount" role="status">{filtered.length === shown.length ? `${shown.length} findings, most severe first` : `${filtered.length} of ${shown.length} findings`}</p>
                  {filtered.length > 0 && <a className="jumpfix" href="#fix-with-claude">Get a prompt to fix {filtered.length === shown.length ? "all of these" : "these"} with Claude or ChatGPT</a>}
                  <div className="flist">
                    {filtered.map((f) => {
                      const act = actionFor(f.id);
                      return (
                        <div key={f.id} id={"f-" + f.id} className={"finding " + sevClass(f.severity) + (open[f.id] ? " open" : "")}>
                          <div className="frow">
                            <SevChip s={f.severity} />
                            <div className="ftitle">
                              <h3><button className="linkbtn" aria-expanded={!!open[f.id]} onClick={() => setOpen((o) => ({ ...o, [f.id]: !o[f.id] }))}>{f.title}</button></h3>
                              <span className="chk">{f.checkId}</span>
                            </div>
                            <div className="fflags">
                              {f.intel?.kev.length ? <span className="chip crit">exploited in the wild</span> : null}
                              {f.intel?.epss !== undefined && <span className="chip">EPSS {(f.intel.epss * 100).toFixed(0)}%</span>}
                            </div>
                            <span className="fsurface">{surfaceOf(f.checkId)}</span>
                            <span className="fasset mono">{f.assetRef.replace(/^https?:\/\//, "")}</span>
                            <span className="chev"><Icon name="chevron" size={14} /></span>
                          </div>
                          {open[f.id] && (
                            <div className="fbody">
                              <div>
                                <p className="prose">{f.description}</p>
                                <div className="label">Evidence{f.confidence && <span className={"chip" + (f.confidence === "high" ? "" : " state-pending")}>{f.confidence} confidence</span>}</div>
                                {f.confidence && f.confidence !== "high" && <p className="fineprint confnote">This check infers the weakness from indirect signals. Confirm it against the evidence below before acting.</p>}
                                <div className="ev">{f.evidence.join("\n")}</div>
                                {f.cves?.length ? <p className="mono cves">{f.cves.slice(0, 12).join(" ")}</p> : null}
                                <div className="label">Framework mappings</div>
                                <Badges f={f} />
                              </div>
                              <div className="fixcol">
                                <div className="label">Proposed fix {act && <span className={"chip state-" + act.state}>{act.state}</span>}</div>
                                {act ? <p className="plan">{act.plan}</p> : <p className="muted">No fix was proposed for this finding.</p>}
                                <div className="btnrow">
                                  {act && <button className="btn ghost sm" onClick={() => { setTab(act.state === "pending" ? "pending" : "all"); setView("approvals"); }}>Open in Approvals</button>}
                                  {ticketing && <button className="btn ghost sm" onClick={() => raiseTicket(f)}>Create {ticketing} ticket</button>}
                                </div>
                                {msg[f.id] && <p role="status" className="muted">{msg[f.id]}</p>}
                                <div className="label">Get a second opinion</div>
                                <AskAI prompt={findingPrompt(f, act?.plan)} what="this finding's details and proposed fix" />
                              </div>
                            </div>
                          )}
                        </div>
                      );
                    })}
                    {filtered.length === 0 && <Empty title="No findings match these filters"><button className="btn ghost sm" onClick={() => { setSevFilter("all"); setSurfaceFilter("all"); setQuery(""); }}>Clear filters</button></Empty>}
                  </div>
                  {filtered.length > 0 && (
                    <FixWithClaude
                      findings={filtered}
                      prompt={runPrompt(filtered, (f) => actionFor((f as Finding).id)?.plan, snap.scopeId === "secrecon-selftest" ? "SecRecon's bundled lab targets" : activeScope?.label ?? "my systems")}
                    />
                  )}
                  {discovered.length > 0 && (
                    <section className="panel" style={{ marginTop: 24 }}>
                      <div className="sechead"><h2>Discovered, not in scope</h2><span className="sub tnum">{discovered.length}</span></div>
                      <p className="prose">Found from public certificate and DNS records. None of these was contacted or scanned. To assess one, add it to the scope manifest and attest that you own it.</p>
                      <ul className="tight mono">{discovered.map((f) => (<li key={f.id}>{f.title.replace("Unlisted asset: ", "")}</li>))}</ul>
                    </section>
                  )}
                </>
              )}
            </>
          )}

          {view === "compliance" && <ComplianceView report={snap.compliance} />}

          {view === "trend" && (
            activeScope ? (
              <TrendView scopeKey={activeScope.key} scopeId={activeScope.scopeId} cadence={activeScope.cadence} drift={snap.drift} canSchedule={activeScope.kind === "domain"} onCadence={(c) => setCadence(activeScope.key, c)} />
            ) : <Empty title="No scope selected" />
          )}

          {view === "approvals" && (
            <>
              {!hasRun ? <Empty title="Nothing to approve yet"><p>Run an engagement and its proposed fixes appear here.</p></Empty> : (
                <>
                  <div className="toolbar">
                    <div className="seg" role="group" aria-label="Filter by decision">
                      {(["pending", "approved", "declined", "all"] as const).map((t) => (
                        <button key={t} className={tab === t ? "on" : ""} aria-pressed={tab === t} onClick={() => withTransition(() => setTab(t))}>{t[0]!.toUpperCase() + t.slice(1)} <b className="tnum">{tabCount[t]}</b></button>
                      ))}
                    </div>
                  </div>
                  <div className="flist">
                    {tabbed.map((a) => {
                      const done = a.state !== "pending";
                      const f = snap.findings.find((x) => x.id === a.findingId);
                      const steps = a.plan.split("\n").filter(Boolean).length;
                      return (
                        <div key={a.id} className={"finding action " + (f ? sevClass(f.severity) : "") + (done ? " decided" : "")} style={{ viewTransitionName: "act-" + a.id.replace(/[^A-Za-z0-9_-]/g, "") }}>
                          <div className="arow">
                            <div className="ftitle">
                              <h3>{a.title}</h3>
                              <span className="chk">{f ? `${f.severity} finding` : a.tier}{a.assetRef ? `, ${a.assetRef.replace(/^https?:\/\//, "")}` : ""}{a.remediator ? ", reversible fix available" : ""}</span>
                            </div>
                            {done ? (
                              <div className="btnrow">
                                <span className={"chip state-" + a.state}>{a.state}</span>
                                {a.applied && <span className="chip">{a.applied.replace("_", " ")}</span>}
                                {a.state === "approved" && a.remediator && a.applied !== "applied" && !snap.publicMode && (
                                  <>
                                    <button className="btn ghost sm" onClick={() => remediate(a, "rehearse")}>Rehearse (apply, then roll back)</button>
                                    <button className="btn sm" onClick={() => remediate(a, "apply")}>Apply</button>
                                  </>
                                )}
                              </div>
                            ) : (
                              <div className="btnrow">
                                <button className="btn ok sm" onClick={() => decide(a.id, "approved")}>Approve</button>
                                <button className="btn no sm" onClick={() => decide(a.id, "declined")}>Decline</button>
                              </div>
                            )}
                          </div>
                          {(msg[a.id] || a.appliedDetail) && <p role="status" className="applied">{msg[a.id] ?? a.appliedDetail}</p>}
                          <details open={!done}>
                            <summary>Plan, {steps} {steps === 1 ? "step" : "steps"}</summary>
                            {a.title.startsWith("Harden: ") && builtinPlan.has(a.findingId) && (
                              <div className="label">Built-in guidance: the blue-team agent did not answer for this finding</div>
                            )}
                            <p className="plan">{a.plan}</p>
                            {a.owasp.length > 0 && <div className="meta">{[...new Set(a.owasp)].map((x) => (<span key={x} className="badge owasp">OWASP {x}</span>))}</div>}
                          </details>
                        </div>
                      );
                    })}
                    {tabbed.length === 0 && <Empty title={tab === "pending" ? "Nothing is waiting for a decision" : `No ${tab} changes`} />}
                  </div>
                </>
              )}
            </>
          )}

          {view === "detections" && (
            <>
              {!hasRun ? <Empty title="No detections yet"><p>Run an engagement to generate detection rules and coverage.</p></Empty> : (
                <>
                  <section className="panel covhero">
                    <div className="statline"><b className="tnum">{caught}</b><span>of {snap.coverage.length} findings have a generated detection rule</span></div>
                    <Meter value={cov ?? 0} label={`Detection coverage ${cov ?? 0} percent`} tone={cov === 100 ? "good" : ""} />
                    <p className="fineprint">No detection rule was generated for the other {snap.coverage.length - caught}. For those, the proposed hardening in Approvals is the control.</p>
                  </section>
                  <div className="tablewrap" tabIndex={0} role="region" aria-label="Coverage by finding">
                    <table className="dtable">
                      <thead><tr><th scope="col">Finding</th><th scope="col">Severity</th><th scope="col">Result</th><th scope="col">Rule</th></tr></thead>
                      <tbody>
                        {[...snap.coverage].sort((a, b) => Number(b.covered) - Number(a.covered) || sevRank(b.severity) - sevRank(a.severity)).map((r) => (
                          <tr key={r.checkId}>
                            <th scope="row">{r.title}<div className="chk">{r.checkId}</div></th>
                            <td data-label="Severity"><SevChip s={r.severity} /></td>
                            <td data-label="Result"><span className={"chip " + (r.covered ? "ok" : "")}>{r.covered ? "caught" : "hardening only"}</span></td>
                            <td data-label="Rule">{r.covered && r.by.length ? r.by.join(", ") : <span className="muted">none</span>}</td>
                          </tr>
                        ))}
                      </tbody>
                    </table>
                  </div>
                  <div className="sechead" style={{ marginTop: 32 }}><h2>Generated rules</h2><span className="sub tnum">{snap.detections.length}</span></div>
                  <div className="flist">
                    {snap.detections.map((d, i) => (
                      <details key={i} className="rule" open={i === 0}>
                        <summary><span className="badge">{d.format}</span>{d.title}</summary>
                        <pre className="det">{d.body}</pre>
                      </details>
                    ))}
                  </div>
                </>
              )}
            </>
          )}

          {view === "scope" && (
            <>
              {scopes.length === 0 && <Empty title="No scopes available" />}
              <div className="stack">
                {scopes.map((sc) => (
                  <section key={sc.key} className="panel scopecard">
                    <div className="sechead"><h2>{sc.label}</h2><span className="sub mono">{sc.scopeId}</span></div>
                    <div className="scope-body">
                      <dl className="facts stack">
                        <div><dt>Owner</dt><dd>{sc.owner}</dd></div>
                        <div><dt>Attested by</dt><dd>{sc.signatory}, expires {sc.expiresAt.slice(0, 10)}</dd></div>
                        <div><dt>Active probes (tier 1)</dt><dd>{sc.allowValidation ? "allowed on labOnly assets" : "off"}</dd></div>
                        <div><dt>Port scan</dt><dd>{sc.allowPortScan ? "allowed on owned labOnly hosts" : "off"}</dd></div>
                        <div><dt>Unattended re-scan</dt><dd>{sc.cadence ?? "off"}</dd></div>
                        <div><dt>AI inference</dt><dd className="mono">{sc.inference}</dd></div>
                        <div><dt>Approvers</dt><dd className="mono">{sc.approvers.join(", ")}</dd></div>
                      </dl>
                      <div>
                        <div className="label">Assets in scope <span className="tnum">({sc.assets.length})</span></div>
                        <div className="assets">
                          {sc.assets.map((a) => (
                            <div key={a.kind + a.value} className="asset">
                              <span className="badge">{a.kind} / {a.type}</span>
                              <span className="mono">{a.value}</span>
                              {a.labOnly && <span className="chip">labOnly</span>}
                            </div>
                          ))}
                        </div>
                      </div>
                    </div>
                  </section>
                ))}
              </div>
            </>
          )}
        </main>
      </div>
    </div>
  );
}
