"use client";
import { useEffect, useId, useState } from "react";
import { Count, Empty, Meter, SevChip } from "./ui";

/* Views added with continuous scanning, compliance and the remediation loop. */

export interface E8Row {
  strategy: string;
  name: string;
  assessed: boolean;
  indication: string;
  ceiling: 0 | 1 | 2 | null;
  controls: { id: string; level: number; statement: string; failed: boolean }[];
  evidence: { findingId: string; title: string; severity: string }[];
  gap: string;
}
export interface E8Report { ismVersion: string; scopeId: string; assessedAt: string; sources: string[]; rows: E8Row[]; disclaimer: string }
export interface IdentityRisk { score: number; band: string; factors: { label: string; points: number }[]; assessed: boolean }
export interface DriftRef { id: string; title: string; severity: string; assetRef: string; candidate?: boolean }
export interface Drift { firstRun: boolean; added: DriftRef[]; resolved: DriftRef[]; worsened: DriftRef[]; unchanged: number }
interface Point { id: string; startedAt: string; posture: number; total: number; critical: number; high: number; added: number; resolved: number; coverage: number; trigger: string }

const day = (iso: string) => iso.slice(0, 10);

export function ComplianceView({ report }: { report?: E8Report }) {
  const cap = useId();
  if (!report) return <Empty title="No compliance view yet"><p>Run an engagement to build the Essential Eight view.</p></Empty>;
  const status = (r: E8Row) => (!r.assessed ? "Not assessed" : r.ceiling === null ? "No gap found in what was checked" : `Gap found: below Maturity Level ${r.ceiling + 1}`);
  const assessed = report.rows.filter((r) => r.assessed);
  const gaps = assessed.filter((r) => r.ceiling !== null).length;
  return (
    <>
      <section className="panel e8sum">
        <div className="statline"><b className="tnum">{assessed.length}</b><span>of {report.rows.length} strategies could be assessed from this run</span></div>
        <ol className="e8strip" aria-label="Essential Eight strategies at a glance">
          {report.rows.map((r) => (
            <li key={r.strategy} className={!r.assessed ? "na" : r.ceiling === null ? "ok" : "gap"}>
              <span className="e8name">{r.name}</span>
              <span className="e8state">{!r.assessed ? "not assessed" : r.ceiling === null ? "no gap found" : "gap found"}</span>
            </li>
          ))}
        </ol>
        <dl className="facts">
          <div><dt>Gaps found</dt><dd className="tnum">{gaps}</dd></div>
          <div><dt>Not assessed</dt><dd className="tnum">{report.rows.length - assessed.length}</dd></div>
          <div><dt>Data sources this run</dt><dd>{report.sources.join(", ") || "none"}</dd></div>
          <div><dt>ISM version</dt><dd className="mono">{report.ismVersion}</dd></div>
        </dl>
        <p className="fineprint" role="note">{report.disclaimer}</p>
      </section>
      <div className="tablewrap" tabIndex={0} role="region" aria-labelledby={cap}>
        <table className="dtable">
          <caption id={cap}>Essential Eight, scope {report.scopeId}, assessed {day(report.assessedAt)} (ISM {report.ismVersion})</caption>
          <thead><tr><th scope="col">Strategy</th><th scope="col">Indication</th><th scope="col">What the evidence shows</th><th scope="col">Failed ISM controls</th></tr></thead>
          <tbody>
            {report.rows.map((r) => (
              <tr key={r.strategy} className={r.assessed ? "" : "quiet"}>
                <th scope="row">{r.name}</th>
                <td data-label="Indication"><span className={"chip " + (!r.assessed ? "" : r.ceiling === null ? "ok" : "crit")}>{status(r)}</span></td>
                <td data-label="Evidence">
                  {r.indication}
                  {r.evidence.length > 0 && <ul className="tight">{r.evidence.map((e) => (<li key={e.findingId}>{e.title}</li>))}</ul>}
                  {r.gap && <div className="muted">{r.gap}</div>}
                </td>
                <td data-label="Failed ISM controls" className="mono">{r.controls.filter((c) => c.failed).map((c) => `${c.id} (ML${c.level})`).join(", ") || "none"}</td>
              </tr>
            ))}
          </tbody>
        </table>
      </div>
      <div className="btnrow noprint">
        <button className="btn" onClick={() => window.print()}>Print or save as PDF</button>
        <a className="btn ghost" href="/api/report?framework=e8&format=md">Download Markdown</a>
      </div>
    </>
  );
}

/** Posture (0 to 100) per engagement. One series, so no legend; the table below carries every value. */
function PostureChart({ points }: { points: Point[] }) {
  const [hover, setHover] = useState<number | null>(null);
  const W = 720, H = 240, L = 34, R = 44, T = 16, B = 28;
  const x = (i: number) => L + (points.length === 1 ? (W - L - R) / 2 : (i * (W - L - R)) / (points.length - 1));
  const y = (v: number) => T + ((100 - v) * (H - T - B)) / 100;
  const last = points.length - 1;
  const h = hover ?? last;
  const pick = (clientX: number, el: SVGSVGElement) => {
    const box = el.getBoundingClientRect();
    const px = ((clientX - box.left) / box.width) * W;
    let best = 0;
    points.forEach((_, i) => { if (Math.abs(x(i) - px) < Math.abs(x(best) - px)) best = i; });
    setHover(best);
  };
  return (
    <figure className="chart">
      <figcaption>Posture score per engagement (0 to 100, higher is better)</figcaption>
      <svg viewBox={`0 0 ${W} ${H}`} role="img" aria-label={`Posture score over ${points.length} engagements, latest ${points[last]!.posture} of 100. Values are in the table below.`}
        onPointerMove={(e) => pick(e.clientX, e.currentTarget)} onPointerLeave={() => setHover(null)}>
        {[0, 50, 100].map((v) => (
          <g key={v}>
            <line x1={L} x2={W - R} y1={y(v)} y2={y(v)} className="grid" />
            <text x={L - 6} y={y(v) + 4} textAnchor="end" className="axis">{v}</text>
          </g>
        ))}
        <text x={L} y={H - 6} className="axis">{day(points[0]!.startedAt)}</text>
        {last > 0 && <text x={W - R} y={H - 6} textAnchor="end" className="axis">{day(points[last]!.startedAt)}</text>}
        {points.length > 1 && <polygon points={`${x(0)},${y(0)} ${points.map((p, i) => `${x(i)},${y(p.posture)}`).join(" ")} ${x(last)},${y(0)}`} className="area" />}
        <polyline points={points.map((p, i) => `${x(i)},${y(p.posture)}`).join(" ")} className="series" />
        {hover !== null && <line x1={x(h)} x2={x(h)} y1={T} y2={H - B} className="cross" />}
        <circle cx={x(h)} cy={y(points[h]!.posture)} r={5} className="dotmark" />
        <text x={Math.min(x(h) + 9, W - 4)} y={Math.max(y(points[h]!.posture) - 8, 11)} className="val" textAnchor={x(h) > W - R - 60 && hover !== null ? "end" : "start"}>
          {points[h]!.posture}{hover !== null ? ` · ${day(points[h]!.startedAt)}` : ""}
        </text>
      </svg>
    </figure>
  );
}

function DriftCol({ title, items, tone }: { title: string; items: DriftRef[]; tone: string }) {
  return (
    <div className={"driftcol " + tone}>
      <div className="statline sm"><b className="tnum">{items.length}</b><span>{title}</span></div>
      {items.length > 0 && <ul className="driftlist">{items.map((f) => (<li key={f.id}><SevChip s={f.severity} /><span>{f.title}</span></li>))}</ul>}
    </div>
  );
}

export function TrendView({ scopeKey, scopeId, cadence, drift, canSchedule, onCadence }: { scopeKey: string; scopeId: string; cadence?: string; drift?: Drift; canSchedule: boolean; onCadence: (c: string) => void }) {
  const cap = useId();
  const [points, setPoints] = useState<Point[] | null>(null);
  const [err, setErr] = useState("");
  useEffect(() => {
    let live = true;
    setPoints(null);
    setErr("");
    fetch(`/api/trend?scope=${encodeURIComponent(scopeKey)}`, { cache: "no-store" })
      .then(async (r) => { const j = await r.json(); if (!live) return; if (r.ok) setPoints(j.points); else setErr(j.error ?? "could not load the trend"); })
      .catch(() => live && setErr("could not load the trend"));
    return () => { live = false; };
  }, [scopeKey, drift]);
  return (
    <>
      <div className="pair wide">
        <section className="panel" aria-labelledby="hist-h">
          <div className="sechead"><h2 id="hist-h">Posture over time</h2><span className="sub mono">{scopeId}</span></div>
          {err && <p role="alert" className="msg err">{err}</p>}
          {!err && points === null && <p className="muted" role="status">Loading…</p>}
          {points && points.length === 0 && <p className="muted">No engagement of this scope has been stored yet.</p>}
          {points && points.length > 0 && <PostureChart points={points} />}
          {points && points.length === 1 && <p className="fineprint">One run so far. The line appears from the second run.</p>}
        </section>
        <section className="panel" aria-labelledby="sched-h">
          <div className="sechead"><h2 id="sched-h">Unattended re-scan</h2></div>
          {canSchedule ? (
            <label className="field">
              <span>How often this scope is re-scanned</span>
              <select value={cadence ?? "off"} onChange={(e) => onCadence(e.target.value)}>
                <option value="off">off</option><option value="daily">daily</option><option value="weekly">weekly</option>
              </select>
            </label>
          ) : (
            <dl className="facts stack"><div><dt>Schedule</dt><dd><span className="mono">{cadence ?? "off"}</span> (set policy.cadence in the manifest file)</dd></div></dl>
          )}
          <p className="fineprint">A scheduled run does read-only checks, then alerts on new or worsened high or critical findings and newly discovered assets. It never probes actively, approves or applies anything.</p>
        </section>
      </div>
      {drift && (
        <section className="panel" aria-labelledby="drift-h">
          <div className="sechead"><h2 id="drift-h">Since the previous run</h2>{!drift.firstRun && <span className="sub tnum">{drift.unchanged} unchanged</span>}</div>
          {drift.firstRun ? <p className="muted">This was the first run of this scope, so it is the baseline.</p> : (
            <div className="drift">
              <DriftCol title="new" items={drift.added} tone="bad" />
              <DriftCol title="worse" items={drift.worsened} tone="bad" />
              <DriftCol title="resolved" items={drift.resolved} tone="good" />
            </div>
          )}
        </section>
      )}
      {points && points.length > 0 && (
        <div className="tablewrap" tabIndex={0} role="region" aria-labelledby={cap}>
          <table className="dtable num">
            <caption id={cap}>Engagements of this scope, newest first</caption>
            <thead><tr><th scope="col">Date</th><th scope="col">Run</th><th scope="col">Posture</th><th scope="col">Findings</th><th scope="col">Critical</th><th scope="col">High</th><th scope="col">New</th><th scope="col">Resolved</th></tr></thead>
            <tbody>
              {[...points].reverse().map((p) => (
                <tr key={p.id}>
                  <th scope="row" className="mono">{p.startedAt.slice(0, 16).replace("T", " ")}</th>
                  <td data-label="Run">{p.trigger}</td><td data-label="Posture" className="tnum">{p.posture}</td><td data-label="Findings" className="tnum">{p.total}</td>
                  <td data-label="Critical" className="tnum">{p.critical}</td><td data-label="High" className="tnum">{p.high}</td><td data-label="New" className="tnum">{p.added}</td><td data-label="Resolved" className="tnum">{p.resolved}</td>
                </tr>
              ))}
            </tbody>
          </table>
        </div>
      )}
    </>
  );
}

export function IdentityRiskCard({ risk }: { risk?: IdentityRisk }) {
  if (!risk) return null;
  const max = Math.max(1, ...risk.factors.map((f) => f.points));
  return (
    <section className="panel idrisk" aria-labelledby="idrisk-h">
      <div className="sechead"><h2 id="idrisk-h">Identity risk</h2>{risk.assessed && <span className="sub">{risk.band}</span>}</div>
      {!risk.assessed ? <p className="muted">Not assessed: no identity source (Entra ID, breach lookup) returned data in this run.</p> : (
        <>
          <div className="statline"><b className="tnum"><Count n={risk.score} /></b><span>of 100, higher is worse</span></div>
          <Meter value={risk.score} label={`Identity risk ${risk.score} of 100, ${risk.band}`} tone={risk.band === "severe" || risk.band === "high" ? "crit" : ""} />
          {risk.factors.length ? (
            <ul className="factors">
              {[...risk.factors].sort((a, b) => b.points - a.points).map((f) => (
                <li key={f.label}>
                  <span className="f-label">{f.label}</span>
                  <span className="f-bar"><i style={{ width: `${(f.points / max) * 100}%` }} /></span>
                  <span className="f-n tnum">+{f.points}</span>
                </li>
              ))}
            </ul>
          ) : <p className="muted">No contributing findings.</p>}
          <p className="fineprint">Counts across the attested domain and tenant only. No individual is scored or profiled.</p>
        </>
      )}
    </section>
  );
}
