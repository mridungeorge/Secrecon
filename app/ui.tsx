"use client";
import { useEffect, useRef, useState, type ReactNode } from "react";
import { flushSync } from "react-dom";

/* Shared visual pieces for the console: one icon set, the posture gauge, the
   severity bar and the route line. Colours and type come from globals.css tokens. */

export type Sev = "info" | "low" | "medium" | "high" | "critical";
export const SEVS: Exclude<Sev, "info">[] = ["critical", "high", "medium", "low"];
export const sevClass = (s: string) => (s === "critical" ? "crit" : s === "high" ? "high" : s === "medium" ? "med" : "low");
export const sevRank = (s: string) => (s === "critical" ? 4 : s === "high" ? 3 : s === "medium" ? 2 : s === "low" ? 1 : 0);
export type SevCounts = Record<Exclude<Sev, "info">, number>;
export function countSev(items: { severity: string }[]): SevCounts {
  const c: SevCounts = { critical: 0, high: 0, medium: 0, low: 0 };
  for (const f of items) c[f.severity === "info" ? "low" : (f.severity as keyof SevCounts)] += 1;
  return c;
}
/** "5 critical · 11 high · 4 medium · 2 low": every severity present, none dropped. */
export const sevSummary = (c: SevCounts, sep = " · ") => SEVS.filter((s) => c[s]).map((s) => `${c[s]} ${s}`).join(sep) || "none";

const ICONS: Record<string, string> = {
  dashboard: "M4 4h7v9H4zM13 4h7v5h-7zM13 11h7v9h-7zM4 15h7v5H4z",
  engagements: "M12 3a9 9 0 1 0 0 18 9 9 0 0 0 0-18zM10 8.5v7l6-3.5z",
  domains: "M12 3a9 9 0 1 0 0 18 9 9 0 0 0 0-18zM3 12h18M12 3c2.5 2.6 3.8 5.6 3.8 9s-1.3 6.4-3.8 9c-2.5-2.6-3.8-5.6-3.8-9S9.5 5.6 12 3z",
  scope: "M12 3l7 3v5.5c0 4.3-2.9 7.7-7 9.5-4.1-1.8-7-5.2-7-9.5V6zM9 12l2.2 2.2L15.5 10",
  findings: "M12 4l9 16H3zM12 10v4.5M12 17.2v.3",
  compliance: "M9 4h6v3H9zM9 5.5H6v15h12v-15h-3M9 14l2.2 2.2L15.5 12",
  trend: "M4 19h16M5 15l4.5-4.5 3.5 3.5L19 7M15 7h4v4",
  approvals: "M12 3a9 9 0 1 0 0 18 9 9 0 0 0 0-18zM8 12.2l2.8 2.8L16 9.5",
  detections: "M2.5 12S6 5.5 12 5.5 21.5 12 21.5 12 18 18.5 12 18.5 2.5 12 2.5 12zM12 9a3 3 0 1 0 0 6 3 3 0 0 0 0-6z",
  chevron: "M9 6l6 6-6 6",
  search: "M11 4a7 7 0 1 0 0 14 7 7 0 0 0 0-14zM20 20l-4-4",
  arrow: "M5 12h14M13 6l6 6-6 6",
};

/** One line-icon set, one stroke. Decorative: the label next to it carries the meaning. */
export function Icon({ name, size = 16 }: { name: string; size?: number }) {
  return (
    <svg className="icon" width={size} height={size} viewBox="0 0 24 24" fill="none" stroke="currentColor" strokeWidth="1.5" strokeLinecap="round" strokeLinejoin="round" aria-hidden="true" focusable="false">
      <path d={ICONS[name] ?? ""} />
    </svg>
  );
}
export function PlayIcon() {
  return (
    <svg className="icon" width="12" height="12" viewBox="0 0 24 24" fill="currentColor" aria-hidden="true" focusable="false"><path d="M7 4v16l13-8z" /></svg>
  );
}

const reducedMotion = () => typeof window !== "undefined" && window.matchMedia("(prefers-reduced-motion: reduce)").matches;

/**
 * Run a state change as a view transition, so the old and new screens are joined instead of swapped.
 * Falls back to a plain update where the API is missing or the user asked for reduced motion.
 */
export function withTransition(update: () => void) {
  const doc = document as Document & { startViewTransition?: (cb: () => void) => unknown };
  if (!doc.startViewTransition || reducedMotion()) return update();
  doc.startViewTransition(() => flushSync(update));
}

/** A figure that counts up to its real value when it first appears or changes. It always ends on the exact value. */
export function Count({ n }: { n: number }) {
  const [shown, setShown] = useState(n);
  const from = useRef(0);
  useEffect(() => {
    if (reducedMotion() || from.current === n) { from.current = n; return setShown(n); }
    const start = from.current, t0 = performance.now(), D = 700;
    let raf = 0;
    const tick = (t: number) => {
      const k = Math.min(1, (t - t0) / D);
      setShown(Math.round(start + (n - start) * (1 - Math.pow(1 - k, 4))));
      if (k < 1) raf = requestAnimationFrame(tick); else from.current = n;
    };
    raf = requestAnimationFrame(tick);
    return () => { cancelAnimationFrame(raf); from.current = n; };
  }, [n]);
  return <>{shown}</>;
}

/**
 * Posture as an instrument: a half dial from 0 to 100, graduated every ten, with a pointer at the score.
 * `tone` comes from the findings themselves (see the caller); the dial draws no quality bands of its own.
 */
export function Gauge({ value, tone }: { value: number | null; tone: string }) {
  const R = 84, CX = 110, CY = 108;
  const at = (v: number, r: number) => {
    const a = Math.PI * (1 - v / 100);
    return [CX + r * Math.cos(a), CY - r * Math.sin(a)] as const;
  };
  const arc = `M${CX - R} ${CY} A${R} ${R} 0 0 1 ${CX + R} ${CY}`;
  const [px, py] = at(value ?? 0, R);
  return (
    <svg className="gauge" viewBox="0 0 220 132" role="img" aria-label={value === null ? "Posture: no engagement yet" : `Posture ${value} of 100`}>
      {Array.from({ length: 11 }, (_, i) => {
        const [x1, y1] = at(i * 10, R + 10), [x2, y2] = at(i * 10, R + (i % 5 === 0 ? 20 : 15));
        return <line key={i} x1={x1} y1={y1} x2={x2} y2={y2} className="gauge-grad" />;
      })}
      <path d={arc} className="gauge-track" />
      {value !== null && value > 0 && <path d={arc} pathLength={100} className={"gauge-value " + tone} strokeDasharray={`${value} 100`} style={{ ["--v" as string]: value }} />}
      {value !== null && <circle cx={px} cy={py} r={5} className={"gauge-pointer " + tone} />}
      <text x={CX} y={CY - 16} textAnchor="middle" className="gauge-num">{value === null ? "—" : <Count n={value} />}</text>
      <text x={CX} y={CY + 2} textAnchor="middle" className="gauge-of">of 100</text>
      <text x={CX - R - 16} y={CY + 16} textAnchor="middle" className="gauge-end">0</text>
      <text x={CX + R + 16} y={CY + 16} textAnchor="middle" className="gauge-end">100</text>
    </svg>
  );
}

/** One stacked bar for the severity mix, with a counted legend (never colour alone). */
export function SevBar({ counts, legend = true }: { counts: SevCounts; legend?: boolean }) {
  const total = SEVS.reduce((a, s) => a + counts[s], 0);
  return (
    <div className="sevbar-wrap">
      <div className="sevbar" role="img" aria-label={`Findings by severity: ${sevSummary(counts, ", ")}`}>
        {total === 0 ? <i className="none" style={{ flexGrow: 1 }} /> : SEVS.filter((s) => counts[s]).map((s) => <i key={s} className={sevClass(s)} style={{ flexGrow: counts[s] }} />)}
      </div>
      {legend && (
        <ul className="legend">
          {SEVS.map((s) => (
            <li key={s}><i className={"dot " + sevClass(s)} /><b className="tnum">{counts[s]}</b> {s}</li>
          ))}
        </ul>
      )}
    </div>
  );
}

/** A thin single-value meter (coverage, identity risk). */
export function Meter({ value, max = 100, tone = "", label }: { value: number; max?: number; tone?: string; label: string }) {
  return (
    <div className="meter" role="img" aria-label={label}>
      <i className={tone} style={{ width: `${Math.max(0, Math.min(100, (value / max) * 100))}%` }} />
    </div>
  );
}

/** The route line: ordered waypoints joined by a rule. Used for attack chains and first-run steps. */
export function Route({ children }: { children: ReactNode }) {
  return <ol className="route">{children}</ol>;
}

export function SevChip({ s }: { s: string }) {
  return <span className={"chip " + sevClass(s)}>{s}</span>;
}

export function Empty({ title, children }: { title: string; children?: ReactNode }) {
  return (
    <div className="empty" role="status">
      <h2>{title}</h2>
      {children}
    </div>
  );
}
