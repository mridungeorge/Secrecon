"use client";
import { useCallback, useEffect, useState } from "react";
import { PlayIcon } from "./ui";

interface Challenge { domain: string; recordName: string; recordType: string; value: string }
interface Verified { scopeId: string; domain: string; owner: string; signatory: string; expiresAt: string }
type Msg = { kind: "ok" | "err"; text: string } | null;

async function post(body: unknown): Promise<{ ok: boolean; data: Record<string, unknown> }> {
  const r = await fetch("/api/domains", { method: "POST", headers: { "content-type": "application/json" }, body: JSON.stringify(body) });
  return { ok: r.ok, data: await r.json().catch(() => ({ error: "unexpected response" })) };
}

function Copy({ text }: { text: string }) {
  const [done, setDone] = useState(false);
  return (
    <button type="button" className="btn ghost sm" onClick={async () => { await navigator.clipboard.writeText(text); setDone(true); setTimeout(() => setDone(false), 1500); }}>
      {done ? "Copied" : "Copy"}
    </button>
  );
}

/**
 * "Scan a domain": prove ownership with a DNS TXT record, attest, then scan.
 * The server re-checks ownership before every scan; this view only drives it.
 */
export default function DomainScan({ onScan, running, initialDomain, onInitialUsed }: {
  onScan: (scopeId: string) => void;
  running: boolean;
  /** A domain typed in the public intro: its verification record is requested on arrival. */
  initialDomain?: string;
  onInitialUsed?: () => void;
}) {
  const [domain, setDomain] = useState("");
  const [challenge, setChallenge] = useState<Challenge | null>(null);
  const [owner, setOwner] = useState("");
  const [signatory, setSignatory] = useState("");
  const [accepted, setAccepted] = useState(false);
  const [busy, setBusy] = useState(false);
  const [msg, setMsg] = useState<Msg>(null);
  const [verified, setVerified] = useState<Verified[]>([]);

  const load = useCallback(async () => {
    const r = await fetch("/api/domains", { cache: "no-store" });
    if (r.ok) setVerified(await r.json());
  }, []);
  useEffect(() => { load(); }, [load]);

  const requestChallenge = useCallback(async (d: string) => {
    setBusy(true); setMsg(null); setChallenge(null);
    const { ok, data } = await post({ action: "challenge", domain: d });
    setBusy(false);
    if (!ok) return setMsg({ kind: "err", text: String(data.error) });
    setChallenge(data as unknown as Challenge);
    setDomain(String(data.domain));
  }, []);
  const getChallenge = (e: React.FormEvent) => { e.preventDefault(); requestChallenge(domain); };

  useEffect(() => {
    if (!initialDomain) return;
    setDomain(initialDomain);
    requestChallenge(initialDomain);
    onInitialUsed?.();
  }, [initialDomain, requestChallenge, onInitialUsed]);

  const verify = async (e: React.FormEvent) => {
    e.preventDefault();
    if (!challenge) return;
    setBusy(true); setMsg(null);
    const { ok, data } = await post({ action: "verify", domain: challenge.domain, owner, signatory, accepted });
    setBusy(false);
    if (!ok) return setMsg({ kind: "err", text: String(data.error) });
    setMsg({ kind: "ok", text: `${challenge.domain} verified. You can scan it below.` });
    setChallenge(null); setAccepted(false);
    load();
  };

  return (
    <div className="pair wide">
      <div className="stack">
        <section className="panel">
          <div className="sechead"><h2><span className="stepn">1</span>Domain</h2></div>
          <form onSubmit={getChallenge}>
            <label className="field">
              <span>Domain you own or are authorised to assess</span>
              <input value={domain} onChange={(e) => setDomain(e.target.value)} placeholder="example.com.au" autoComplete="off" spellCheck={false} required maxLength={300} />
            </label>
            <button className="btn" type="submit" disabled={busy || !domain.trim()}>{busy && !challenge ? "Working…" : "Get verification record"}</button>
          </form>
        </section>

        <section className={"panel" + (challenge ? "" : " waiting")} aria-disabled={!challenge}>
          <div className="sechead"><h2><span className="stepn">2</span>Prove ownership</h2></div>
          {!challenge ? <p className="muted">Enter a domain first. You will get a DNS TXT record to add at your DNS provider.</p> : (
            <>
              <p className="prose">Add this DNS record at your DNS provider, wait a few minutes, then verify. Keep the record in place: every scan re-checks it.</p>
              <div className="rec">
                <span className="muted">Name</span><span className="mono">{challenge.recordName}</span><Copy text={challenge.recordName} />
                <span className="muted">Type</span><span className="mono">{challenge.recordType}</span><span />
                <span className="muted">Value</span><span className="mono">{challenge.value}</span><Copy text={challenge.value} />
              </div>
              <form onSubmit={verify} style={{ marginTop: 16 }}>
                <label className="field">
                  <span>Organisation that owns {challenge.domain}</span>
                  <input value={owner} onChange={(e) => setOwner(e.target.value)} required minLength={2} maxLength={200} autoComplete="organization" />
                </label>
                <label className="field">
                  <span>Your full name (signatory)</span>
                  <input value={signatory} onChange={(e) => setSignatory(e.target.value)} required minLength={2} maxLength={200} autoComplete="name" />
                </label>
                <label className="check">
                  <input type="checkbox" checked={accepted} onChange={(e) => setAccepted(e.target.checked)} required />
                  <span>
                    I confirm {owner || "this organisation"} owns or is authorised to assess {challenge.domain}, and that this
                    assessment is defensive and read-only. The attestation is logged and expires in 30 days.
                  </span>
                </label>
                <button className="btn" type="submit" disabled={busy || !accepted}>{busy ? "Checking DNS…" : "Verify ownership"}</button>
              </form>
            </>
          )}
        </section>
        <p className={"msg " + (msg?.kind ?? "")} role="status" aria-live="polite">{msg?.text}</p>
      </div>

      <section className="panel">
        <div className="sechead"><h2><span className="stepn">3</span>Verified domains</h2><span className="sub tnum">{verified.length}</span></div>
        {verified.length === 0 ? (
          <p className="muted">No verified domains yet. A domain appears here once its DNS record checks out, ready to scan.</p>
        ) : (
          <ul className="vlist">
            {verified.map((v) => (
              <li key={v.scopeId}>
                <div>
                  <div className="mono vdomain">{v.domain}</div>
                  <div className="chk">{v.owner}, attested by {v.signatory}, expires {v.expiresAt.slice(0, 10)}</div>
                </div>
                <button className="btn sm" onClick={() => onScan(v.scopeId)} disabled={running}><PlayIcon />{running ? "Running" : "Scan now"}</button>
              </li>
            ))}
          </ul>
        )}
      </section>
    </div>
  );
}
