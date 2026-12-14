"use client";
import { useState } from "react";
import { useRouter } from "next/navigation";
import { isAuthEnabled } from "@/lib/auth/config";
import { supabaseBrowser } from "@/lib/auth/browser";

export default function Login() {
  const router = useRouter();
  const [email, setEmail] = useState("");
  const [pw, setPw] = useState("");
  const [mode, setMode] = useState<"in" | "up">("in");
  const [msg, setMsg] = useState("");
  const [busy, setBusy] = useState(false);

  const shell = (children: React.ReactNode) => (
    <div className="login">
      <div className="panel">
        <div className="brand">
          <div className="logo">S</div>
          <div>
            <b>SecRecon</b>
            <small>Defence-only AI security</small>
          </div>
        </div>
        {children}
      </div>
    </div>
  );

  if (!isAuthEnabled()) {
    return shell(
      <>
        <p className="prose">Running in dev mode: authentication is off and everything runs under a single tenant.</p>
        <a className="btn" href="/">Open the console</a>
      </>,
    );
  }

  const submit = async (e: React.FormEvent) => {
    e.preventDefault();
    setBusy(true);
    setMsg("");
    const sb = supabaseBrowser();
    const res =
      mode === "in"
        ? await sb.auth.signInWithPassword({ email, password: pw })
        : await sb.auth.signUp({ email, password: pw });
    if (res.error) {
      setMsg(res.error.message);
      setBusy(false);
      return;
    }
    if (!res.data.session) {
      setMsg("Check your email to confirm your account, then sign in.");
      setBusy(false);
      return;
    }
    await fetch("/api/auth/provision", { method: "POST" });
    router.push("/");
    router.refresh();
  };

  return shell(
    <form onSubmit={submit}>
      <h1>{mode === "in" ? "Sign in to your workspace" : "Create a workspace"}</h1>
      {mode === "up" && <p className="muted">You get an isolated tenant of your own.</p>}
      <label className="field">
        <span>Email</span>
        <input type="email" autoComplete="email" value={email} onChange={(e) => setEmail(e.target.value)} required />
      </label>
      <label className="field">
        <span>Password</span>
        <input type="password" autoComplete={mode === "in" ? "current-password" : "new-password"} value={pw} onChange={(e) => setPw(e.target.value)} required minLength={8} />
      </label>
      {msg && <p className="msg err" role="alert">{msg}</p>}
      <button className="btn" type="submit" disabled={busy}>
        {busy ? "Working…" : mode === "in" ? "Sign in" : "Create workspace"}
      </button>
      <button type="button" className="btn ghost" onClick={() => { setMode(mode === "in" ? "up" : "in"); setMsg(""); }}>
        {mode === "in" ? "Need an account? Create one" : "Have an account? Sign in"}
      </button>
    </form>,
  );
}
