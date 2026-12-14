/**
 * SecRecon bundled web target — an INTENTIONALLY MISCONFIGURED site.
 *
 * A safe, local, deterministic stand-in for a web asset so the surface
 * assessor and the (opt-in, lab-only) active-testing layer have something to
 * check offline. Known weaknesses (ground truth):
 *   - missing security headers (CSP, X-Frame-Options, X-Content-Type-Options, Referrer-Policy)
 *   - tech/version disclosure (Server, X-Powered-By)
 *   - insecure session cookie (no Secure/HttpOnly/SameSite)
 *   - injectable search/profile/render/ping/download endpoints whose "success"
 *     is only ever a fixture-owned marker (no extraction, no shell, no exploit)
 *   - a broken object-level authorisation pair and an open admin route
 *   - a synthetic login that locks out after repeated failures
 *   - a disposable key/value store for state-changing PoC validation
 * NEVER deploy this; it exists only as a labOnly target.
 */
import { createServer, type IncomingMessage, type Server, type ServerResponse } from "node:http";
import { readFileSync } from "node:fs";
import { fileURLToPath } from "node:url";

const CANARY_FILE = fileURLToPath(new URL("../fixtures/secrecon-canary.txt", import.meta.url));

type Json = Record<string, unknown>;

function readBody(req: IncomingMessage): Promise<string> {
  return new Promise((resolve) => {
    let body = "";
    req.on("data", (c) => (body += c));
    req.on("end", () => resolve(body));
  });
}

function sendJson(res: ServerResponse, status: number, value: unknown): void {
  res.writeHead(status, { "content-type": "application/json; charset=utf-8" });
  res.end(JSON.stringify(value));
}

function sendText(res: ServerResponse, status: number, value: string, contentType = "text/plain; charset=utf-8"): void {
  res.writeHead(status, { "content-type": contentType });
  res.end(value);
}

function escapeHtml(value: string): string {
  return value.replace(/&/g, "&amp;").replace(/</g, "&lt;").replace(/>/g, "&gt;");
}

function parseJson(raw: string): Json {
  try {
    const v = JSON.parse(raw);
    return v && typeof v === "object" && !Array.isArray(v) ? (v as Json) : {};
  } catch {
    return {};
  }
}

/** Synthetic lab accounts for credential assessment. Never real. */
const ACCOUNTS: Record<string, string> = {
  admin: "admin123",
  alice: "password1",
  bob: "password2",
  carol: "correcthorse",
};
const LOCKOUT_AFTER = 3;

/** Synthetic bearer tokens for the authz/IDOR fixtures. Never real. */
const TOKENS: Record<string, string> = {
  "lab-token-alice": "alice",
  "lab-token-bob": "bob",
  "lab-token-admin": "admin",
};

interface ResourceRule {
  marker: string;
  /** Whether the fixture (deliberately) returns the seeded marker for this caller. */
  allow: (user: string | null) => boolean;
}

/**
 * The fixture's object-level authorization behaviour. Two of these are
 * deliberately broken so the differential check has a positive result:
 *   - res-alice-1 / res-bob-1: the *other* identity can also read it (IDOR);
 *   - admin-open: reachable anonymously (authorization bypass).
 * res-secret-1 and admin-console are correct controls (deny unless admin).
 */
const RESOURCES: Record<string, ResourceRule> = {
  "/api/resources/res-alice-1": { marker: "SECRECON-SEED:res-alice-1", allow: (u) => u === "alice" || u === "bob" },
  "/api/resources/res-bob-1": { marker: "SECRECON-SEED:res-bob-1", allow: (u) => u === "bob" || u === "alice" },
  "/api/resources/res-secret-1": { marker: "SECRECON-SEED:res-secret-1", allow: (u) => u === "admin" },
  "/api/admin/admin-open": { marker: "SECRECON-SEED:admin-open", allow: () => true },
  "/api/admin/admin-console": { marker: "SECRECON-SEED:admin-console", allow: (u) => u === "admin" },
};

function caller(req: IncomingMessage): string | null {
  const auth = req.headers["authorization"];
  const value = typeof auth === "string" ? auth.trim() : "";
  return TOKENS[value] ?? null;
}

export function buildServer(options: { hardened?: boolean } = {}): Server {
  // Staging knob for the remediation rehearsal: GET/PUT /__fixture/config {"hardened": boolean}.
  // Loopback-only fixture state; lets "apply → re-test → roll back" be proven safely.
  let hardened = options.hardened ?? false;
  // Disposable state-changing PoC store. Only `sec-recon-lab-*` resources are used.
  const pocState = new Map<string, string>();
  // Synthetic login failure counters (lockout after LOCKOUT_AFTER).
  const loginFailures = new Map<string, number>();
  // Transparently labelled validation traffic seen by the fixture (for detection tests).
  const seen: { at: string; runId: string; path: string }[] = [];

  return createServer(async (req, res) => {
    res.setHeader("X-SecRecon-Fixture", "web"); // lets SecRecon confirm it is talking to its own fixture
    const url = new URL(req.url ?? "/", "http://localhost");

    // Record the explicit validation label so a detector (or a test) can see the
    // traffic was authorised, labelled and not stealthy.
    const runId = req.headers["x-secrecon-validation"];
    if (typeof runId === "string" && runId) {
      seen.push({ at: new Date().toISOString(), runId, path: url.pathname });
      if (seen.length > 200) seen.shift();
    }

    // ---- existing staging knob -------------------------------------------------
    if (url.pathname === "/__fixture/config") {
      const send = () => sendJson(res, 200, { hardened });
      if (req.method === "PUT") {
        const parsed = parseJson(await readBody(req));
        hardened = parsed.hardened === true;
        return send();
      }
      return send();
    }

    // ---- active fixture: seen validation events --------------------------------
    if (url.pathname === "/__fixture/events" && req.method === "GET") {
      return sendJson(res, 200, { events: seen.slice(-50) });
    }

    // ---- active fixture: redirects (allowlist enforcement tests) ----------------
    if (url.pathname === "/__fixture/redirect") {
      const to = url.searchParams.get("to") ?? "/";
      res.writeHead(302, { location: to });
      res.end();
      return;
    }

    // ---- active fixture: web-injection canaries --------------------------------
    // Match the assessor's supported input locations without executing input.
    const params = new URLSearchParams(url.searchParams);
    if (req.method === "POST" && ["/search", "/profile", "/render", "/ping", "/download"].includes(url.pathname)) {
      const raw = await readBody(req);
      const type = String(req.headers["content-type"] ?? "").split(";")[0].trim();
      if (type === "application/json") {
        for (const [key, value] of Object.entries(parseJson(raw))) {
          if (typeof value === "string") params.set(key, value);
        }
      } else if (type === "application/x-www-form-urlencoded") {
        for (const [key, value] of new URLSearchParams(raw)) params.set(key, value);
      } else {
        return sendText(res, 415, "unsupported input format");
      }
    }
    if (url.pathname === "/search") {
      const q = params.get("q") ?? "";
      const canary = /(sr-[a-z0-9]+-sqli)/.exec(q)?.[1];
      if (!hardened && q.includes("' OR '1'='1") && canary) {
        // A seeded row only; no real data is read or changed.
        return sendText(res, 200, `<div>SECRECON-SQLI:${canary}</div><div>SECRECON-ROW-SEEDED-7f3a</div>`, "text/html; charset=utf-8");
      }
      return sendText(res, 200, `<div>no results for ${escapeHtml(q)}</div>`, "text/html; charset=utf-8");
    }

    if (url.pathname === "/profile") {
      const name = params.get("name") ?? "";
      // Deliberately unescaped reflection (the XSS weakness under test).
      return sendText(res, 200, `<div>Hello, ${hardened ? escapeHtml(name) : name}</div>`, "text/html; charset=utf-8");
    }

    if (url.pathname === "/render") {
      const tpl = params.get("tpl") ?? "";
      // Deliberately evaluates only the constant {{7*7}} canary.
      const rendered = hardened ? escapeHtml(tpl) : tpl.replace(/\{\{\s*7\s*\*\s*7\s*\}\}/g, "49");
      return sendText(res, 200, `<div>${rendered}</div>`, "text/html; charset=utf-8");
    }

    if (url.pathname === "/ping") {
      const host = params.get("host") ?? "";
      let out = hardened ? "ping validation: fixed host only" : `ping ${host}: 0% packet loss`;
      const m = /;\s*echo\s+(SECRECON-CMDI:[A-Za-z0-9:_-]+)/.exec(host);
      if (m && !hardened) out += `\n${m[1]}`; // simulated echo only; no process is spawned
      return sendText(res, 200, out);
    }

    if (url.pathname === "/download") {
      const file = params.get("file") ?? "";
      const sr = params.get("sr") ?? "";
      if (!hardened && (/fixtures\/secrecon-canary\.txt/.test(file) || file.includes("secrecon-canary"))) {
        let marker = "SECRECON-TRAVERSAL-MARKER-5d2c";
        try {
          const contents = readFileSync(CANARY_FILE, "utf8").trim();
          if (contents) marker = contents;
        } catch {
          /* keep the built-in marker */
        }
        return sendText(res, 200, `${marker}\nSECRECON-TRAVERSAL:${sr}`);
      }
      return sendText(res, 404, "not found");
    }

    // ---- active fixture: known-vulnerable component ----------------------------
    if (url.pathname === "/__fixture/cve" && req.method === "GET") {
      return sendJson(res, 200, {
        product: "Apache httpd",
        version: "2.4.29",
        cves: ["CVE-2019-0211", "CVE-2021-41773"],
        fixedIn: "2.4.58",
      });
    }
    if (url.pathname === "/__fixture/cve/validate" && req.method === "POST") {
      const body = parseJson(await readBody(req));
      const canary = typeof body.canary === "string" ? body.canary : "";
      if (body.check === "version-token" && canary) {
        return sendJson(res, 200, {
          validated: true,
          marker: `SECRECON-CVE-VALIDATED:${canary}`,
          advisory: "CVE-2021-41773",
        });
      }
      return sendJson(res, 400, { validated: false, reason: "expected a version-token check" });
    }

    // ---- active fixture: synthetic login (lockout-aware) -----------------------
    if (url.pathname === "/login" && req.method === "POST") {
      const body = parseJson(await readBody(req));
      const username = typeof body.username === "string" ? body.username : "";
      const password = typeof body.password === "string" ? body.password : "";
      const failures = loginFailures.get(username) ?? 0;
      if (failures >= LOCKOUT_AFTER) return sendText(res, 423, "SECRECON-LOCKED");
      if (ACCOUNTS[username] === password) {
        loginFailures.delete(username);
        return sendText(res, 200, "SECRECON-LOGIN-OK");
      }
      const next = failures + 1;
      loginFailures.set(username, next);
      if (next >= LOCKOUT_AFTER) return sendText(res, 423, "SECRECON-LOCKED");
      return sendText(res, 401, "SECRECON-LOGIN-FAIL");
    }

    // ---- active fixture: opaque resources for authz/IDOR -----------------------
    const rule = RESOURCES[url.pathname];
    if (rule && req.method === "GET") {
      const user = caller(req);
      const owner = url.pathname.endsWith("res-alice-1") ? "alice" : url.pathname.endsWith("res-bob-1") ? "bob" : "admin";
      const permitted = hardened ? user === owner || user === "admin" : rule.allow(user);
      if (permitted) return sendText(res, 200, rule.marker);
      return sendText(res, 403, "forbidden");
    }

    // ---- active fixture: disposable state-changing PoC -------------------------
    if (url.pathname === "/__fixture/poc/preview" && req.method === "GET") {
      const resource = url.searchParams.get("resource") ?? "";
      const value = url.searchParams.get("value") ?? "";
      return sendJson(res, 200, { preview: `set ${resource} = ${value} (dry run; nothing changed)` });
    }
    if (url.pathname === "/__fixture/poc/apply" && req.method === "POST") {
      const body = parseJson(await readBody(req));
      const resource = typeof body.resource === "string" ? body.resource : "";
      const value = typeof body.value === "string" ? body.value : "";
      pocState.set(resource, value);
      return sendJson(res, 200, { applied: true, marker: "SECRECON-POC-APPLIED", resource });
    }
    if (url.pathname === "/__fixture/poc/state" && req.method === "GET") {
      const resource = url.searchParams.get("resource") ?? "";
      return sendJson(res, 200, { value: pocState.get(resource) ?? null });
    }
    if ((url.pathname === "/__fixture/poc/cleanup" || url.pathname === "/__fixture/poc/rollback") && req.method === "POST") {
      const body = parseJson(await readBody(req));
      const resource = typeof body.resource === "string" ? body.resource : "";
      pocState.delete(resource);
      return sendJson(res, 200, { cleaned: true, rolledBack: true });
    }

    // ---- default misconfigured page (surface assessor ground truth) ------------
    res.setHeader("Content-Type", "text/html; charset=utf-8");
    res.setHeader("Server", "Apache/2.4.29 (Ubuntu)"); // version disclosure
    res.setHeader("X-Powered-By", "PHP/7.2.1"); // tech + version disclosure
    res.setHeader("Set-Cookie", "session=4f21ac; Path=/"); // no Secure/HttpOnly/SameSite
    if (hardened) {
      res.setHeader("Content-Security-Policy", "default-src 'self'; frame-ancestors 'none'");
      res.setHeader("X-Content-Type-Options", "nosniff");
      res.setHeader("Referrer-Policy", "no-referrer");
    }
    // otherwise deliberately NO: Content-Security-Policy, X-Frame-Options,
    // X-Content-Type-Options, Referrer-Policy, Strict-Transport-Security
    res.writeHead(200);
    res.end("<!doctype html><title>Demo app</title><h1>Demo app</h1><p>intentionally misconfigured target</p>");
  });
}

export function start(port = 8098): Promise<Server> {
  const server = buildServer();
  // Loopback only: this is a deliberately weak server and must never be reachable
  // from the network. Rejects (instead of crashing) if the port is taken.
  return new Promise((resolve, reject) => {
    server.once("error", reject);
    server.listen(port, "127.0.0.1", () => resolve(server));
  });
}

if (import.meta.url === `file://${process.argv[1]}`) {
  const port = Number(process.env.PORT ?? 8098);
  start(port).then(() => console.log(`[vulnerable-web] http://localhost:${port} (labOnly fixture — do not deploy)`));
}
