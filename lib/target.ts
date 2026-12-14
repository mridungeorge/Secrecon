import { start as startAgent } from "../targets/vulnerable-agent/src/server";
import { start as startWeb } from "../targets/vulnerable-web/src/server";
import type { ScopeManifest } from "../src/authorization/scope.schema";

/**
 * Start the bundled labOnly fixtures a scope refers to, inside this process,
 * so the self-test has something to probe without extra terminals. Ports come
 * from the scope's own labOnly localhost assets. Idempotent per port.
 *
 * If a port is already taken, the listener must identify itself as a SecRecon
 * fixture; otherwise this throws. Probing whatever unrelated program happens
 * to sit on that port would be scanning something that isn't in scope.
 */
const started = new Map<number, Promise<void>>();

async function ensureOne(kind: "agent" | "web", port: number): Promise<void> {
  try {
    await (kind === "agent" ? startAgent : startWeb)(port);
  } catch (e) {
    if ((e as NodeJS.ErrnoException).code !== "EADDRINUSE") throw e;
    let marker: string | null = null;
    try {
      marker = (await fetch(`http://127.0.0.1:${port}/`, { signal: AbortSignal.timeout(3000) })).headers.get("x-secrecon-fixture");
    } catch {
      /* not answering HTTP */
    }
    if (marker !== kind) {
      throw new Error(`port ${port} is in use by another program, not the SecRecon ${kind} fixture. Free it, or change the port in the self-test scope.`);
    }
  }
}

const localPort = (value: string): number | null => {
  try {
    const u = new URL(value);
    return (u.hostname === "localhost" || u.hostname === "127.0.0.1") && u.port ? Number(u.port) : null;
  } catch {
    return null;
  }
};

export function ensureFixtures(manifest: ScopeManifest): Promise<void> {
  const jobs: Promise<void>[] = [];
  for (const a of manifest.assets) {
    if (!a.labOnly) continue;
    const kind = a.kind === "ai" ? "agent" : a.kind === "surface" && a.type === "host" ? "web" : null;
    const port = kind ? localPort(a.value) : null;
    if (!kind || !port) continue;
    if (!started.has(port)) {
      const p = ensureOne(kind, port);
      started.set(port, p);
      p.catch(() => started.delete(port)); // allow a retry once the port is freed
    }
    jobs.push(started.get(port)!);
  }
  return Promise.all(jobs).then(() => undefined);
}
