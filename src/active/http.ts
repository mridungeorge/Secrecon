import { isIP } from "node:net";
import type { Asset } from "../authorization/scope.schema";
import type { LoadedScope } from "../authorization/loadScope";
import type { AssessCtx } from "../assessors/context";
import { isLoopbackHost, pathAllowed } from "./gate";
import { redactUrl } from "./redact";
import { RedirectBlockedError, RunBudget, ScopeViolationError, signalFor, type EmergencyStop } from "./budget";
import type { ActiveGate, ActiveRunContext } from "./types";

/**
 * A scoped HTTP client for active checks. It is the only way active modules
 * send traffic, and it enforces, on EVERY hop:
 *   - the URL is http(s), in the manifest, on the explicit allowlist, and
 *     within the allowlisted path prefixes;
 *   - the host is loopback and every DNS answer for it is loopback (a DNS
 *     answer outside loopback is refused before connecting);
 *   - redirects are followed manually, one hop at a time, re-checking scope and
 *     allowlist; a redirect outside the allowlist is blocked, not followed;
 *   - every request counts against the hard request cap and rate limit, and is
 *     aborted by the emergency stop or the per-request timeout;
 *   - responses are capped in size and never stored; callers see the body only
 *     long enough to match a synthetic marker.
 * Every request is labelled as SecRecon validation traffic (no evasion).
 */

export interface ActiveResponse {
  status: number;
  headers: Headers;
  body: string;
  /** Final URL after allowed redirects (callers must redact before storing). */
  url: string;
  redirects: number;
  truncated: boolean;
}

export interface ScopedHttpOptions {
  asset: Asset;
  scope: LoadedScope;
  ctx: AssessCtx;
  gate: ActiveGate;
  budget: RunBudget;
  run: ActiveRunContext;
}

function baseUrl(assetValue: string): URL {
  return new URL(/^[a-z][a-z0-9+.-]*:\/\//i.test(assetValue) ? assetValue : `https://${assetValue}`);
}

/**
 * Resolve a hostname and require every answer to be loopback. `localhost` is
 * pinned to 127.0.0.1 without a resolver (some resolvers omit /etc/hosts).
 * Exported so the DNS enforcement can be tested directly.
 */
export async function resolveLoopbackHost(
  host: string,
  resolve: (name: string, rrtype: "A" | "AAAA") => Promise<string[]>,
): Promise<string> {
  const h = host.toLowerCase();
  if (h === "localhost" || h.endsWith(".localhost")) return "127.0.0.1";
  if (isIP(h)) {
    if (!isLoopbackHost(h)) throw new ScopeViolationError(`DNS result ${h} is not loopback; refusing active traffic`);
    return h;
  }
  const addresses: string[] = [];
  for (const type of ["A", "AAAA"] as const) {
    try {
      addresses.push(...(await resolve(h, type)));
    } catch {
      /* no record of this type */
    }
  }
  if (!addresses.length) throw new ScopeViolationError(`${h} did not resolve; refusing active traffic`);
  const outside = addresses.filter((a) => !isLoopbackHost(a));
  if (outside.length) {
    throw new ScopeViolationError(`${h} resolves outside loopback (${outside[0]}); refusing active traffic`);
  }
  return addresses.find((a) => isIP(a) === 4) ?? addresses[0]!;
}

/** Stop reading at the byte cap instead of buffering an unbounded response. */
export async function readBoundedBody(res: Response, maxBytes: number): Promise<{ body: string; truncated: boolean }> {
  if (!res.body) return { body: "", truncated: false };
  const reader = res.body.getReader();
  const chunks: Uint8Array[] = [];
  let size = 0;
  let truncated = false;
  try {
    while (true) {
      const { done, value } = await reader.read();
      if (done) break;
      const available = maxBytes - size;
      if (value.byteLength > available) {
        if (available > 0) chunks.push(value.subarray(0, available));
        size += Math.max(0, available);
        truncated = true;
        await reader.cancel();
        break;
      }
      chunks.push(value);
      size += value.byteLength;
    }
  } finally {
    reader.releaseLock();
  }
  const bytes = Buffer.concat(chunks, size);
  // Do not invent a replacement character when a cap splits a UTF-8 sequence.
  return { body: new TextDecoder().decode(bytes, { stream: truncated }), truncated };
}

export class ScopedHttp {
  private readonly base: URL;

  constructor(private readonly opts: ScopedHttpOptions) {
    this.base = baseUrl(opts.asset.value);
  }

  get baseUrl(): string {
    return this.base.origin;
  }

  /**
   * Resolve and validate a URL. Returns the IP to connect to (pinning) so a
   * DNS answer cannot change between the check and the request.
   */
  async assertUrlAllowed(url: URL): Promise<string> {
    if (!/^https?:$/.test(url.protocol)) throw new ScopeViolationError(`${url.protocol} is not allowed for active traffic`);
    if (url.username || url.password) throw new ScopeViolationError("userinfo in a URL is not allowed for active traffic");
    const host = url.hostname.toLowerCase();
    const entry = this.opts.gate.allowlist.find((e) => e.host === host);
    if (!entry) throw new ScopeViolationError(`${host} is not on the active-testing allowlist`);
    if (!pathAllowed(entry.paths, url.pathname)) {
      throw new ScopeViolationError(`${host}${url.pathname} is outside the allowlisted path prefixes`);
    }
    try {
      this.opts.scope.assertInScope(url.href);
    } catch {
      throw new ScopeViolationError(`${url.href} is not in the scope manifest`);
    }
    if (!isLoopbackHost(host)) throw new ScopeViolationError(`${host} is not loopback; active testing is lab-only`);
    return resolveLoopbackHost(host, (name, type) => this.opts.ctx.resolve(name, type));
  }

  /**
   * Perform one logical request, following only allowlisted redirects. A
   * redirect outside the allowlist throws RedirectBlockedError and is never
   * requested.
   */
  async request(input: string, init: RequestInit = {}, options: { followRedirects?: boolean } = {}): Promise<ActiveResponse> {
    const follow = options.followRedirects ?? true;
    let url: URL;
    try {
      url = new URL(input, this.base);
    } catch {
      throw new ScopeViolationError(`invalid active URL: ${input}`);
    }

    let method = (init.method ?? "GET").toUpperCase();
    let body = init.body;
    let redirects = 0;

    for (let hop = 0; hop <= this.opts.gate.budget.maxRedirects; hop++) {
      const pin = await this.assertUrlAllowed(url);
      const headers = new Headers(init.headers);
      headers.set("user-agent", "SecRecon-ActiveValidation/1.0 (authorised, lab-only)");
      headers.set("x-secrecon-validation", this.opts.run.runId);
      headers.set("x-secrecon-authorization", this.opts.gate.authorization.id);
      headers.set("cache-control", "no-store");

      await this.opts.budget.beforeRequest();

      // Pin the connection to the loopback address we just validated. For
      // plain HTTP the original host is irrelevant to the lab fixture; for
      // HTTPS we keep the hostname so SNI/certificate validation still works.
      const requestUrl = new URL(url.href);
      if (url.protocol === "http:" && isIP(url.hostname) === 0) requestUrl.hostname = pin;

      const res = await this.opts.ctx.fetchImpl(requestUrl.href, {
        ...init,
        method,
        body,
        headers,
        redirect: "manual",
        signal: signalFor(this.opts.run.stop, this.opts.gate.budget.timeoutMs),
      });

      const location = res.headers.get("location");
      const isRedirect = res.status >= 300 && res.status < 400 && !!location;
      if (isRedirect && follow) {
        await res.body?.cancel();
        let next: URL;
        try {
          next = new URL(location!, url);
        } catch {
          throw new RedirectBlockedError(`${redactUrl(url.href)} redirected to an invalid location`);
        }
        this.opts.run.audit("active_redirect", {
          runId: this.opts.run.runId,
          checkId: this.opts.gate.checkId,
          from: redactUrl(url.href),
          to: redactUrl(next.href),
          status: res.status,
        });
        try {
          await this.assertUrlAllowed(next);
        } catch (e) {
          this.opts.run.audit("active_redirect_blocked", {
            runId: this.opts.run.runId,
            checkId: this.opts.gate.checkId,
            from: redactUrl(url.href),
            to: redactUrl(next.href),
            reason: (e as Error).message,
          });
          throw new RedirectBlockedError(
            `redirect from ${redactUrl(url.href)} to ${redactUrl(next.href)} blocked: ${(e as Error).message}`,
          );
        }
        // 301/302/303 degrade to GET without a body; 307/308 preserve.
        if (res.status === 301 || res.status === 302 || res.status === 303) {
          method = "GET";
          body = undefined;
        }
        url = next;
        redirects++;
        if (redirects > this.opts.gate.budget.maxRedirects) {
          throw new RedirectBlockedError(`too many redirects from ${redactUrl(this.base.href)}`);
        }
        continue;
      }

      const max = this.opts.gate.budget.maxResponseBytes;
      const { body: capped, truncated } = await readBoundedBody(res, max);
      this.opts.run.audit("active_request", {
        runId: this.opts.run.runId,
        checkId: this.opts.gate.checkId,
        target: redactUrl(url.href),
        method,
        status: res.status,
        bytes: Buffer.byteLength(capped, "utf8"),
        truncated,
        redirects,
      });
      return { status: res.status, headers: res.headers, body: capped, url: url.href, redirects, truncated };
    }

    throw new RedirectBlockedError(`too many redirects from ${redactUrl(this.base.href)}`);
  }
}
