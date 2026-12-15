import { readFileSync } from "node:fs";
import { createHash } from "node:crypto";
import { parse as parseYaml } from "yaml";
import { ScopeManifestSchema, type ScopeManifest, type Asset } from "./scope.schema";

export class ScopeError extends Error {}
export class OutOfScopeError extends ScopeError {}

export interface LoadedScope {
  manifest: ScopeManifest;
  /** Canonical hash of the manifest, stamped into the audit log. */
  hash: string;
  /** Throws OutOfScopeError unless `target` matches a declared asset. */
  assertInScope(target: string): Asset;
  /** True only if the matched asset is explicitly labOnly. */
  isLabOnly(target: string): boolean;
}

/** Minimal IPv4-in-CIDR test (no deps). */
function ipv4InCidr(ip: string, cidr: string): boolean {
  const [range = "", bitsStr = ""] = cidr.split("/");
  const bits = Number(bitsStr);
  if (!range || Number.isNaN(bits)) return false;
  const toInt = (a: string) =>
    a.split(".").reduce((acc, o) => (acc << 8) + (Number(o) & 255), 0) >>> 0;
  if (!/^\d{1,3}(\.\d{1,3}){3}$/.test(ip)) return false;
  const mask = bits === 0 ? 0 : (0xffffffff << (32 - bits)) >>> 0;
  return (toInt(ip) & mask) === (toInt(range) & mask);
}

function hostOf(value: string): string {
  try {
    return new URL(value).host.toLowerCase();
  } catch {
    return value.toLowerCase();
  }
}

/** Does a target string fall within a declared asset? Conservative by design. */
function matches(target: string, asset: Asset): boolean {
  const t = target.trim().toLowerCase();
  switch (asset.kind) {
    case "repo":
      return t === asset.value.toLowerCase();
    case "surface":
      if (asset.type === "cidr")
        return t === asset.value.toLowerCase() || ipv4InCidr(t, asset.value);
      // domain/host: exact, host-of-URL, or subdomain suffix match. Comparing
      // hostOf(asset.value) lets a URL-style asset (e.g. http://localhost:8098)
      // match its own paths while still distinguishing host:port.
      return (
        t === asset.value.toLowerCase() ||
        hostOf(t) === asset.value.toLowerCase() ||
        hostOf(t) === hostOf(asset.value) ||
        hostOf(t).endsWith("." + asset.value.toLowerCase())
      );
    case "cloud":
      return t === asset.value.toLowerCase();
    case "ai":
      return hostOf(t) === hostOf(asset.value) || t === asset.value.toLowerCase();
  }
}

/** JSON with object keys sorted at every depth, so equal manifests hash equally. */
function canonicalJson(v: unknown): string {
  if (Array.isArray(v)) return `[${v.map(canonicalJson).join(",")}]`;
  if (v && typeof v === "object") {
    return `{${Object.keys(v).sort().filter((k) => (v as Record<string, unknown>)[k] !== undefined)
      .map((k) => `${JSON.stringify(k)}:${canonicalJson((v as Record<string, unknown>)[k])}`).join(",")}}`;
  }
  return JSON.stringify(v);
}

/** Load a manifest from a YAML file. */
export function loadScope(path: string): LoadedScope {
  return parseScope(parseYaml(readFileSync(path, "utf8")));
}

/**
 * Validate a manifest from any source (YAML file, store, generated after
 * domain verification). Same schema, attestation and expiry checks for all.
 */
export function parseScope(parsed: unknown): LoadedScope {
  const result = ScopeManifestSchema.safeParse(parsed);
  if (!result.success) {
    throw new ScopeError(
      "Invalid scope manifest:\n" +
        result.error.issues.map((i) => `  - ${i.path.join(".")}: ${i.message}`).join("\n"),
    );
  }
  const manifest = result.data;

  // Attestation must be present (schema guarantees fields) and unexpired.
  const now = Date.now();
  if (new Date(manifest.attestation.expiresAt).getTime() < now) {
    throw new ScopeError(
      `Attestation expired on ${manifest.attestation.expiresAt}. Re-attest before running.`,
    );
  }
  if (new Date(manifest.attestation.signedAt).getTime() > now) {
    throw new ScopeError("Attestation signedAt is in the future — refusing.");
  }

  // Canonical hash over the whole manifest with keys sorted at every depth, stamped
  // into every audit entry. (JSON.stringify with a key list would keep only those
  // names at every level, leaving assets, attestation and policy out of the hash.)
  const canonical = canonicalJson(manifest);
  const hash = createHash("sha256").update(canonical).digest("hex").slice(0, 16);

  const assertInScope = (target: string): Asset => {
    const hit = manifest.assets.find((a) => matches(target, a));
    if (!hit) {
      throw new OutOfScopeError(
        `Refusing: "${target}" is not in scope ${manifest.scopeId}. ` +
          `Add it to the manifest and re-attest, or do not touch it.`,
      );
    }
    return hit;
  };

  const isLabOnly = (target: string): boolean => {
    const hit = manifest.assets.find((a) => matches(target, a));
    return Boolean(hit && (hit as { labOnly?: boolean }).labOnly);
  };

  return { manifest, hash, assertInScope, isLabOnly };
}
