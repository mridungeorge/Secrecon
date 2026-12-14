import { llmConfig, type LlmConfig } from "./llm";

/**
 * Where the agent team's inference runs. Findings about an estate are
 * sensitive, so routing is LOCAL-FIRST and FAILS CLOSED:
 *
 *   local  (default)  Ollama on this machine (loopback only). Nothing leaves the box.
 *   nvidia            NVIDIA API. Needs BOTH `policy.inference: nvidia` in the
 *                     scope manifest AND the tenant listed in SECRECON_NIM_TENANTS.
 *                     For your own estate only; never a default.
 *   none              no LLM: deterministic analysis.
 *
 * Fallback only ever goes toward "more private": nvidia → local → none.
 * A missing or misconfigured local model never falls back to a cloud API.
 */
export type InferenceMode = "local" | "nvidia" | "none";

export interface Routed {
  cfg: LlmConfig | null;
  /** Shown in the trace and audit log. */
  reason: string;
}

type Env = Record<string, string | undefined>;

function local(env: Env): Routed {
  const model = env.OLLAMA_MODEL?.trim();
  if (!model) return { cfg: null, reason: "local inference not configured (OLLAMA_MODEL unset): deterministic analysis" };
  const baseUrl = (env.OLLAMA_BASE_URL?.trim() || "http://127.0.0.1:11434/v1").replace(/\/+$/, "");
  let host = "";
  try { host = new URL(baseUrl).hostname; } catch { /* invalid */ }
  if (!(host === "localhost" || host === "::1" || host === "[::1]" || /^127(\.\d{1,3}){3}$/.test(host))) {
    return { cfg: null, reason: "OLLAMA_BASE_URL is not a loopback address; refusing to send findings off this machine: deterministic analysis" };
  }
  return {
    cfg: { provider: "ollama", apiKey: "ollama", model, baseUrl, timeoutMs: Number(env.OLLAMA_TIMEOUT_MS ?? 600_000), maxTokens: Number(env.OLLAMA_MAX_TOKENS ?? 8000) },
    reason: `local inference (ollama:${model})`,
  };
}

/**
 * `labOnly`: every asset in the scope is a bundled lab fixture, so its findings describe nobody's real
 * systems. With SECRECON_NIM_LAB=1 such a scope may use NVIDIA for any tenant (the public demo's
 * self-test); a scope with any real asset still needs its tenant listed in SECRECON_NIM_TENANTS.
 */
export function resolveInference(mode: InferenceMode | undefined, tenantId: string, env: Env = process.env, labOnly = false): Routed {
  if (mode === "none") return { cfg: null, reason: "inference disabled by scope policy: deterministic analysis" };
  if (mode === "nvidia") {
    const optedIn = (env.SECRECON_NIM_TENANTS ?? "").split(",").map((t) => t.trim()).filter(Boolean).includes(tenantId)
      || (labOnly && env.SECRECON_NIM_LAB === "1");
    const nim = optedIn ? llmConfig(env) : null;
    const listed = (env.SECRECON_NIM_TENANTS ?? "").split(",").map((t) => t.trim()).includes(tenantId);
    if (nim) return { cfg: nim, reason: `NVIDIA inference (${listed ? "tenant opted in" : "lab-only scope"}; ${nim.model})` };
    const fallback = local(env);
    const why = optedIn ? "NVIDIA_API_KEY unset" : `tenant "${tenantId}" not opted in to NVIDIA (SECRECON_NIM_TENANTS)`;
    return { cfg: fallback.cfg, reason: `${why}; ${fallback.reason}` };
  }
  return local(env);
}
