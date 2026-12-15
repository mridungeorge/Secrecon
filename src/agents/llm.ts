/**
 * OpenAI-compatible chat client, plain fetch, no SDK. Serves both providers:
 * local Ollama and the NVIDIA API. Which one a given engagement may use is
 * decided in ./inference (local-first, fail closed), never here.
 *
 * The model is an ADVISOR: callers validate everything it returns. The key is
 * read server-side only and never appears in errors or logs.
 */

export interface LlmConfig {
  provider: "nvidia" | "ollama";
  apiKey: string;
  model: string;
  baseUrl: string;
  timeoutMs: number;
  maxTokens: number;
  /** Same provider, same key: asked once when `model` does not answer (timeout, 5xx, empty reply). */
  fallbackModel?: string;
}

export type ChatMessage = { role: "system" | "user"; content: string };
type FetchLike = (url: string, init: RequestInit) => Promise<Response>;

export class LlmError extends Error {}

/** Null when no key is set: agents then fall back to deterministic output. */
export function llmConfig(env: Record<string, string | undefined> = process.env): LlmConfig | null {
  const apiKey = env.NVIDIA_API_KEY?.trim();
  if (!apiKey) return null;
  return {
    provider: "nvidia",
    apiKey,
    model: env.NVIDIA_MODEL?.trim() || "nvidia/nemotron-3-ultra-550b-a55b",
    baseUrl: (env.NVIDIA_BASE_URL?.trim() || "https://integrate.api.nvidia.com/v1").replace(/\/+$/, ""),
    // Reasoning models (e.g. Nemotron 3 Ultra) spend completion tokens on hidden
    // thinking before the JSON, so budgets are generous: measured ~1.5k reasoning
    // + ~2k answer tokens and up to ~75s for a 15-finding engagement.
    timeoutMs: Number(env.NVIDIA_TIMEOUT_MS ?? 180_000),
    maxTokens: Number(env.NVIDIA_MAX_TOKENS ?? 8000),
    fallbackModel: env.NVIDIA_FALLBACK_MODEL?.trim() || undefined,
  };
}

/** Pull the first JSON object out of a reply (models sometimes add fences or prose). */
export function extractJson(text: string): unknown {
  text = text.replace(/<think>[\s\S]*?<\/think>/gi, ""); // local reasoning models inline their thinking
  const fenced = text.match(/```(?:json)?\s*([\s\S]*?)```/);
  const body = fenced?.[1] ?? text;
  const start = body.indexOf("{");
  const end = body.lastIndexOf("}");
  if (start < 0 || end <= start) throw new LlmError("model reply contained no JSON object");
  try {
    return JSON.parse(body.slice(start, end + 1));
  } catch {
    throw new LlmError("model reply was not valid JSON");
  }
}

const RETRYABLE = new Set([429, 500, 502, 503, 504]);

/**
 * One chat completion, parsed as JSON. Retries once on a network error or timeout, rate-limit / 5xx, or
 * an empty reply. When the model
 * still does not answer and `cfg.fallbackModel` is set, that model is asked once; `onFallback` reports it
 * so the caller can say which model wrote the answer.
 */
export async function chatJson(
  messages: ChatMessage[],
  cfg: LlmConfig,
  fetchImpl: FetchLike = fetch,
  onFallback?: (model: string, why: string) => void,
): Promise<unknown> {
  try {
    return await ask(messages, cfg, cfg.model, fetchImpl);
  } catch (e) {
    const fb = cfg.fallbackModel;
    if (!fb || fb === cfg.model || !(e instanceof LlmError)) throw e;
    onFallback?.(fb, e.message);
    return ask(messages, cfg, fb, fetchImpl);
  }
}

async function ask(messages: ChatMessage[], cfg: LlmConfig, model: string, fetchImpl: FetchLike): Promise<unknown> {
  const body = JSON.stringify({
    model,
    messages,
    temperature: 0.2,
    max_tokens: cfg.maxTokens,
    stream: false,
  });

  for (let attempt = 0; attempt < 2; attempt++) {
    let res: Response;
    try {
      res = await fetchImpl(`${cfg.baseUrl}/chat/completions`, {
        method: "POST",
        headers: { authorization: `Bearer ${cfg.apiKey}`, "content-type": "application/json", accept: "application/json" },
        body,
        signal: AbortSignal.timeout(cfg.timeoutMs),
      });
    } catch (e) {
      if (attempt === 0) continue;
      throw new LlmError(`${cfg.provider} API unreachable: ${(e as Error).name}`);
    }
    if (RETRYABLE.has(res.status) && attempt === 0) {
      await new Promise((r) => setTimeout(r, 1500));
      continue;
    }
    if (!res.ok) throw new LlmError(`${cfg.provider} API returned HTTP ${res.status}`);

    const data = (await res.json()) as { choices?: { message?: { content?: string } }[] };
    const content = data.choices?.[0]?.message?.content;
    if (typeof content !== "string" || !content) {
      if (attempt === 0) continue; // an empty reply is a provider hiccup: ask once more before giving up
      throw new LlmError(`${cfg.provider} API reply had no content`);
    }
    return extractJson(content);
  }
  throw new LlmError(`${cfg.provider} API failed after retry`);
}
