import { test } from "node:test";
import assert from "node:assert/strict";
import { resolveInference } from "./inference";

const NIM = { NVIDIA_API_KEY: "nvapi-x", SECRECON_NIM_TENANTS: "geostack, dev" };
const OLLAMA = { OLLAMA_MODEL: "llama3.1:8b" };

test("default policy is local: Ollama on loopback, never NVIDIA even when a key is present", () => {
  const r = resolveInference(undefined, "dev", { ...NIM, ...OLLAMA });
  assert.equal(r.cfg?.provider, "ollama");
  assert.equal(new URL(r.cfg!.baseUrl).hostname, "127.0.0.1");
});

test("local with nothing configured fails closed to no LLM, not to NVIDIA", () => {
  const r = resolveInference("local", "dev", NIM);
  assert.equal(r.cfg, null);
  assert.match(r.reason, /OLLAMA_MODEL/);
});

test("nvidia needs BOTH the scope policy and the tenant opt-in", () => {
  assert.equal(resolveInference("nvidia", "dev", NIM).cfg?.provider, "nvidia");
  // tenant not opted in → local if available, otherwise none; never NVIDIA
  assert.equal(resolveInference("nvidia", "client-a", { ...NIM, ...OLLAMA }).cfg?.provider, "ollama");
  const closed = resolveInference("nvidia", "client-a", NIM);
  assert.equal(closed.cfg, null);
  assert.match(closed.reason, /not opted in/);
  // opted in but no key
  assert.equal(resolveInference("nvidia", "dev", { SECRECON_NIM_TENANTS: "dev" }).cfg, null);
});

test("a non-loopback 'local' endpoint is refused", () => {
  const r = resolveInference("local", "dev", { ...OLLAMA, OLLAMA_BASE_URL: "https://ollama.example.com/v1" });
  assert.equal(r.cfg, null);
  assert.match(r.reason, /loopback/);
});

test("none disables the agents", () => {
  assert.equal(resolveInference("none", "dev", { ...NIM, ...OLLAMA }).cfg, null);
});

test("a lab-only scope may use NVIDIA for any tenant only when SECRECON_NIM_LAB=1; a real scope still needs the tenant listed", () => {
  const env = { NVIDIA_API_KEY: "k", SECRECON_NIM_LAB: "1" };
  assert.equal(resolveInference("nvidia", "v_x", env, true).cfg?.provider, "nvidia");
  assert.equal(resolveInference("nvidia", "v_x", env, false).cfg, null);
  assert.equal(resolveInference("nvidia", "v_x", { NVIDIA_API_KEY: "k" }, true).cfg, null);
});
