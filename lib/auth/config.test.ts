import { test } from "node:test";
import assert from "node:assert/strict";
import { noAuthBlocked } from "./config";

test("production with sign-in off refuses to serve unless the operator opts in", () => {
  assert.equal(noAuthBlocked({ NODE_ENV: "production" }), true);
  assert.equal(noAuthBlocked({ NODE_ENV: "production", SECRECON_ALLOW_NO_AUTH: "1" }), false);
  assert.equal(noAuthBlocked({ NODE_ENV: "production", NEXT_PUBLIC_SUPABASE_URL: "https://x.supabase.co", NEXT_PUBLIC_SUPABASE_ANON_KEY: "k" }), false);
  assert.equal(noAuthBlocked({ NODE_ENV: "development" }), false);
});
