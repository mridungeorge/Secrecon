import { test } from "node:test";
import assert from "node:assert/strict";
import { createServer } from "node:http";
import type { AddressInfo } from "node:net";
import { ensureFixtures } from "./target";
import type { ScopeManifest } from "../src/authorization/scope.schema";

const manifest = (assets: unknown[]) => ({ assets }) as unknown as ScopeManifest;

test("refuses to treat an unrelated program on a fixture port as the fixture", async () => {
  const other = createServer((_q, r) => r.end("not secrecon")).listen(0, "127.0.0.1");
  await new Promise((r) => other.once("listening", r));
  const port = (other.address() as AddressInfo).port;
  try {
    await assert.rejects(
      ensureFixtures(manifest([{ kind: "surface", type: "host", value: `http://localhost:${port}`, labOnly: true }])),
      /in use by another program/,
    );
  } finally {
    other.close();
  }
});

test("starts nothing for assets that are not labOnly localhost fixtures", async () => {
  await ensureFixtures(manifest([
    { kind: "surface", type: "host", value: "http://localhost:1", labOnly: false },
    { kind: "surface", type: "host", value: "https://example.com", labOnly: true },
  ]));
});
