import assert from "node:assert/strict";
import { readFileSync } from "node:fs";
import { dirname, join } from "node:path";
import test from "node:test";
import { fileURLToPath } from "node:url";

const ROOT = join(dirname(fileURLToPath(import.meta.url)), "..");

test("example manifest declares permissions, hosts and common controls", () => {
  const manifest = readFileSync(join(ROOT, "manifest.yaml"), "utf8");
  assert.match(manifest, /plugin_type: "platform"/);
  assert.match(manifest, /read_only: true/);
  assert.ok(!manifest.includes("read_only: false"));
  assert.match(manifest, /allowed_hosts:\s*\n\s*- "api\.github\.com"/);
  assert.match(manifest, /provides_common_controls:/);
  assert.match(manifest, /provides_controls:/);
  assert.match(manifest, /common_control_id: "IAM-07"/);
});

test("example collects evidence through SDK APIs only", () => {
  const source = readFileSync(join(ROOT, "src", "plugin.ts"), "utf8");
  assert.match(source, /from "@sampati\/sdk"/);
  assert.match(source, /NetworkSandbox/);
  assert.match(source, /buildEvidenceRecord/);
  assert.match(source, /ctx\.sanitize/);
  assert.ok(!/\bfetch\s*\(/.test(source.replace(/wrapFetch/g, "")));
});
