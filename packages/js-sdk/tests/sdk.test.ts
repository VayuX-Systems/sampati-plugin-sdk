import assert from "node:assert/strict";
import { execFileSync, spawnSync } from "node:child_process";
import { mkdtempSync, rmSync } from "node:fs";
import { tmpdir } from "node:os";
import { dirname, join, resolve } from "node:path";
import test from "node:test";
import { fileURLToPath } from "node:url";
import {
  AsyncRateLimiter,
  createCollectContext,
  findSecretLeaks,
  paginateCursor,
  redactSecrets,
  retryAsync,
  runComplianceContractTest,
  runPlatformContractTest,
  validatePluginDirectory,
} from "../dist/index.js";
import { referenceCompliancePlugin } from "../../../examples/reference-compliance/dist/plugin.js";
import { referencePlatformPlugin } from "../../../examples/reference-platform/dist/plugin.js";

const SDK_ROOT = resolve(dirname(fileURLToPath(import.meta.url)), "../../..");

test("redactSecrets scrubs sensitive keys and known values", () => {
  const payload = {
    user: "alice",
    api_token: "super-secret-value-1234",
    nested: {
      note: "key was AKIAIOSFODNN7EXAMPLE and mysecret9999",
      password: "hunter2-password",
    },
    items: [{ authorization: "Bearer abcdefghijklmnopqrstuvwx" }],
  };
  const clean = redactSecrets(payload, ["mysecret9999"]);
  assert.equal(clean.api_token, "[REDACTED]");
  assert.equal(clean.nested.password, "[REDACTED]");
  assert.ok(!clean.nested.note.includes("AKIAIOSFODNN7EXAMPLE"));
  assert.ok(!clean.nested.note.includes("mysecret9999"));
  assert.equal(clean.items[0].authorization, "[REDACTED]");
  assert.deepEqual(findSecretLeaks(clean, ["mysecret9999"]), []);
  assert.equal(findSecretLeaks({ client_secret: "exposed-val", ok: "hello" }).length, 1);
});

test("retryAsync and paginateCursor handle retries and loop detection", async () => {
  let attempts = 0;
  const delays: number[] = [];
  const res = await retryAsync(
    async () => {
      attempts += 1;
      if (attempts < 3) throw new Error("transient");
      return "ok";
    },
    {
      maxAttempts: 3,
      baseDelayMs: 10,
      jitterRatio: 0,
      sleepFn: async (ms) => {
        delays.push(ms);
      },
    },
  );
  assert.equal(res, "ok");
  assert.equal(attempts, 3);
  assert.deepEqual(delays, [10, 20]);

  const limiter = new AsyncRateLimiter(500, 2);
  const pages: Record<string, [number[], string | null]> = {
    start: [[1, 2], "p2"],
    p2: [[3], null],
  };
  const items = await paginateCursor(
    async (cursor) => pages[cursor ?? "start"],
    { rateLimiter: limiter },
  );
  assert.deepEqual(items, [1, 2, 3]);

  await assert.rejects(
    () => paginateCursor(async () => [[1], "same"]),
    /loop/i,
  );
});

test("reference platform & compliance plugins validate and pass contract tests", async () => {
  const platDir = join(SDK_ROOT, "examples", "reference-platform");
  const compDir = join(SDK_ROOT, "examples", "reference-compliance");

  const platDirRep = validatePluginDirectory(platDir);
  assert.ok(platDirRep.valid, platDirRep.errors.join("; "));
  const compDirRep = validatePluginDirectory(compDir);
  assert.ok(compDirRep.valid, compDirRep.errors.join("; "));
  assert.equal(compDirRep.metadata.control_count, 4);

  const ctx = createCollectContext({
    instance_id: "inst-1",
    org_id: "org-1",
    entity_id: "ent-1",
    config: { org_slug: "acme-test", api_mode: "mixed" },
    secrets: { api_token: "tok_super_secret_123456" },
  });
  const platReport = await runPlatformContractTest(referencePlatformPlugin, ctx);
  assert.ok(platReport.valid, platReport.errors.join("; "));
  assert.equal(platReport.metadata.health_ok, true);
  assert.equal(platReport.metadata.record_count, 5);

  const compReport = runComplianceContractTest(referenceCompliancePlugin);
  assert.ok(compReport.valid, compReport.errors.join("; "));
  assert.equal(compReport.metadata.control_count, 4);
});

test("subprocess stdio protocol works end-to-end with reference plugins", () => {
  const platJs = join(SDK_ROOT, "examples", "reference-platform", "dist", "plugin.js");
  const req = JSON.stringify({
    protocol_version: "1.0.0",
    method: "collect",
    context: {
      instance_id: "inst-1",
      org_id: "org-1",
      entity_id: "ent-1",
      config: { org_slug: "proto-co", api_mode: "compliant" },
      secrets: { api_token: "tok_secret_proto" },
    },
  });
  const proc = spawnSync("node", [platJs], { input: req, encoding: "utf8" });
  assert.equal(proc.status, 0, proc.stderr);
  const parsed = JSON.parse(proc.stdout.trim()) as { ok: boolean; result: { records: unknown[] } };
  assert.equal(parsed.ok, true);
  assert.equal(parsed.result.records.length, 5);
});

test("sampati-sdk CLI init and validate work for platform and compliance", () => {
  const cliJs = join(SDK_ROOT, "packages", "js-sdk", "dist", "cli.js");
  const tmp = mkdtempSync(join(tmpdir(), "sampati-sdk-cli-"));
  try {
    execFileSync("node", [cliJs, "init", "platform", "Sample Tool", "--out", tmp]);
    execFileSync("node", [cliJs, "validate", join(tmp, "sampati-plugin-sample-tool")]);
    execFileSync("node", [cliJs, "init", "compliance", "Sample Law", "--out", tmp]);
    execFileSync("node", [cliJs, "validate", join(tmp, "sampati-plugin-sample-law")]);
  } finally {
    rmSync(tmp, { recursive: true, force: true });
  }
});
