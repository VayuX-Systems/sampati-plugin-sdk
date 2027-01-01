import assert from "node:assert/strict";
import { spawnSync } from "node:child_process";
import { existsSync, mkdtempSync, readdirSync, readFileSync, rmSync } from "node:fs";
import { tmpdir } from "node:os";
import { dirname, join, resolve } from "node:path";
import test from "node:test";
import { fileURLToPath } from "node:url";
import { auditPluginDirectory, validatePluginDirectory } from "../dist/index.js";

const SDK_ROOT = resolve(dirname(fileURLToPath(import.meta.url)), "../../..");
const CLI_JS = join(SDK_ROOT, "packages", "js-sdk", "dist", "cli.js");

function runCli(args: string[]) {
  return spawnSync("node", [CLI_JS, ...args], { cwd: SDK_ROOT, encoding: "utf8" });
}

test("ts-platform-example-validates: validator and audit pass on the TypeScript example", () => {
  const dir = join(SDK_ROOT, "examples", "example-typescript-platform-plugin");
  const report = validatePluginDirectory(dir, {
    knownCommonControlIds: ["IAM-07"],
  });
  assert.equal(report.valid, true, report.errors.join("; "));
  const audit = auditPluginDirectory(dir);
  assert.equal(audit.passed, true, JSON.stringify(audit.findings));
});

test("all-examples-validate: every example directory validates and audits clean", () => {
  const examples = readdirSync(join(SDK_ROOT, "examples"), { withFileTypes: true })
    .filter((entry) => entry.isDirectory())
    .map((entry) => entry.name)
    .sort();
  assert.deepEqual(examples, [
    "example-compliance-plugin",
    "example-country-pack",
    "example-typescript-platform-plugin",
  ]);
  for (const name of examples) {
    const dir = join(SDK_ROOT, "examples", name);
    const report = validatePluginDirectory(dir);
    assert.equal(report.valid, true, name + ": " + report.errors.join("; "));
    const audit = auditPluginDirectory(dir);
    assert.equal(audit.passed, true, name + ": " + JSON.stringify(audit.findings));
  }
  const readme = readFileSync(join(SDK_ROOT, "README.md"), "utf8");
  for (const name of examples) {
    assert.ok(readme.includes("examples/" + name + "/"), "README index must list " + name);
  }
});

test("scaffold-emits-readme-and-tests: every template, starter tests pass as generated", () => {
  const tmp = mkdtempSync(join(tmpdir(), "sampati-scaffold-"));
  try {
    for (const kind of ["platform", "compliance", "country"]) {
      const out = join(tmp, kind);
      const res = runCli(["init", kind, "Smoke " + kind, "--out", out]);
      assert.equal(res.status, 0, kind + ": " + res.stderr);
      const generated = readdirSync(out);
      assert.equal(generated.length, 1, kind);
      const dir = join(out, generated[0]);
      assert.ok(existsSync(join(dir, "README.md")), kind + " README");
      assert.ok(existsSync(join(dir, "tests", "scaffold.test.mjs")), kind + " starter test");
      const readme = readFileSync(join(dir, "README.md"), "utf8");
      assert.match(readme, /allowed_hosts/);
      assert.match(readme, /validate/);
      const testRun = spawnSync("node", ["--test", "tests/scaffold.test.mjs"], {
        cwd: dir,
        encoding: "utf8",
      });
      assert.equal(testRun.status, 0, kind + " starter test: " + testRun.stdout + testRun.stderr);
      const report = validatePluginDirectory(dir);
      assert.equal(report.valid, true, kind + ": " + report.errors.join("; "));
      const audit = auditPluginDirectory(dir);
      assert.equal(audit.passed, true, kind + ": " + JSON.stringify(audit.findings));
    }
  } finally {
    rmSync(tmp, { recursive: true, force: true });
  }
});

test("scaffold-rejects-python: clear error, creates nothing, choices match policy", () => {
  const tmp = mkdtempSync(join(tmpdir(), "sampati-python-"));
  try {
    const out = join(tmp, "out");
    const res = runCli(["init", "python", "Nope", "--out", out]);
    assert.notEqual(res.status, 0);
    assert.match(res.stderr + res.stdout, /Python is not supported/);
    assert.equal(existsSync(out), false, "python scaffold must create nothing");
  } finally {
    rmSync(tmp, { recursive: true, force: true });
  }
  const help = runCli(["init", "--help"]);
  assert.match(help.stdout, /platform\|compliance\|country/);
  assert.ok(!help.stdout.includes("compliance|python"));
  assert.equal(
    existsSync(join(SDK_ROOT, "examples", "example-python-platform-plugin")),
    false,
  );
});

test("funding-file-matches-reality: no funding file while no sponsors profile is active", () => {
  assert.equal(existsSync(join(SDK_ROOT, ".github", "FUNDING.yml")), false);
});
