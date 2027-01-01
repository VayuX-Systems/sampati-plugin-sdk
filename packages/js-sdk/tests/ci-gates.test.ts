import assert from "node:assert/strict";
import { execFileSync } from "node:child_process";
import { existsSync, mkdtempSync, readdirSync, readFileSync, rmSync } from "node:fs";
import { tmpdir } from "node:os";
import { dirname, join, resolve } from "node:path";
import test from "node:test";
import { fileURLToPath } from "node:url";
import { SDK_VERSION } from "../dist/index.js";

const SDK_ROOT = resolve(dirname(fileURLToPath(import.meta.url)), "../../..");
const read = (rel: string): string => readFileSync(join(SDK_ROOT, rel), "utf8");

test("workflows-actions-sha-pinned: every uses line is a full commit SHA with a version comment", () => {
  const dir = join(SDK_ROOT, ".github", "workflows");
  const files = readdirSync(dir).filter((name) => name.endsWith(".yml"));
  assert.ok(files.length >= 5, "expected the workflow files to exist");
  for (const file of files) {
    const text = readFileSync(join(dir, file), "utf8");
    for (const match of text.matchAll(/uses:\s*(\S+)(?:\s+#\s*(\S+))?/g)) {
      const [, ref, comment] = match;
      if (ref.startsWith("./")) continue;
      assert.match(
        ref,
        /^[^@]+@[0-9a-f]{40}$/,
        file + ": " + ref + " is not pinned to a full commit SHA",
      );
      assert.ok(comment, file + ": " + ref + " needs a version comment");
    }
    assert.ok(!text.includes("continue-on-error"), file + " must not mask failures");
  }
});

test("trivy-gate-fails-on-critical: the vulnerability scan can fail CI", () => {
  const ci = read(".github/workflows/ci.yml");
  assert.match(ci, /severity:\s*CRITICAL,HIGH/);
  assert.match(ci, /exit-code:\s*"1"/);
  assert.ok(!ci.includes("exit-code: \"0\""), "Trivy must not be toothless");
});

test("marketplace-verify-runs-on-listing-pr: listing, schema and validator paths trigger it", () => {
  const workflow = read(".github/workflows/marketplace-verify.yml");
  assert.match(workflow, /pull_request:/);
  for (const path of ["marketplace/**", "schemas/**", "packages/js-sdk/src/**"]) {
    assert.ok(workflow.includes(path), "marketplace-verify must watch " + path);
  }
});

test("cargo-lock-committed-and-current: lockfile exists, is not gitignored, CI uses --locked", () => {
  assert.ok(existsSync(join(SDK_ROOT, "Cargo.lock")), "Cargo.lock must be committed");
  const gitignore = read(".gitignore");
  assert.ok(
    !gitignore.split("\n").some((line) => line.trim() === "Cargo.lock"),
    "Cargo.lock must not be gitignored",
  );
  const ci = read(".github/workflows/ci.yml");
  assert.match(ci, /cargo clippy --locked/);
  assert.match(ci, /cargo test --locked/);
});

test("lockfile-version-matches-package and scaffold-version-matches-package", () => {
  const pkg = JSON.parse(read("packages/js-sdk/package.json")) as { version: string };
  assert.equal(pkg.version, SDK_VERSION);
  const lock = JSON.parse(read("package-lock.json")) as {
    version: string;
    packages: Record<string, { version?: string }>;
  };
  assert.equal(lock.version, pkg.version);
  assert.equal(lock.packages[""].version, pkg.version);
  assert.equal(lock.packages["packages/js-sdk"].version, pkg.version);

  const tmp = mkdtempSync(join(tmpdir(), "sampati-scaffold-version-"));
  try {
    execFileSync("node", [
      join(SDK_ROOT, "packages/js-sdk/dist/cli.js"),
      "init",
      "platform",
      "Version Check",
      "--out",
      tmp,
    ]);
    const scaffoldPkg = JSON.parse(
      readFileSync(join(tmp, "sampati-plugin-version-check", "package.json"), "utf8"),
    ) as { dependencies: Record<string, string> };
    assert.equal(
      scaffoldPkg.dependencies["@sampati/sdk"],
      SDK_VERSION,
      "scaffold must pin the exact current SDK version during 0.x beta",
    );
  } finally {
    rmSync(tmp, { recursive: true, force: true });
  }
});

test("release-workflow-dry-run: publishing needs an explicit non-dry-run dispatch", () => {
  const release = read(".github/workflows/release.yml");
  assert.match(release, /dry_run:/);
  assert.match(release, /default:\s*true/);
  assert.match(release, /npm publish --dry-run --access public --tag beta/);
  assert.match(release, /cargo publish --dry-run --locked/);
  assert.match(release, /npm publish --provenance --access public --tag beta/);
  assert.match(
    release,
    /if: github\.event_name == 'workflow_dispatch' && inputs\.dry_run == false/,
  );
});
