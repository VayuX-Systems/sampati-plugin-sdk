import assert from "node:assert/strict";
import { spawnSync } from "node:child_process";
import { cpSync, mkdirSync, mkdtempSync, readFileSync, rmSync } from "node:fs";
import { tmpdir } from "node:os";
import { dirname, join, resolve } from "node:path";
import test from "node:test";
import { fileURLToPath } from "node:url";
import {
  CLI_COMMANDS,
  CLI_COMMAND_NAMES,
  MARKETPLACE_SUBCOMMANDS,
} from "../dist/cli-help.js";

const SDK_ROOT = resolve(dirname(fileURLToPath(import.meta.url)), "../../..");
const CLI_JS = join(SDK_ROOT, "packages", "js-sdk", "dist", "cli.js");
const TSC_JS = join(SDK_ROOT, "node_modules", "typescript", "bin", "tsc");

function runCli(args: string[], cwd = SDK_ROOT) {
  return spawnSync("node", [CLI_JS, ...args], { cwd, encoding: "utf8" });
}

function installLocalSdkIntoPlugin(pluginDir: string): void {
  const sdkDest = join(pluginDir, "node_modules", "@sampati", "sdk");
  mkdirSync(sdkDest, { recursive: true });
  cpSync(join(SDK_ROOT, "packages", "js-sdk", "package.json"), join(sdkDest, "package.json"));
  cpSync(join(SDK_ROOT, "packages", "js-sdk", "dist"), join(sdkDest, "dist"), { recursive: true });
  cpSync(join(SDK_ROOT, "packages", "js-sdk", "schemas"), join(sdkDest, "schemas"), {
    recursive: true,
  });
  for (const dep of [
    "ajv",
    "argparse",
    "fast-deep-equal",
    "fast-uri",
    "js-yaml",
    "json-schema-traverse",
    "require-from-string",
  ]) {
    cpSync(join(SDK_ROOT, "node_modules", dep), join(pluginDir, "node_modules", dep), {
      recursive: true,
      dereference: true,
    });
  }
  for (const tdep of ["@types/node", "@types/js-yaml"]) {
    const src = join(SDK_ROOT, "node_modules", tdep);
    const dest = join(pluginDir, "node_modules", tdep);
    mkdirSync(dirname(dest), { recursive: true });
    cpSync(src, dest, { recursive: true, dereference: true });
  }
}

test("cli-help-lists-all-commands", () => {
  const res = runCli(["--help"]);
  assert.equal(res.status, 0, res.stderr);
  assert.equal(res.stderr, "");
  for (const name of CLI_COMMAND_NAMES) {
    assert.ok(res.stdout.includes(name), `missing command '${name}' in --help`);
  }
});

test("cli-per-command-help", () => {
  for (const spec of CLI_COMMANDS) {
    for (const args of [[spec.name, "--help"], ["help", spec.name]]) {
      const res = runCli(args);
      assert.equal(res.status, 0, `${args.join(" ")}: ${res.stderr}`);
      assert.equal(res.stderr, "");
      assert.ok(res.stdout.includes("Usage:"), `${spec.name} missing Usage`);
      assert.ok(res.stdout.includes("Exit codes:"), `${spec.name} missing Exit codes`);
      assert.ok(res.stdout.includes("Example:"), `${spec.name} missing Example`);
      for (const f of spec.flags) {
        assert.ok(res.stdout.includes(f.flag), `${spec.name} missing flag ${f.flag}`);
      }
    }
  }
  for (const sub of MARKETPLACE_SUBCOMMANDS) {
    for (const args of [["marketplace", sub.name, "--help"], ["help", "marketplace", sub.name]]) {
      const res = runCli(args);
      assert.equal(res.status, 0, `${args.join(" ")}: ${res.stderr}`);
      assert.equal(res.stderr, "");
      assert.ok(res.stdout.includes(`sampati-sdk marketplace ${sub.name}`), sub.name);
      for (const p of sub.positionals) {
        assert.ok(res.stdout.includes(p), `${sub.name} missing positional '${p}'`);
      }
      for (const f of sub.flags) {
        assert.ok(res.stdout.includes(f.flag), `${sub.name} missing flag ${f.flag}`);
      }
    }
  }
});

test("cli-unknown-command-errors", () => {
  const res = runCli(["bogus-cmd"]);
  assert.equal(res.status, 1);
  assert.ok(res.stderr.includes("bogus-cmd"));
  for (const name of CLI_COMMAND_NAMES) {
    assert.ok(res.stderr.includes(name), `missing valid command '${name}' in error`);
  }

  const helpRes = runCli(["help", "bogus-cmd"]);
  assert.equal(helpRes.status, 1);
  assert.ok(helpRes.stderr.includes("bogus-cmd"));

  const badSub = runCli(["marketplace", "bogus"]);
  assert.equal(badSub.status, 1);
  assert.ok(badSub.stderr.includes("bogus"));

  const badHelpSub = runCli(["help", "marketplace", "bogus"]);
  assert.equal(badHelpSub.status, 1);
  assert.ok(badHelpSub.stderr.includes("bogus"));
});

test("cli-unknown-flag-errors", () => {
  const res = runCli(["check", ".", "--bogus-flag"]);
  assert.equal(res.status, 1);
  assert.ok(res.stderr.includes("--bogus-flag"));

  const missingVal = runCli(["check", ".", "--ce-version"]);
  assert.equal(missingVal.status, 1);
  assert.ok(missingVal.stderr.includes("--ce-version"));

  const badSubFlag = runCli(["marketplace", "validate", "--repo", "https://github.com/org/repo"]);
  assert.equal(badSubFlag.status, 1);
  assert.ok(badSubFlag.stderr.includes("--repo"));

  for (const args of [
    ["marketplace", "validate", "--strict=oops"],
    ["dev", ".", "--once=true"],
    ["run", ".", "--trust-local-code=yes"],
    ["sign", "--generate-keypair=1"],
  ]) {
    const boolVal = runCli(args);
    assert.equal(boolVal.status, 1, args.join(" "));
    assert.ok(boolVal.stderr.includes(args[args.length - 1].split("=")[0]), args.join(" "));
  }
});

test("readme-cli-list-matches-cli", () => {
  const readme = readFileSync(join(SDK_ROOT, "README.md"), "utf8");
  const match = /### CLI Commands[\s\S]*?(?=\n### )/.exec(readme);
  assert.ok(match, "missing ### CLI Commands section in README.md");
  const readmeCommands = [...match[0].matchAll(/^\|\s*`([^`]+)`\s*\|/gm)].map((m) => m[1]);
  assert.deepEqual([...new Set(readmeCommands)].sort(), [...CLI_COMMAND_NAMES].sort());
});

test("readme-examples-run", () => {
  const tmp = mkdtempSync(join(tmpdir(), "sampati-sdk-readme-"));
  try {
    const pluginDir = join(tmp, "my-plugins", "sampati-plugin-my-platform");
    assert.equal(runCli(["init", "platform", "My Platform", "--out", "./my-plugins"], tmp).status, 0);
    assert.equal(runCli(["validate", pluginDir], tmp).status, 0);
    assert.equal(runCli(["check", pluginDir, "--ce-version", "0.1.1-beta"], tmp).status, 0);
    assert.equal(runCli(["mock-evidence", "identity_config", "--count", "2"], tmp).status, 0);
    assert.equal(runCli(["migrate", pluginDir, "--to", "1.0.0"], tmp).status, 0);
    assert.equal(
      runCli(
        ["updates", join(SDK_ROOT, "marketplace", "registry.json"), "--installed", "custom.demo@0.1.0"],
        tmp,
      ).status,
      0,
    );
    assert.equal(
      runCli(["marketplace", "validate", join(SDK_ROOT, "marketplace"), "--strict"], tmp).status,
      0,
    );

    const keyPrefix = join(tmp, "tmp-key");
    const genRes = runCli(["sign", "--generate-keypair", "--out-prefix", keyPrefix], tmp);
    assert.equal(genRes.status, 0, genRes.stderr);

    const sampleArchive = join(tmp, "plugin.tgz");
    const sigFile = join(tmp, "signature.json");
    const tarRes = spawnSync(
      "tar",
      ["-czf", sampleArchive, "-C", join(tmp, "my-plugins"), "sampati-plugin-my-platform"],
      { cwd: tmp, encoding: "utf8" },
    );
    assert.equal(tarRes.status, 0, tarRes.stderr);
    const signRes = runCli(
      [
        "sign",
        sampleArchive,
        "--plugin-id",
        "custom.my_platform",
        "--version",
        "0.1.0",
        "--publisher",
        "tester",
        "--private-key-file",
        `${keyPrefix}.private.pem`,
        "--public-key-file",
        `${keyPrefix}.public.pem`,
        "--out",
        sigFile,
      ],
      tmp,
    );
    assert.equal(signRes.status, 0, signRes.stderr);
    const verifyRes = runCli(
      [
        "verify",
        sampleArchive,
        "--signature",
        sigFile,
        "--public-key-file",
        `${keyPrefix}.public.pem`,
        "--plugin-id",
        "custom.my_platform",
        "--version",
        "0.1.0",
      ],
      tmp,
    );
    assert.equal(verifyRes.status, 0, verifyRes.stderr);

    installLocalSdkIntoPlugin(pluginDir);
    const tscRes = spawnSync("node", [TSC_JS, "-p", "tsconfig.json"], {
      cwd: pluginDir,
      encoding: "utf8",
    });
    assert.equal(tscRes.status, 0, tscRes.stderr + tscRes.stdout);

    const noTrustRes = runCli(["run", pluginDir, "--method", "manifest"], tmp);
    assert.equal(noTrustRes.status, 1);
    assert.ok(noTrustRes.stderr.includes("--trust-local-code"));

    const runRes = runCli(["run", pluginDir, "--method", "manifest", "--trust-local-code"], tmp);
    assert.equal(runRes.status, 0, runRes.stderr + runRes.stdout);
    const devRes = runCli(["dev", pluginDir, "--method", "manifest", "--once"], tmp);
    assert.equal(devRes.status, 0, devRes.stderr + devRes.stdout);
  } finally {
    rmSync(tmp, { recursive: true, force: true });
  }
});
