#!/usr/bin/env node
// Version source of truth: packages/js-sdk/package.json "version".
// Every other copy must match it exactly. Scaffold templates derive the
// dependency from the SDK_VERSION constant, which this script pins to the
// source of truth, so a scaffold can never emit a stale hard-coded range.
import { readFileSync } from "node:fs";
import { dirname, join, resolve } from "node:path";
import { fileURLToPath } from "node:url";

const root = resolve(dirname(fileURLToPath(import.meta.url)), "..");
const read = (rel) => readFileSync(join(root, rel), "utf8");
const readJson = (rel) => JSON.parse(read(rel));

const source = readJson("packages/js-sdk/package.json").version;
const failures = [];
const check = (label, actual) => {
  if (actual !== source) {
    failures.push(label + ": " + String(actual) + " !== " + source);
  }
};

check("package.json version", readJson("package.json").version);
const lock = readJson("package-lock.json");
check("package-lock.json version", lock.version);
check("package-lock.json packages[\"\"] version", lock.packages[""].version);
check(
  "package-lock.json packages[\"packages/js-sdk\"] version",
  lock.packages["packages/js-sdk"]?.version,
);

const cargo = read("Cargo.toml");
check(
  "Cargo.toml workspace version",
  cargo.match(/\[workspace\.package\][\s\S]*?version\s*=\s*"([^"]+)"/)?.[1],
);
check(
  "packages/js-sdk/src/types.ts SDK_VERSION",
  read("packages/js-sdk/src/types.ts").match(/SDK_VERSION = "([^"]+)"/)?.[1],
);
check(
  "crates/sampati-sdk/src/constants.rs SDK_VERSION",
  read("crates/sampati-sdk/src/constants.rs").match(
    /SDK_VERSION: &str = "([^"]+)"/,
  )?.[1],
);

const cli = read("packages/js-sdk/src/cli.ts");
if (!cli.includes("\"@sampati/sdk\": SDK_VERSION")) {
  failures.push("scaffold dependency must derive from SDK_VERSION");
}
if (cli.includes("\"@sampati/sdk\": \"^")) {
  failures.push("scaffold dependency must be an exact pin during 0.x beta, not a caret range");
}

if (failures.length > 0) {
  console.error("Version drift against source of truth " + source + ":");
  for (const failure of failures) console.error("  - " + failure);
  process.exit(1);
}
console.log("check-versions: all version copies match " + source);
