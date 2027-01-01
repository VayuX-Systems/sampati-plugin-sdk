import assert from "node:assert/strict";
import { readFileSync } from "node:fs";
import { dirname, join, resolve } from "node:path";
import test from "node:test";
import { fileURLToPath } from "node:url";
import {
  classifyHost,
  parseProtocolRequest,
  validateAllowedHostEntry,
  validateManifestObject,
  validateMarketplaceListing,
  validatePublicHttpsUrl,
  validatePublicHttpsUrlResolved,
} from "../dist/index.js";

const SDK_ROOT = resolve(dirname(fileURLToPath(import.meta.url)), "../../..");
const fixture = JSON.parse(
  readFileSync(join(SDK_ROOT, "tests/fixtures/parity-cases.json"), "utf8"),
) as {
  maintainers: string[];
  host_cases: Array<{ id: string; host: string; category: string }>;
  url_cases: Array<{ id: string; url: string; valid: boolean }>;
  base_manifest: Record<string, unknown>;
  manifest_cases: Array<{
    id: string;
    patch: Record<string, unknown>;
    valid: boolean;
    error_contains: string | null;
  }>;
  base_listing: Record<string, unknown> & {
    author: Record<string, unknown>;
    versions: Array<Record<string, unknown>>;
  };
  listing_cases: Array<{
    id: string;
    patch: Record<string, unknown> & {
      author?: Record<string, unknown>;
      version?: Record<string, unknown>;
      maintainers?: string[];
    };
    valid: boolean;
    error_contains: string | null;
  }>;
  allowed_host_cases: Array<{ id: string; entry: string; valid: boolean }>;
  protocol_cases: Array<{ id: string; input: string; valid: boolean }>;
};

test("shared-fixtures-js: host classification table", () => {
  for (const entry of fixture.host_cases) {
    assert.equal(classifyHost(entry.host), entry.category, entry.id + " " + entry.host);
  }
});

test("shared-fixtures-js: public HTTPS URL table", () => {
  for (const entry of fixture.url_cases) {
    const problem = validatePublicHttpsUrl(entry.url, "archive_url");
    assert.equal(problem === null, entry.valid, entry.id + " " + entry.url + " -> " + problem);
  }
});

test("url-dns-to-private-rejected: stubbed resolver returning a private address", async () => {
  const problem = await validatePublicHttpsUrlResolved(
    "https://api.github.com/plugin.tgz",
    async () => ["10.0.0.5"],
    "archive_url",
  );
  assert.match(problem ?? "", /resolves to a private address/);
  const ok = await validatePublicHttpsUrlResolved(
    "https://api.github.com/plugin.tgz",
    async () => ["140.82.121.6"],
    "archive_url",
  );
  assert.equal(ok, null);
  const empty = await validatePublicHttpsUrlResolved(
    "https://api.github.com/plugin.tgz",
    async () => [],
    "archive_url",
  );
  assert.match(empty ?? "", /no addresses/);
});

test("shared-fixtures-js: manifest cases", () => {
  for (const entry of fixture.manifest_cases) {
    const manifest = { ...fixture.base_manifest, ...entry.patch };
    const report = validateManifestObject(manifest);
    assert.equal(
      report.valid,
      entry.valid,
      entry.id + " errors: " + report.errors.join("; "),
    );
    if (!entry.valid && entry.error_contains) {
      assert.ok(
        report.errors.join("; ").toLowerCase().includes(entry.error_contains),
        entry.id + " expected error containing " + entry.error_contains + ", got: " + report.errors.join("; "),
      );
    }
  }
});

test("shared-fixtures-js: listing and verified-reviewer cases", () => {
  const past = new Date(Date.now() - 24 * 60 * 60 * 1000).toISOString();
  const future = new Date(Date.now() + 24 * 60 * 60 * 1000).toISOString();
  for (const entry of fixture.listing_cases) {
    const { author, version, maintainers, ...rest } = entry.patch;
    const listing = JSON.parse(JSON.stringify(fixture.base_listing)) as typeof fixture.base_listing;
    Object.assign(listing, rest);
    if (author) Object.assign(listing.author, author);
    if (version) {
      const merged = { ...listing.versions[0], ...version } as Record<string, unknown>;
      const verification = merged.verification as Record<string, unknown> | undefined;
      if (verification?.reviewed_at === "PAST") verification.reviewed_at = past;
      if (verification?.reviewed_at === "FUTURE") verification.reviewed_at = future;
      listing.versions = [merged];
    }
    const report = validateMarketplaceListing(listing, {
      maintainers: maintainers ?? fixture.maintainers,
    });
    assert.equal(
      report.valid,
      entry.valid,
      entry.id + " errors: " + report.errors.join("; "),
    );
    if (!entry.valid && entry.error_contains) {
      assert.ok(
        report.errors.join("; ").toLowerCase().includes(entry.error_contains),
        entry.id + " expected error containing " + entry.error_contains + ", got: " + report.errors.join("; "),
      );
    }
  }
});

test("shared-fixtures-js: allowed_hosts entries", () => {
  for (const entry of fixture.allowed_host_cases) {
    const problem = validateAllowedHostEntry(entry.entry);
    assert.equal(problem === null, entry.valid, entry.id + " " + entry.entry + " -> " + problem);
  }
});

test("protocol-malformed-input-returns-err: shared protocol table plus oversized", () => {
  for (const entry of fixture.protocol_cases) {
    if (entry.valid) {
      assert.doesNotThrow(() => parseProtocolRequest(entry.input), entry.id);
    } else {
      assert.throws(() => parseProtocolRequest(entry.input), Error, entry.id);
    }
  }
  const oversized = "x".repeat(1024 * 1024 + 1);
  assert.throws(() => parseProtocolRequest(oversized), /exceeds/);
});

test("parity-matrix-complete: every row filled, fixture ids exist", () => {
  const matrix = readFileSync(join(SDK_ROOT, "docs/parity.md"), "utf8").split("## Named-test")[0];
  const knownIds = new Set<string>();
  for (const key of [
    "host_cases",
    "url_cases",
    "manifest_cases",
    "listing_cases",
    "allowed_host_cases",
    "protocol_cases",
  ] as const) {
    for (const entry of fixture[key]) knownIds.add(entry.id);
  }
  const rows = matrix
    .split("\n")
    .filter((line) => line.startsWith("| ") && !line.includes("---") && !line.includes("| Check |"));
  assert.ok(rows.length >= 20, "parity matrix should cover the validation surface");
  for (const row of rows) {
    const cells = row.split("|").slice(1, -1).map((cell) => cell.trim());
    assert.equal(cells.length, 5, "matrix row must have 5 cells: " + row);
    const [, js, rust, fixtureCell] = cells;
    assert.ok(js.length > 0 && rust.length > 0, "empty status cell: " + row);
    if (fixtureCell !== "none") {
      for (const id of fixtureCell.split(",").map((value) => value.trim())) {
        assert.ok(knownIds.has(id), "matrix fixture id not in shared fixture: " + id);
      }
    }
  }
});
