import { readFileSync } from "node:fs";
import { dirname, join } from "node:path";
import { fileURLToPath } from "node:url";
import yaml from "js-yaml";
import {
  loadControlsYaml,
  serveCompliancePlugin,
  type CompliancePlugin,
  type PluginManifest,
} from "@sampati/sdk";
import { checkAuditRetention } from "./checks.js";

const ROOT = join(dirname(fileURLToPath(import.meta.url)), "..");

export const referenceCompliancePlugin: CompliancePlugin = {
  manifest(): PluginManifest {
    return yaml.load(readFileSync(join(ROOT, "manifest.yaml"), "utf8")) as PluginManifest;
  },
  controls() {
    return loadControlsYaml(join(ROOT, "controls", "baseline.yaml"));
  },
  checkFunctions() {
    return {
      check_audit_retention: checkAuditRetention,
    };
  },
};

if (process.argv[1] && fileURLToPath(import.meta.url) === process.argv[1]) {
  await serveCompliancePlugin(referenceCompliancePlugin);
}
