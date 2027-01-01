import { readFileSync } from "node:fs";
import { dirname, join } from "node:path";
import { fileURLToPath } from "node:url";
import yaml from "js-yaml";
import {
  NetworkSandbox,
  buildEvidenceRecord,
  servePlatformPlugin,
  type CollectContext,
  type PlatformPlugin,
  type PluginManifest,
} from "@sampati/sdk";

const ROOT = join(dirname(fileURLToPath(import.meta.url)), "..");

// The only outbound host this plugin may contact. It is declared in
// manifest.yaml allowed_hosts, and every request goes through the SDK
// sandbox, which enforces https and re-validates redirect hops.
const sandbox = new NetworkSandbox(["api.github.com"]);

export const plugin: PlatformPlugin = {
  manifest(): PluginManifest {
    return yaml.load(readFileSync(join(ROOT, "manifest.yaml"), "utf8")) as PluginManifest;
  },

  async healthCheck(ctx: CollectContext) {
    return {
      ok: Boolean(ctx.secrets.api_token),
      message: ctx.secrets.api_token
        ? "Example TypeScript plugin ready"
        : "Missing read-only api_token secret",
    };
  },

  async collect(ctx: CollectContext) {
    // Read-only evidence collection through SDK APIs only: no raw network
    // calls, no credential handling beyond the injected secret, and the
    // payload is sanitised before it leaves the plugin.
    let mfaEnabled = ctx.config.mfa_enabled === true;
    const endpoint = ctx.config.endpoint_url;
    if (typeof endpoint === "string" && endpoint.length > 0) {
      const response = await sandbox.wrapFetch()(endpoint, {
        headers: { authorization: `Bearer ${ctx.secrets.api_token ?? ""}` },
      });
      if (!response.ok) {
        throw new Error(`Identity endpoint returned HTTP ${response.status}`);
      }
      const body = (await response.json()) as { mfa_enabled?: unknown };
      mfaEnabled = body.mfa_enabled === true;
    }
    const clean = ctx.sanitize({ mfa_enabled: mfaEnabled });
    return {
      status: "complete" as const,
      records: [
        buildEvidenceRecord({
          evidence_type: "example.identity_mfa",
          resource_id: "default",
          resource_name: "Example identity settings",
          source_plugin_id: "example.typescript_demo",
          collection_status: "complete",
          raw: clean,
          normalized: clean,
        }),
      ],
    };
  },
};

if (process.argv[1] && fileURLToPath(import.meta.url) === process.argv[1]) {
  await servePlatformPlugin(plugin);
}
