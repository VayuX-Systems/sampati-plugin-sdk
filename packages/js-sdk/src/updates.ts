import type { MarketplaceListing, MarketplaceRegistry, PermissionDecl } from "./types.js";

export interface InstalledPluginState {
  plugin_id: string;
  version: string;
  permissions?: PermissionDecl[];
}

export interface PluginUpdateNotice {
  plugin_id: string;
  installed_version: string;
  latest_version: string;
  severity: "none" | "minor" | "major" | "security" | "revoked";
  changelog: string;
  added_permissions: string[];
  removed_permissions: string[];
  requires_reconsent: boolean;
}

function parseSemver(v: string): [number, number, number] | null {
  const m = /^(\d+)\.(\d+)\.(\d+)/.exec(v.trim());
  return m ? [Number(m[1]), Number(m[2]), Number(m[3])] : null;
}

function compareSemver(a: string, b: string): number {
  const pa = parseSemver(a) ?? [0, 0, 0];
  const pb = parseSemver(b) ?? [0, 0, 0];
  for (let i = 0; i < 3; i += 1) {
    if (pa[i] !== pb[i]) return pa[i] - pb[i];
  }
  return 0;
}

export function diffPermissions(
  oldPerms: PermissionDecl[] = [],
  newPerms: PermissionDecl[] = [],
): { added: string[]; removed: string[] } {
  const key = (p: PermissionDecl) => `${p.scope}:${p.read_only === false ? "rw" : "ro"}`;
  const oldSet = new Set(oldPerms.map(key));
  const newSet = new Set(newPerms.map(key));
  const added = [...newSet].filter((s) => !oldSet.has(s)).sort();
  const removed = [...oldSet].filter((s) => !newSet.has(s)).sort();
  return { added, removed };
}

export function checkPluginUpdates(
  registry: MarketplaceRegistry,
  installed: InstalledPluginState[],
): PluginUpdateNotice[] {
  const byId = new Map<string, MarketplaceListing>();
  for (const p of registry.plugins) {
    byId.set(p.plugin_id, p);
  }

  const out: PluginUpdateNotice[] = [];
  for (const item of installed) {
    const listing = byId.get(item.plugin_id);
    if (!listing || listing.versions.length === 0) continue;

    const currentEntry = listing.versions.find((v) => v.version === item.version);
    const sorted = [...listing.versions].sort((a, b) => compareSemver(b.version, a.version));
    const latest = sorted.find((v) => v.verification.status === "verified");
    if (!latest) continue;

    const isRevoked = currentEntry?.verification.status === "revoked";
    const isOutdated = compareSemver(latest.version, item.version) > 0;
    const notesLower = (latest.release_notes ?? "").toLowerCase();
    const isSecurityFix =
      notesLower.includes("security") ||
      notesLower.includes("cve-") ||
      Boolean((latest as unknown as { security_fix?: boolean }).security_fix);

    let severity: PluginUpdateNotice["severity"] = "none";
    if (isRevoked) {
      severity = "revoked";
    } else if (isOutdated) {
      const pOld = parseSemver(item.version) ?? [0, 0, 0];
      const pNew = parseSemver(latest.version) ?? [0, 0, 0];
      if (isSecurityFix) severity = "security";
      else if (pNew[0] > pOld[0]) severity = "major";
      else severity = "minor";
    }

    const { added, removed } = diffPermissions(item.permissions ?? [], listing.permissions ?? []);
    out.push({
      plugin_id: item.plugin_id,
      installed_version: item.version,
      latest_version: latest.version,
      severity,
      changelog: latest.release_notes ?? "",
      added_permissions: added,
      removed_permissions: removed,
      requires_reconsent: added.length > 0,
    });
  }
  return out;
}
