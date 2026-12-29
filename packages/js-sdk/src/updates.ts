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

export interface ParsedSemver {
  major: number;
  minor: number;
  patch: number;
  prerelease: string[];
}

/** Full semver parse including prerelease; build metadata is ignored for precedence. */
export function parseSemver(v: string): ParsedSemver | null {
  const m = /^(\d+)\.(\d+)\.(\d+)(?:-([0-9A-Za-z.-]+))?(?:\+[0-9A-Za-z.-]+)?$/.exec(v.trim());
  if (!m) return null;
  return {
    major: Number(m[1]),
    minor: Number(m[2]),
    patch: Number(m[3]),
    prerelease: m[4] ? m[4].split(".") : [],
  };
}

/** Semver precedence: 0.1.1-beta < 0.1.1, beta.2 > beta.1, beta.10 > beta.2. */
export function compareSemver(a: string, b: string): number {
  const pa = parseSemver(a);
  const pb = parseSemver(b);
  if (!pa && !pb) return 0;
  if (!pa) return -1;
  if (!pb) return 1;
  if (pa.major !== pb.major) return pa.major - pb.major;
  if (pa.minor !== pb.minor) return pa.minor - pb.minor;
  if (pa.patch !== pb.patch) return pa.patch - pb.patch;
  if (pa.prerelease.length === 0 && pb.prerelease.length > 0) return 1;
  if (pa.prerelease.length > 0 && pb.prerelease.length === 0) return -1;
  const len = Math.max(pa.prerelease.length, pb.prerelease.length);
  for (let i = 0; i < len; i += 1) {
    const ai = pa.prerelease[i];
    const bi = pb.prerelease[i];
    if (ai === undefined) return -1;
    if (bi === undefined) return 1;
    const aNum = /^\d+$/.test(ai);
    const bNum = /^\d+$/.test(bi);
    if (aNum && bNum) {
      const diff = Number(ai) - Number(bi);
      if (diff !== 0) return diff;
    } else if (aNum !== bNum) {
      return aNum ? -1 : 1;
    } else if (ai !== bi) {
      return ai < bi ? -1 : 1;
    }
  }
  return 0;
}

export const UPDATE_TYPES = ["feature", "bug_fix", "security_fix", "maintenance"] as const;
export type UpdateType = (typeof UPDATE_TYPES)[number];

export function isSecurityFixVersion(entry: {
  update_type?: string;
  security_fix?: boolean;
  release_notes?: string;
}): boolean {
  if (entry.update_type !== undefined && !UPDATE_TYPES.includes(entry.update_type as UpdateType)) {
    throw new Error(
      `Unknown update_type '${entry.update_type}'; allowed: ${UPDATE_TYPES.join(", ")}`,
    );
  }
  const notesLower = (entry.release_notes ?? "").toLowerCase();
  return (
    entry.update_type === "security_fix" ||
    entry.security_fix === true ||
    notesLower.includes("security") ||
    notesLower.includes("cve-")
  );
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
    const isSecurityFix = isSecurityFixVersion(latest);

    let severity: PluginUpdateNotice["severity"] = "none";
    if (isRevoked) {
      severity = "revoked";
    } else if (isOutdated) {
      const pOld = parseSemver(item.version);
      const pNew = parseSemver(latest.version);
      if (isSecurityFix) severity = "security";
      else if ((pNew?.major ?? 0) > (pOld?.major ?? 0)) severity = "major";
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
