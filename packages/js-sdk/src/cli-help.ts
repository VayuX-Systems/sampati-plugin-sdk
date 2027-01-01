import { SDK_VERSION } from "./types.js";

export interface CliFlagSpec {
  flag: string;
  takesValue: boolean;
  description: string;
  defaultValue?: string;
}

export interface CliCommandSpec {
  name: string;
  summary: string;
  usage: string;
  positionals: string[];
  flags: CliFlagSpec[];
  exitCodes: string;
  example: string;
}

export const MARKETPLACE_SUBCOMMANDS: CliCommandSpec[] = [
  {
    name: "init",
    summary: "Scaffold a new marketplace listing.json entry.",
    usage: "sampati-sdk marketplace init <plugin-id> <platform|compliance> [--out marketplace]",
    positionals: [
      "plugin-id: lowercase plugin identifier",
      "kind: platform or compliance",
    ],
    flags: [
      { flag: "--out", takesValue: true, description: "Marketplace root directory", defaultValue: "marketplace" },
    ],
    exitCodes: "0 on success, 1 on invalid args or existing listing",
    example: "sampati-sdk marketplace init custom.demo platform --out ./marketplace",
  },
  {
    name: "submit",
    summary: "Audit, package, and record a commit-pinned release listing.",
    usage:
      "sampati-sdk marketplace submit <plugin-dir> --repo <https://...> [--archive-url <https://...>] [--commit <40-hex>] [--archive <path.tgz>] [--out marketplace]",
    positionals: ["plugin-dir: path to the plugin directory"],
    flags: [
      { flag: "--repo", takesValue: true, description: "Public HTTPS repository URL" },
      { flag: "--archive-url", takesValue: true, description: "Public HTTPS .tgz/.tar.gz release URL" },
      { flag: "--commit", takesValue: true, description: "40-character lowercase Git commit SHA" },
      { flag: "--archive", takesValue: true, description: "Prebuilt .tgz archive path" },
      { flag: "--out", takesValue: true, description: "Marketplace root directory", defaultValue: "marketplace" },
    ],
    exitCodes: "0 on success, 1 on audit failure, unsafe archive/url, or invalid args",
    example: "sampati-sdk marketplace submit ./my-plugin --repo https://github.com/ORG/REPO --commit <40-hex>",
  },
  {
    name: "audit",
    summary: "Run static safety and manifest checks on a plugin directory.",
    usage: "sampati-sdk marketplace audit <plugin-dir>",
    positionals: ["plugin-dir: path to the plugin directory"],
    flags: [],
    exitCodes: "0 when audit passes, 1 on high-severity findings or invalid args",
    example: "sampati-sdk marketplace audit ./my-plugins/sampati-plugin-my-platform",
  },
  {
    name: "validate",
    summary: "Validate marketplace listings and optional registry parity.",
    usage: "sampati-sdk marketplace validate [marketplace-dir] [--strict]",
    positionals: ["marketplace-dir: path to marketplace root (default marketplace)"],
    flags: [
      { flag: "--strict", takesValue: false, description: "Enforce registry.json parity with listings" },
    ],
    exitCodes: "0 when valid, 1 on invalid listings/registry or invalid args",
    example: "sampati-sdk marketplace validate marketplace --strict",
  },
  {
    name: "build",
    summary: "Rebuild marketplace/registry.json from plugins/*/listing.json.",
    usage: "sampati-sdk marketplace build [marketplace-dir]",
    positionals: ["marketplace-dir: path to marketplace root (default marketplace)"],
    flags: [],
    exitCodes: "0 on success, 1 on invalid listings or invalid args",
    example: "sampati-sdk marketplace build marketplace",
  },
];

export const CLI_COMMANDS: CliCommandSpec[] = [
  {
    name: "init",
    summary: "Scaffold a new plugin or country compliance pack.",
    usage: "sampati-sdk init <platform|compliance|country> <name> [--out dir]",
    positionals: [
      "kind: platform (TypeScript), compliance (YAML pack), or country (YAML country pack); Python is not supported",
      "name: display name used to derive plugin id and folder",
    ],
    flags: [
      { flag: "--out", takesValue: true, description: "Output directory", defaultValue: "." },
    ],
    exitCodes: "0 on success, 1 on invalid args or existing target directory",
    example: 'sampati-sdk init platform "My Platform" --out ./my-plugins',
  },
  {
    name: "validate",
    summary: "Validate manifest.yaml and controls/*.yaml against frozen v1 schemas.",
    usage: "sampati-sdk validate <plugin-dir>",
    positionals: ["plugin-dir: path to the plugin directory"],
    flags: [],
    exitCodes: "0 when valid, 1 on schema/file errors or invalid args",
    example: "sampati-sdk validate ./my-plugins/sampati-plugin-my-platform",
  },
  {
    name: "check",
    summary: "Check plugin compatibility against target Sampati CE / SDK versions.",
    usage: "sampati-sdk check <plugin-dir> [--ce-version <version>] [--sdk-version <version>]",
    positionals: ["plugin-dir: path to the plugin directory"],
    flags: [
      {
        flag: "--ce-version",
        takesValue: true,
        description: "Target Sampati CE version (SDK 0.1.x supports CE >=0.1.0 <0.2.0)",
        defaultValue: SDK_VERSION,
      },
      {
        flag: "--sdk-version",
        takesValue: true,
        description: "Supported SDK version override",
        defaultValue: SDK_VERSION,
      },
    ],
    exitCodes: "0 when compatible, 1 when incompatible or invalid args",
    example: `sampati-sdk check ./my-plugins/sampati-plugin-my-platform --ce-version ${SDK_VERSION}`,
  },
  {
    name: "run",
    summary: "Run a built plugin once in a scrubbed local playground with schema/leak checks.",
    usage:
      "sampati-sdk run <plugin-dir> [--method manifest|health_check|collect] [--config file.json] [--secrets-file file.json] [--trust-local-code]",
    positionals: ["plugin-dir: path to the built plugin directory"],
    flags: [
      {
        flag: "--method",
        takesValue: true,
        description: "Protocol method: manifest, health_check, or collect",
        defaultValue: "collect",
      },
      { flag: "--config", takesValue: true, description: "JSON file with plugin config" },
      {
        flag: "--secrets-file",
        takesValue: true,
        description: "JSON file mapping secret keys to string values",
      },
      {
        flag: "--trust-local-code",
        takesValue: false,
        description: "Confirm trust for local plugin execution (required in non-interactive runs)",
      },
    ],
    exitCodes: "0 when run passes, 1 on plugin/schema/leak failure, missing trust flag, or invalid args",
    example: "sampati-sdk run ./my-plugins/sampati-plugin-my-platform --method manifest --trust-local-code",
  },
  {
    name: "dev",
    summary: "Watch a built plugin directory and reload/validate on changes.",
    usage:
      "sampati-sdk dev <plugin-dir> [--method manifest|health_check|collect] [--config file.json] [--secrets-file file.json] [--once]",
    positionals: ["plugin-dir: path to the built plugin directory"],
    flags: [
      {
        flag: "--method",
        takesValue: true,
        description: "Protocol method: manifest, health_check, or collect",
        defaultValue: "manifest",
      },
      { flag: "--config", takesValue: true, description: "JSON file with plugin config" },
      {
        flag: "--secrets-file",
        takesValue: true,
        description: "JSON file mapping secret keys to string values",
      },
      { flag: "--once", takesValue: false, description: "Run one dev check cycle and exit" },
    ],
    exitCodes: "0 when valid/pass, 1 on validation/run failure or invalid args",
    example: "sampati-sdk dev ./my-plugins/sampati-plugin-my-platform --method manifest --once",
  },
  {
    name: "mock-evidence",
    summary: "Generate deterministic schema-valid evidence fixtures for testing.",
    usage:
      "sampati-sdk mock-evidence [evidence-type] [--count N] [--status complete|partial|error] [--out file.json]",
    positionals: ["evidence-type: evidence type name (default identity_config)"],
    flags: [
      { flag: "--count", takesValue: true, description: "Number of records", defaultValue: "1" },
      {
        flag: "--status",
        takesValue: true,
        description: "Collection status: complete, partial, or error",
        defaultValue: "complete",
      },
      { flag: "--out", takesValue: true, description: "Output JSON file path" },
    ],
    exitCodes: "0 on success, 1 on invalid args",
    example: "sampati-sdk mock-evidence identity_config --count 2",
  },
  {
    name: "migrate",
    summary: "Analyze required changes and warnings for target schema version.",
    usage: "sampati-sdk migrate <plugin-dir> [--to 1.0.0]",
    positionals: ["plugin-dir: path to the plugin directory"],
    flags: [
      {
        flag: "--to",
        takesValue: true,
        description: "Target schema version",
        defaultValue: "1.0.0",
      },
    ],
    exitCodes: "0 when no required changes, 1 when changes are required or invalid args",
    example: "sampati-sdk migrate ./my-plugins/sampati-plugin-my-platform --to 1.0.0",
  },
  {
    name: "updates",
    summary: "Check installed plugins for verified updates, security fixes, and permission diffs.",
    usage: "sampati-sdk updates [registry.json] --installed id@ver,...",
    positionals: ["registry.json: marketplace registry path (default marketplace/registry.json)"],
    flags: [
      {
        flag: "--installed",
        takesValue: true,
        description: "Comma-separated id@version pairs",
        defaultValue: "",
      },
    ],
    exitCodes: "0 on success, 1 on missing file or invalid args",
    example: "sampati-sdk updates marketplace/registry.json --installed custom.demo@0.1.0",
  },
  {
    name: "sign",
    summary: "Sign a plugin archive bound to plugin_id, version, and artifact SHA-256.",
    usage:
      "sampati-sdk sign <archive.tgz> --plugin-id <id> --version <x.y.z> --publisher <id> --private-key-file <pem> --public-key-file <pem> [--out signature.json]\n  sampati-sdk sign --generate-keypair [--out-prefix sampati-signing-key]",
    positionals: ["archive.tgz: plugin archive path (omitted when using --generate-keypair)"],
    flags: [
      { flag: "--generate-keypair", takesValue: false, description: "Generate an Ed25519 signing keypair" },
      { flag: "--out-prefix", takesValue: true, description: "Output filename prefix for --generate-keypair", defaultValue: "sampati-signing-key" },
      { flag: "--plugin-id", takesValue: true, description: "Plugin identifier bound into signature" },
      { flag: "--version", takesValue: true, description: "Plugin SemVer version bound into signature" },
      { flag: "--publisher", takesValue: true, description: "Publisher identifier", defaultValue: "publisher" },
      { flag: "--private-key-file", takesValue: true, description: "PEM private key path (or SAMPATI_SIGNING_KEY_FILE env)" },
      { flag: "--public-key-file", takesValue: true, description: "PEM public key path" },
      { flag: "--out", takesValue: true, description: "Optional output path for signature JSON" },
    ],
    exitCodes: "0 on success, 1 on missing args, unreadable key/archive, or signing error",
    example: "sampati-sdk sign --generate-keypair --out-prefix ./tmp-key",
  },
  {
    name: "verify",
    summary: "Verify a plugin signature against exact plugin_id, version, and archive.",
    usage:
      "sampati-sdk verify <archive.tgz> --signature <signature.json> --public-key-file <pem> --plugin-id <id> --version <x.y.z> [--revocations <file.json>]",
    positionals: ["archive.tgz: plugin archive path"],
    flags: [
      { flag: "--signature", takesValue: true, description: "Signature JSON file path" },
      { flag: "--public-key-file", takesValue: true, description: "Trusted PEM public key path" },
      { flag: "--plugin-id", takesValue: true, description: "Expected plugin identifier" },
      { flag: "--version", takesValue: true, description: "Expected plugin SemVer version" },
      { flag: "--revocations", takesValue: true, description: "Optional revocation list JSON path" },
    ],
    exitCodes: "0 when signature verifies, 1 on invalid/revoked signature or invalid args",
    example:
      "sampati-sdk verify plugin.tgz --signature signature.json --public-key-file tmp-key.public.pem --plugin-id custom.my_platform --version 0.1.0",
  },
  {
    name: "marketplace",
    summary: "Scaffold, audit, submit, validate, and index marketplace listings.",
    usage: "sampati-sdk marketplace <init|submit|audit|validate|build> [options]",
    positionals: [
      "subcommand: init, submit, audit, validate, or build (run 'sampati-sdk marketplace <subcommand> --help')",
    ],
    flags: [],
    exitCodes: "0 on success, 1 on audit/validation failure or invalid args",
    example: "sampati-sdk marketplace validate marketplace --strict",
  },
];

export const CLI_COMMAND_NAMES = CLI_COMMANDS.map((c) => c.name);
export const MARKETPLACE_SUBCOMMAND_NAMES = MARKETPLACE_SUBCOMMANDS.map((c) => c.name);

export function findCommandSpec(name: string): CliCommandSpec | undefined {
  return CLI_COMMANDS.find((c) => c.name === name);
}

export function findMarketplaceSubcommandSpec(name: string): CliCommandSpec | undefined {
  return MARKETPLACE_SUBCOMMANDS.find((c) => c.name === name);
}

export function formatTopLevelHelp(): string {
  const lines = [
    `sampati-sdk v${SDK_VERSION} - CLI for Sampati platform & compliance plugins`,
    "",
    "Usage:",
    "  sampati-sdk <command> [options]",
    "  sampati-sdk help <command>",
    "",
    "Commands:",
  ];
  for (const cmd of CLI_COMMANDS) {
    lines.push(`  ${cmd.name.padEnd(15)} ${cmd.summary}`);
  }
  lines.push(
    "",
    "Options:",
    "  -h, --help      Show help for the CLI or a specific command",
    "  -v, --version   Show SDK version",
  );
  return lines.join("\n");
}

export function formatCommandHelp(spec: CliCommandSpec, labelPrefix = "sampati-sdk"): string {
  const lines = [
    `${labelPrefix} ${spec.name} - ${spec.summary}`,
    "",
    "Usage:",
    `  ${spec.usage}`,
  ];
  if (spec.positionals.length > 0) {
    lines.push("", "Arguments:");
    for (const p of spec.positionals) {
      lines.push(`  ${p}`);
    }
  }
  if (spec.flags.length > 0) {
    lines.push("", "Flags:");
    for (const f of spec.flags) {
      const def = f.defaultValue !== undefined ? ` (default: ${JSON.stringify(f.defaultValue)})` : "";
      lines.push(`  ${f.flag.padEnd(19)} ${f.description}${def}`);
    }
  }
  if (spec.name === "marketplace" && labelPrefix === "sampati-sdk") {
    lines.push("", "Subcommands:");
    for (const sub of MARKETPLACE_SUBCOMMANDS) {
      lines.push(`  ${sub.name.padEnd(12)} ${sub.summary}`);
    }
  }
  lines.push(
    `  ${"-h, --help".padEnd(19)} Show this help message`,
    "",
    `Exit codes: ${spec.exitCodes}`,
    "",
    "Example:",
    `  ${spec.example}`,
  );
  return lines.join("\n");
}

export function validateCommandFlags(spec: CliCommandSpec, args: string[]): void {
  const byFlag = new Map(spec.flags.map((f) => [f.flag, f]));
  for (let i = 0; i < args.length; i += 1) {
    const token = args[i];
    if (token === "--help" || token === "-h") continue;
    if (!token.startsWith("-")) continue;
    const eq = token.indexOf("=");
    const flag = eq >= 0 ? token.slice(0, eq) : token;
    const def = byFlag.get(flag);
    if (!def) {
      const allowed = spec.flags.map((f) => f.flag).concat("--help");
      throw new Error(
        `Unknown flag '${flag}' for '${spec.name}'. Valid flags: ${allowed.join(", ")}`,
      );
    }
    if (def.takesValue) {
      if (eq >= 0) {
        if (!token.slice(eq + 1)) {
          throw new Error(`Missing value for flag '${flag}' in '${spec.name}'`);
        }
      } else {
        const next = args[i + 1];
        if (!next || next.startsWith("-")) {
          throw new Error(`Missing value for flag '${flag}' in '${spec.name}'`);
        }
        i += 1;
      }
    } else if (eq >= 0) {
      throw new Error(`Flag '${flag}' does not accept a value in '${spec.name}'`);
    }
  }
}

export function getFlagValue(args: string[], flag: string): string | undefined {
  for (let i = 0; i < args.length; i += 1) {
    const token = args[i];
    if (token === flag) {
      const next = args[i + 1];
      return next && !next.startsWith("--") ? next : undefined;
    }
    if (token.startsWith(`${flag}=`)) {
      const val = token.slice(flag.length + 1);
      return val || undefined;
    }
  }
  return undefined;
}
