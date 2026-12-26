import { redactSecrets } from "./security.js";
import type {
  CheckContext,
  CollectContext,
  CompliancePlugin,
  PlatformPlugin,
} from "./types.js";
import { PROTOCOL_VERSION } from "./types.js";

interface ProtocolRequest {
  protocol_version: string;
  method: "manifest" | "health_check" | "collect" | "evaluate_check";
  context?: {
    instance_id: string;
    org_id: string;
    entity_id: string;
    config?: Record<string, unknown>;
    secrets?: Record<string, string>;
  } | null;
  check_request?: CheckContext | null;
}

function readAllStdin(): Promise<string> {
  return new Promise((resolve, reject) => {
    const chunks: Buffer[] = [];
    process.stdin.on("data", (chunk: Buffer) => chunks.push(chunk));
    process.stdin.on("end", () => resolve(Buffer.concat(chunks).toString("utf8")));
    process.stdin.on("error", reject);
  });
}

export function createCollectContext(raw: {
  instance_id: string;
  org_id: string;
  entity_id: string;
  config?: Record<string, unknown>;
  secrets?: Record<string, string>;
}): CollectContext {
  const secrets = raw.secrets ?? {};
  const secretValues = Object.values(secrets);
  return {
    instance_id: raw.instance_id,
    org_id: raw.org_id,
    entity_id: raw.entity_id,
    config: raw.config ?? {},
    secrets,
    sanitize<T>(payload: T): T {
      return redactSecrets(payload, secretValues);
    },
  };
}

export async function servePlatformPlugin(plugin: PlatformPlugin): Promise<void> {
  try {
    const input = (await readAllStdin()).trim();
    const req = JSON.parse(input) as ProtocolRequest;
    if (req.protocol_version !== PROTOCOL_VERSION) {
      throw new Error(`Unsupported protocol_version '${req.protocol_version}'`);
    }

    if (req.method === "manifest") {
      process.stdout.write(JSON.stringify({ ok: true, result: plugin.manifest() }) + "\n");
      return;
    }
    if (req.method === "health_check") {
      if (!req.context) throw new Error("Missing context for health_check");
      const result = await plugin.healthCheck(createCollectContext(req.context));
      process.stdout.write(JSON.stringify({ ok: true, result }) + "\n");
      return;
    }
    if (req.method === "collect") {
      if (!req.context) throw new Error("Missing context for collect");
      const result = await plugin.collect(createCollectContext(req.context));
      process.stdout.write(JSON.stringify({ ok: true, result }) + "\n");
      return;
    }
    throw new Error(`Unsupported method '${req.method}' for platform plugin`);
  } catch (err) {
    const msg = err instanceof Error ? err.message : String(err);
    process.stdout.write(JSON.stringify({ ok: false, error: msg }) + "\n");
  }
}

export async function serveCompliancePlugin(plugin: CompliancePlugin): Promise<void> {
  try {
    const input = (await readAllStdin()).trim();
    const req = JSON.parse(input) as ProtocolRequest;
    if (req.protocol_version !== PROTOCOL_VERSION) {
      throw new Error(`Unsupported protocol_version '${req.protocol_version}'`);
    }

    if (req.method === "manifest") {
      process.stdout.write(JSON.stringify({ ok: true, result: plugin.manifest() }) + "\n");
      return;
    }
    if (req.method === "evaluate_check") {
      if (!req.check_request) throw new Error("Missing check_request for evaluate_check");
      const fnName = req.check_request.control.rule.check_function ?? "";
      const fns = plugin.checkFunctions ? plugin.checkFunctions() : {};
      const fn = fns[fnName];
      if (!fn) {
        throw new Error(`Check function '${fnName}' is not registered`);
      }
      const result = await fn(req.check_request);
      process.stdout.write(JSON.stringify({ ok: true, result }) + "\n");
      return;
    }
    throw new Error(`Unsupported method '${req.method}' for compliance plugin`);
  } catch (err) {
    const msg = err instanceof Error ? err.message : String(err);
    process.stdout.write(JSON.stringify({ ok: false, error: msg }) + "\n");
  }
}
