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

/** Maximum protocol request size, matching the playground stdin cap. */
export const MAX_PROTOCOL_REQUEST_BYTES = 1024 * 1024;

function readAllStdin(): Promise<string> {
  return new Promise((resolve, reject) => {
    const chunks: Buffer[] = [];
    let total = 0;
    process.stdin.on("data", (chunk: Buffer) => {
      total += chunk.length;
      if (total > MAX_PROTOCOL_REQUEST_BYTES) {
        reject(
          new Error(
            `Protocol request exceeds ${MAX_PROTOCOL_REQUEST_BYTES} bytes; refusing to parse`,
          ),
        );
        process.stdin.destroy();
        return;
      }
      chunks.push(chunk);
    });
    process.stdin.on("end", () => resolve(Buffer.concat(chunks).toString("utf8")));
    process.stdin.on("error", reject);
  });
}

/**
 * Parse one protocol request. Malformed, truncated, wrong-type and
 * oversized inputs throw a clear error; callers turn it into an
 * `{ ok: false, error }` response.
 */
export function parseProtocolRequest(input: string): ProtocolRequest {
  if (Buffer.byteLength(input, "utf8") > MAX_PROTOCOL_REQUEST_BYTES) {
    throw new Error(
      `Protocol request exceeds ${MAX_PROTOCOL_REQUEST_BYTES} bytes; refusing to parse`,
    );
  }
  let parsed: unknown;
  try {
    parsed = JSON.parse(input.trim());
  } catch (err) {
    throw new Error(
      `Invalid protocol request JSON: ${err instanceof Error ? err.message : String(err)}`,
      { cause: err },
    );
  }
  if (!parsed || typeof parsed !== "object" || Array.isArray(parsed)) {
    throw new Error("Invalid protocol request JSON: expected an object");
  }
  const req = parsed as ProtocolRequest;
  if (req.protocol_version !== PROTOCOL_VERSION) {
    throw new Error(
      `Unsupported protocol_version '${String(req.protocol_version)}', expected '${PROTOCOL_VERSION}'`,
    );
  }
  if (
    !["manifest", "health_check", "collect", "evaluate_check"].includes(req.method)
  ) {
    throw new Error(`Unsupported method '${String(req.method)}'`);
  }
  return req;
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
    const req = parseProtocolRequest(await readAllStdin());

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
    const req = parseProtocolRequest(await readAllStdin());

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
