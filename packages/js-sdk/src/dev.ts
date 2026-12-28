import { watch } from "node:fs";
import { resolve } from "node:path";
import { runPluginPlayground, type PlaygroundRunResult } from "./playground.js";
import { validatePluginDirectory } from "./validator.js";

export interface DevReloadEvent {
  timestamp: string;
  triggerFile: string | null;
  validationOk: boolean;
  validationErrors: string[];
  runResult: PlaygroundRunResult | null;
}

export function runDevOnce(options: {
  pluginDir: string;
  method?: "manifest" | "health_check" | "collect";
  config?: Record<string, unknown>;
  secrets?: Record<string, string>;
  triggerFile?: string | null;
}): DevReloadEvent {
  const dir = resolve(options.pluginDir);
  const val = validatePluginDirectory(dir);
  const runResult = val.valid
    ? runPluginPlayground({
        pluginDir: dir,
        method: options.method ?? "manifest",
        config: options.config,
        secrets: options.secrets,
      })
    : null;
  return {
    timestamp: new Date().toISOString(),
    triggerFile: options.triggerFile ?? null,
    validationOk: val.valid,
    validationErrors: val.errors,
    runResult,
  };
}

export function watchPluginDev(options: {
  pluginDir: string;
  method?: "manifest" | "health_check" | "collect";
  config?: Record<string, unknown>;
  secrets?: Record<string, string>;
  onEvent: (event: DevReloadEvent) => void;
  debounceMs?: number;
}): { close: () => void } {
  const dir = resolve(options.pluginDir);
  const debounceMs = options.debounceMs ?? 150;
  let timer: NodeJS.Timeout | null = null;

  options.onEvent(runDevOnce({ ...options, pluginDir: dir, triggerFile: null }));

  const watcher = watch(dir, { recursive: true }, (_eventType, filename) => {
    const file = filename ? String(filename) : "";
    if (file.includes("node_modules") || file.includes(".git")) return;
    if (timer) clearTimeout(timer);
    timer = setTimeout(() => {
      options.onEvent(runDevOnce({ ...options, pluginDir: dir, triggerFile: file || null }));
    }, debounceMs);
  });

  return {
    close: () => {
      if (timer) clearTimeout(timer);
      watcher.close();
    },
  };
}
