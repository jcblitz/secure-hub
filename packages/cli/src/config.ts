import { chmod, mkdir, readFile, writeFile } from "node:fs/promises";
import os from "node:os";
import path from "node:path";

export interface CliConfig {
  url: string;
  token: string;
}

export function configPath(): string {
  return process.env.SECURE_HUB_CONFIG ?? path.join(os.homedir(), ".config", "secure-hub", "config.json");
}

export async function loadConfig(): Promise<Partial<CliConfig>> {
  try {
    const raw = await readFile(configPath(), "utf8");
    const parsed = JSON.parse(raw);
    return parsed && typeof parsed === "object" ? parsed : {};
  } catch {
    return {};
  }
}

export async function saveConfig(config: CliConfig): Promise<string> {
  const file = configPath();
  await mkdir(path.dirname(file), { recursive: true });
  await writeFile(file, `${JSON.stringify(config, null, 2)}\n`, { mode: 0o600 });
  await chmod(file, 0o600);
  return file;
}

export async function resolveConfig(options: { url?: string; token?: string } = {}): Promise<CliConfig> {
  const stored = await loadConfig();
  return {
    url: options.url ?? process.env.SECURE_HUB_URL ?? stored.url ?? "",
    token: options.token ?? process.env.SECURE_HUB_TOKEN ?? stored.token ?? "",
  };
}
