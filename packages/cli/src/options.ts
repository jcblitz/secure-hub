import type { Command } from "commander";

export function addConnectionOptions(command: Command): Command {
  return command
    .option("--url <url>", "secure-hub base URL (default: SECURE_HUB_URL or saved config)")
    .option("--token <token>", "secure-hub API token (default: SECURE_HUB_TOKEN or saved config)");
}

export interface ConnectionOptions {
  url?: string;
  token?: string;
}
