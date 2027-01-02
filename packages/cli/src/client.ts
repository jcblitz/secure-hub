import { AuthError, CliError, ConnectionError, UsageError } from "./errors";
import { resolveConfig } from "./config";

export interface RequestOptions {
  method?: string;
  body?: unknown;
  rawResponse?: boolean;
}

export class HubClient {
  constructor(
    private readonly baseUrl: string,
    private readonly token: string,
  ) {}

  private url(path: string): string {
    return `${this.baseUrl.replace(/\/$/, "")}${path.startsWith("/") ? path : `/${path}`}`;
  }

  get baseUrlValue(): string {
    return this.baseUrl.replace(/\/$/, "");
  }

  async request<T = unknown>(path: string, options: RequestOptions = {}): Promise<T> {
    const headers: Record<string, string> = {
      authorization: `Bearer ${this.token}`,
      accept: "application/json",
    };
    let body: string | undefined;
    if (options.body !== undefined) {
      headers["content-type"] = "application/json";
      body = JSON.stringify(options.body);
    }
    let response: Response;
    try {
      response = await fetch(this.url(path), { method: options.method ?? "GET", headers, body });
    } catch (error) {
      throw new ConnectionError(
        `Could not reach secure-hub at ${this.baseUrl}: ${error instanceof Error ? error.message : "connection failed"}`,
      );
    }
    const text = await response.text();
    if (options.rawResponse) {
      if (!response.ok) throw this.errorFrom(response.status, text);
      return text as T;
    }
    let payload: unknown = null;
    try {
      payload = text ? JSON.parse(text) : null;
    } catch {
      payload = text;
    }
    if (!response.ok) {
      throw this.errorFrom(response.status, text, payload);
    }
    return payload as T;
  }

  get<T = unknown>(path: string) {
    return this.request<T>(path);
  }

  post<T = unknown>(path: string, body: unknown) {
    return this.request<T>(path, { method: "POST", body });
  }

  put<T = unknown>(path: string, body: unknown) {
    return this.request<T>(path, { method: "PUT", body });
  }

  patch<T = unknown>(path: string, body: unknown) {
    return this.request<T>(path, { method: "PATCH", body });
  }

  delete<T = unknown>(path: string) {
    return this.request<T>(path, { method: "DELETE" });
  }

  private errorFrom(status: number, text: string, payload?: unknown): CliError {
    let message = text || `HTTP ${status}`;
    let code: string | undefined;
    if (payload && typeof payload === "object") {
      const error = (payload as Record<string, unknown>).error;
      if (error && typeof error === "object") {
        const record = error as Record<string, unknown>;
        if (typeof record.message === "string") message = record.message;
        if (typeof record.code === "string") code = record.code;
      }
    }
    if (status === 401 || status === 403) return new AuthError(message);
    if (status >= 400 && status < 500) return new UsageError(message);
    return new CliError(`${message}${code ? ` (${code})` : ""}`, 1);
  }
}

export async function getClient(options: { url?: string; token?: string } = {}): Promise<HubClient> {
  const config = await resolveConfig(options);
  if (!config.url) {
    throw new UsageError(
      "No hub URL configured. Run `secure-hub login --url <url> --token <token>` or set SECURE_HUB_URL.",
    );
  }
  if (!config.token) {
    throw new UsageError("No API token configured. Run `secure-hub login --url <url> --token <token>` or set SECURE_HUB_TOKEN.");
  }
  return new HubClient(config.url, config.token);
}
