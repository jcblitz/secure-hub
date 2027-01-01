import { createHash } from "node:crypto";

export const IDENTITY_VERSION = 1;

export function sha256Hex(value: string): string {
  return createHash("sha256").update(value, "utf8").digest("hex");
}

export function normalizeText(value: string | null | undefined): string {
  return (value ?? "")
    .normalize("NFKC")
    .toLowerCase()
    .replace(/\s+/g, " ")
    .trim();
}

export function normalizePath(value: string): string {
  return value
    .replace(/\\/g, "/")
    .replace(/^\.\//, "")
    .replace(/\/+/g, "/")
    .replace(/\/$/, "")
    .toLowerCase();
}

/** Strips query, fragment and credentials so volatile tokens do not change identity. */
export function normalizeUrlKey(value: string): string {
  const raw = value.trim();
  if (!raw) return "";
  try {
    const url = new URL(raw);
    const path = url.pathname.replace(/\/+$/, "") || "/";
    return `${url.protocol}//${url.host.toLowerCase()}${path.toLowerCase()}`;
  } catch {
    return normalizeText(raw);
  }
}

export interface LocationLike {
  kind?: string;
  file?: string;
  line?: number;
  url?: string;
  asset?: string;
}

export function computeLocationKey(location: LocationLike | null | undefined): string {
  if (!location) return "";
  if (location.file) return `file:${normalizePath(location.file)}`;
  if (location.url) return `url:${normalizeUrlKey(location.url)}`;
  if (location.asset) return `asset:${normalizeText(location.asset)}`;
  return "";
}

export interface IdentityInput {
  tool: string;
  sourceFingerprint?: string | null;
  location?: LocationLike | null;
  category?: string | null;
  title: string;
}

/**
 * Stable identity for a finding within (target, campaign, tool).
 * A tool-supplied fingerprint is trusted; otherwise the fallback intentionally
 * excludes line numbers and timestamps so code drift does not fork a finding.
 */
export function computeIdentityHash(input: IdentityInput): string {
  const tool = normalizeText(input.tool);
  const fingerprint = input.sourceFingerprint?.trim();
  const basis = fingerprint
    ? `fingerprint\0${normalizeText(fingerprint)}`
    : `fallback\0${computeLocationKey(input.location)}\0${normalizeText(input.category)}\0${normalizeText(input.title)}`;
  return sha256Hex(`${tool}\0${basis}`);
}

/** A short, human-readable key for display and duplicate reasons. */
export function shortHash(value: string, length = 12): string {
  return value.slice(0, length);
}
