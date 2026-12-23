import type { CanonicalFindingInput } from "../schemas";
import type { RunStatus } from "../enums";

export interface AdapterOptions {
  sourceRef?: string;
  partial?: boolean;
  toolVersion?: string;
}

export interface AdapterResult {
  tool: string;
  toolVersion?: string;
  sourceRef?: string;
  runStatus: RunStatus;
  findings: CanonicalFindingInput[];
  notDetectedFingerprints: string[];
  metadata?: Record<string, unknown>;
}

export interface ToolAdapter {
  id: string;
  parse(data: unknown, options?: AdapterOptions): AdapterResult;
}

export type DetectedShape = "six-phase" | "unit-review" | "sarif" | "artex" | "aikido" | "trivy" | "canonical" | "unknown";
