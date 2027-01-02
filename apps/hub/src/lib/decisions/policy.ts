import { eq } from "drizzle-orm";
import {
  DEFAULT_DECISION_POLICY,
  DecisionPolicySchema,
  type DecisionPolicy,
} from "@secure-hub/contracts";
import { getDb } from "@/db/client";
import { appSettings } from "@/db/schema";

const POLICY_KEY = "decision_policy";

export async function getActivePolicy(): Promise<DecisionPolicy> {
  const db = getDb();
  const rows = await db.select().from(appSettings).where(eq(appSettings.key, POLICY_KEY)).limit(1);
  const stored = rows[0]?.value;
  if (!stored) return DEFAULT_DECISION_POLICY;
  const parsed = DecisionPolicySchema.safeParse(stored);
  if (!parsed.success) return DEFAULT_DECISION_POLICY;
  return parsed.data as DecisionPolicy;
}

export async function savePolicy(input: unknown): Promise<DecisionPolicy> {
  const db = getDb();
  const parsed = DecisionPolicySchema.safeParse(input);
  if (!parsed.success) {
    const error = new Error("Invalid decision policy");
    (error as Error & { issues?: unknown }).issues = parsed.error.issues;
    throw error;
  }
  const current = await getActivePolicy();
  const next: DecisionPolicy = {
    ...(parsed.data as DecisionPolicy),
    id: "default",
    version: current.version + 1,
  };
  await db
    .insert(appSettings)
    .values({ key: POLICY_KEY, value: next, updatedAt: new Date() })
    .onConflictDoUpdate({
      target: appSettings.key,
      set: { value: next, updatedAt: new Date() },
    });
  return next;
}

export async function getDefaultPolicy(): Promise<DecisionPolicy> {
  return DEFAULT_DECISION_POLICY;
}
