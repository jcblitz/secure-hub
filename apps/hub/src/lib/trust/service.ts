import type { TrustResolver } from "@/lib/decisions/factors";
import { memberTrustKey } from "@/lib/decisions/factors";
import { computeTrustStats } from "@/lib/feedback/service";

export async function getTrustResolver(): Promise<TrustResolver> {
  const stats = await computeTrustStats();
  return (member) => {
    const { tool, ruleKey } = memberTrustKey(member);
    const key = `${tool}\0${ruleKey}`;
    const entry = stats.get(key);
    if (!entry) {
      return {
        bucket: "unknown",
        known: false,
        source: "trust.no_sample",
        detail: `No feedback sample for ${tool}/${ruleKey}`,
      };
    }
    return {
      bucket: entry.bucket,
      known: entry.bucket !== "unknown",
      source: "trust.feedback_365d",
      detail: `${tool}/${ruleKey}: sample ${entry.sample}, FP ${entry.falsePositive}, positive ${entry.positive}, reopen ${entry.reopen}`,
    };
  };
}
