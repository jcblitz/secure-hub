import { redirect } from "next/navigation";
import { ShieldCheck } from "lucide-react";
import { getSession } from "@/lib/auth/session";
import { LoginForm } from "./login-form";

export const metadata = { title: "Sign in" };

export default async function LoginPage() {
  const session = await getSession();
  if (session) redirect("/findings");

  return (
    <div className="grid min-h-screen bg-canvas lg:grid-cols-[1.1fr_1fr]">
      <div className="relative hidden overflow-hidden bg-[#160f2b] p-12 text-white lg:flex lg:flex-col lg:justify-between">
        <div className="absolute -right-24 top-1/3 h-96 w-96 rounded-full bg-accent/30 blur-3xl" />
        <div className="absolute -left-20 bottom-0 h-80 w-80 rounded-full bg-[#db2777]/20 blur-3xl" />
        <div className="relative flex items-center gap-2.5">
          <div className="flex h-9 w-9 items-center justify-center rounded-xl bg-white/10 ring-1 ring-white/15">
            <ShieldCheck size={20} />
          </div>
          <div>
            <div className="text-sm font-semibold tracking-tight">Secure Hub</div>
            <div className="text-[11px] text-white/60">Findings & remediation</div>
          </div>
        </div>
        <div className="relative max-w-lg">
          <h1 className="text-4xl font-semibold leading-tight tracking-tight">
            Decide what to fix first. Prove that it worked.
          </h1>
          <p className="mt-4 text-sm leading-6 text-white/70">
            Turn findings from every scanner into one prioritized queue, with explainable
            decisions, concrete remediation plans, and coverage-aware verification for people and
            coding agents.
          </p>
          <div className="mt-8 grid grid-cols-2 gap-3 text-xs text-white/70">
            <div className="rounded-xl border border-white/10 bg-white/[0.04] p-3">
              <div className="font-semibold text-white">Priority queue</div>
              Lanes, scores, owners, and rationale from a versioned policy.
            </div>
            <div className="rounded-xl border border-white/10 bg-white/[0.04] p-3">
              <div className="font-semibold text-white">Cross-tool consolidation</div>
              Deduplicate work while keeping every tool finding and raw occurrence.
            </div>
            <div className="rounded-xl border border-white/10 bg-white/[0.04] p-3">
              <div className="font-semibold text-white">Remediation plans</div>
              Concrete upgrades, patches, validation, and rollback for people and agents.
            </div>
            <div className="rounded-xl border border-white/10 bg-white/[0.04] p-3">
              <div className="font-semibold text-white">Coverage-aware verification</div>
              Close work only when a covered run proves the fix.
            </div>
          </div>
        </div>
        <p className="relative text-[11px] text-white/40">
          Self-hosted · Postgres · Next.js
        </p>
      </div>

      <div className="flex items-center justify-center px-4 py-12">
        <div className="w-full max-w-sm">
          <div className="mb-8 flex items-center gap-2.5 lg:hidden">
            <div className="flex h-8 w-8 items-center justify-center rounded-lg bg-accent text-white">
              <ShieldCheck size={17} />
            </div>
            <span className="text-sm font-semibold">Secure Hub</span>
          </div>
          <h2 className="text-xl font-semibold tracking-tight text-ink">Sign in</h2>
          <p className="mt-1 text-sm text-muted">Use the operator account configured for this hub.</p>
          <LoginForm />
        </div>
      </div>
    </div>
  );
}
