import Link from "next/link";
import {
  AlertTriangle,
  ArrowRight,
  BarChart3,
  Check,
  Clock,
  Crosshair,
  Layers,
  Link2,
  ListChecks,
  Search,
  Settings,
  ShieldCheck,
} from "lucide-react";
import { Badge, Card, SectionTitle, buttonClass } from "@/components/ui";
import { GettingStartedWorkflows } from "@/components/getting-started-workflows";

export const dynamic = "force-dynamic";
export const metadata = { title: "Getting started" };

const LOOP_STEPS = [
  {
    icon: Layers,
    title: "Collect",
    text: "Scanners, audits, and exports arrive in their own formats and become canonical findings.",
  },
  {
    icon: Link2,
    title: "Group",
    text: "The same real issue reported by different tools becomes one vulnerability with evidence attached.",
  },
  {
    icon: ListChecks,
    title: "Decide",
    text: "A versioned, explainable policy turns evidence and context into a lane, owner, due date, and next action.",
  },
  {
    icon: Crosshair,
    title: "Fix",
    text: "A remediation plan names the action, how to validate it, and how to roll back.",
  },
  {
    icon: ShieldCheck,
    title: "Prove",
    text: "A rerun that covers the subject, plus recorded verification, closes the loop and feeds metrics.",
  },
];

const LANES = [
  {
    id: "act_now",
    tone: "critical" as const,
    meaning: "Actively exploited (KEV) with exposure, or an exposed secret in production.",
    next: "Handle first. The default SLA is 24 hours.",
  },
  {
    id: "fix_now",
    tone: "high" as const,
    meaning: "High or critical risk in an exposed, reachable, important, or production context.",
    next: "Schedule immediate remediation. The default SLA is 14 days.",
  },
  {
    id: "verify",
    tone: "accent" as const,
    meaning: "A fix is claimed, or the latest scan no longer reports it.",
    next: "Prove it with a complete rerun that covers the finding subject.",
  },
  {
    id: "validate",
    tone: "medium" as const,
    meaning: "Low or unknown confidence, unscored severity, or a detector with a poor trust record.",
    next: "Confirm the finding is real before assigning remediation work.",
  },
  {
    id: "plan",
    tone: "neutral" as const,
    meaning: "A real issue that is not immediately urgent under the current policy.",
    next: "Plan the fix, assign an owner, and track the due date. Default SLA is 30 days.",
  },
  {
    id: "monitor",
    tone: "low" as const,
    meaning: "Low or informational risk with no immediate exposure or reachability signal.",
    next: "Watch for changes in exposure, criticality, or exploit intelligence.",
  },
  {
    id: "accept",
    tone: "neutral" as const,
    meaning: "Done, false positive, duplicate, ignored, or risk accepted until an expiry date with a reason.",
    next: "Hidden from the active queue by default. Risk acceptances reopen automatically when expired.",
  },
];

const GLOSSARY = [
  ["Finding", "One tool's report of an issue. It keeps its tool, fingerprint, raw output, and scan history."],
  ["Vulnerability", "The real issue you work on. One or more findings can point to it; merging and splitting are audited."],
  ["Weakness (CWE)", "A standard name for a class of flaw, such as CWE-89 for SQL injection."],
  ["Severity", "The source tool's rating of impact if exploited: critical, high, medium, low, info, or unscored."],
  ["Lane", "What to do now. A lane combines severity with exploitation, exposure, reachability, criticality, confidence, and fixability."],
  ["KEV", "CISA's Known Exploited Vulnerabilities catalog: a strong signal that a vulnerability is actively exploited."],
  ["EPSS", "Exploit Prediction Scoring System: an estimate of the likelihood a CVE will be exploited. Shown with its as-of date."],
  ["Exposure", "Who can reach the affected surface: internet, authenticated, internal, privileged, or unknown."],
  ["Reachability", "Whether the vulnerable code path or package can actually be reached in this target."],
  ["Coverage", "What a scan actually inspected. A clean scan only proves absence for subjects it covered."],
  ["Verification", "A separate check that the fix worked. Rerun verification requires a run that covers the finding subject."],
  ["Confidence", "How strongly the source evidence supports a finding; unknown confidence sends it to Validate."],
  ["False positive", "A reported finding that is not a real issue in this target."],
  ["Risk acceptance", "A conscious decision to defer an accepted risk. Requires a reason and expiry date and reopens when expired."],
  ["Target and campaign", "A target is the repo, app, host, or asset being assessed. Campaigns isolate branch-like work from main."],
];

export default function GettingStartedPage() {
  return (
    <div className="space-y-10">
      {/* Hero */}
      <section className="overflow-hidden rounded-2xl bg-[#160f2b] text-white">
        <div className="grid gap-8 p-6 sm:p-10 lg:grid-cols-[1.05fr_0.95fr] lg:items-center">
          <div>
            <div className="flex items-center gap-2.5">
              <div className="flex h-9 w-9 items-center justify-center rounded-xl bg-white/10 ring-1 ring-white/15">
                <ShieldCheck size={19} />
              </div>
              <span className="text-sm font-semibold tracking-tight">Secure Hub</span>
            </div>
            <h1 className="mt-6 max-w-xl text-3xl font-semibold leading-[1.08] tracking-tight sm:text-4xl">
              Stop drowning in findings. Start with the risks that matter.
            </h1>
            <p className="mt-4 max-w-xl text-sm leading-6 text-white/75">
              Security tools tell you what they found. Secure Hub turns that noisy, overlapping output into one
              prioritized list of real issues — with an explanation, a concrete fix, and a way to prove the fix
              actually holds.
            </p>
            <div className="mt-6 flex flex-wrap items-center gap-3">
              <Link
                href="/findings"
                className="inline-flex h-9 items-center gap-1.5 rounded-lg bg-white px-4 text-sm font-semibold text-[#160f2b] transition-colors hover:bg-white/90 focus:outline-none focus-visible:ring-2 focus-visible:ring-white/70"
              >
                Open priority queue <ArrowRight size={14} />
              </Link>
              <a
                href="#work-an-issue"
                className="inline-flex h-9 items-center gap-1.5 rounded-lg border border-white/20 px-4 text-sm font-medium text-white/90 transition-colors hover:bg-white/10 focus:outline-none focus-visible:ring-2 focus-visible:ring-white/70"
              >
                See how to work an issue
              </a>
            </div>
            <p className="mt-5 text-xs text-white/65">
              For security teams and coding agents. Every view in the app uses the same data and rules.
            </p>
          </div>

          <div className="rounded-xl border border-white/10 bg-white/[0.04] p-5">
            <div className="flex items-center justify-between gap-2">
              <span className="text-xs font-semibold text-white">The operating loop</span>
              <span className="text-[11px] font-medium text-white/60">Ingest → Prove</span>
            </div>
            <ol className="mt-4 space-y-4">
              {LOOP_STEPS.map((step, index) => {
                const Icon = step.icon;
                return (
                  <li key={step.title} className="flex gap-3">
                    <div className="flex h-7 w-7 shrink-0 items-center justify-center rounded-lg bg-white/10 text-[11px] font-semibold text-white/80">
                      {index + 1}
                    </div>
                    <div className="min-w-0">
                      <div className="flex items-center gap-1.5 text-xs font-semibold text-white">
                        <Icon size={13} className="text-white/70" /> {step.title}
                      </div>
                      <p className="mt-0.5 text-xs leading-5 text-white/65">{step.text}</p>
                    </div>
                  </li>
                );
              })}
            </ol>
          </div>
        </div>
      </section>

      {/* Problem */}
      <section aria-labelledby="problem-heading">
        <div className="max-w-3xl">
          <h2 id="problem-heading" className="text-2xl font-semibold tracking-tight text-ink">
            Why a spreadsheet of findings is not enough
          </h2>
          <p className="mt-2 text-sm leading-6 text-muted">
            A vulnerability scanner answers “what did this tool notice?” It does not answer the question you actually
            have on Monday morning: <span className="font-medium text-ink">what should we fix first, and how do we know
            the fix worked?</span>
          </p>
        </div>

        <div className="mt-5 grid gap-4 lg:grid-cols-2">
          <Card className="p-5">
            <div className="flex items-center gap-2">
              <AlertTriangle size={16} className="text-high" />
              <SectionTitle>Without a shared model</SectionTitle>
            </div>
            <ul className="mt-3 space-y-2.5 text-sm leading-6 text-muted">
              <li>Every tool has its own format, severity scale, and status names.</li>
              <li>Two tools report the same bug and it gets counted — and worked — twice.</li>
              <li>Severity alone cannot tell you whether an issue is actually exposed or already being exploited.</li>
              <li>“Not found” in a partial or filtered scan can close a finding that was never checked.</li>
              <li>Fix notes, exceptions, and proof of repair live in tickets, chat, and individual memories.</li>
            </ul>
          </Card>
          <Card className="border-accent/30 bg-accent-soft/35 p-5">
            <div className="flex items-center gap-2">
              <Check size={16} className="text-accent-ink" />
              <SectionTitle>With Secure Hub</SectionTitle>
            </div>
            <ul className="mt-3 space-y-2.5 text-sm leading-6 text-ink">
              <li>One canonical vulnerability record, with every tool finding preserved as evidence.</li>
              <li>Duplicates are suggested across tools and only merge through an audited, reversible decision.</li>
              <li>An explainable decision lane combines severity with exploit intelligence, exposure, reachability,
                criticality, confidence, and fixability.</li>
              <li>Verification is coverage-aware: a fix is confirmed only by a run that covers the subject, or is
                explicitly flagged as manual or forced.</li>
              <li>People and agents share the same queue, plans, status, verification, and history through the UI,
                CLI, and API.</li>
            </ul>
          </Card>
        </div>
      </section>

      {/* Mental model */}
      <section aria-labelledby="model-heading">
        <div className="max-w-3xl">
          <h2 id="model-heading" className="text-2xl font-semibold tracking-tight text-ink">
            Four ideas explain the whole app
          </h2>
          <p className="mt-2 text-sm leading-6 text-muted">
            If you are new to security tooling, hold on to this distinction: tools produce findings; you work on
            vulnerabilities; a decision tells you what to do next; verification tells you whether it worked.
          </p>
        </div>

        <ol className="mt-5 grid gap-4 sm:grid-cols-2 xl:grid-cols-4">
          {[
            {
              title: "Finding",
              icon: Search,
              text: "One tool's claim, in one scan. It preserves the tool, fingerprint, raw output, and when it was seen.",
              example: "“Semgrep rule js.sql-injection reported line 42.”",
            },
            {
              title: "Vulnerability",
              icon: Layers,
              text: "The real issue you work on. One or more findings from one or more tools can point here.",
              example: "“SQL injection in the invoice search endpoint.”",
            },
            {
              title: "Decision",
              icon: ListChecks,
              text: "The lane, score, owner, due date, next action, and rationale derived from stored factors and policy.",
              example: "“Act now — KEV + internet exposure on a critical target.”",
            },
            {
              title: "Verification",
              icon: ShieldCheck,
              text: "Independent proof that the fix holds. Rerun verification needs a complete run that covers the subject.",
              example: "“Covered rerun no longer detects the finding.”",
            },
          ].map((item, index) => {
            const Icon = item.icon;
            return (
              <li key={item.title} className="border-t border-line pt-4">
                <div className="flex items-center gap-2">
                  <span className="text-[11px] font-semibold tabular-nums text-faint">{index + 1}</span>
                  <Icon size={15} className="text-accent" />
                  <h3 className="text-sm font-semibold text-ink">{item.title}</h3>
                </div>
                <p className="mt-2 text-xs leading-5 text-muted">{item.text}</p>
                <p className="mt-2 text-xs leading-5 text-faint">{item.example}</p>
              </li>
            );
          })}
        </ol>

        <div className="mt-6 rounded-xl border border-line bg-surface p-5">
          <div className="text-xs font-semibold text-ink">One issue, seen twice — what happens</div>
          <div className="mt-4 grid gap-3 text-xs leading-5 md:grid-cols-5 md:items-start">
            {[
              ["Two findings", "Semgrep and a pentest both report the same SQL injection in different formats."],
              ["One vulnerability", "Both findings point to one vulnerability; accepting the duplicate suggestion merges the group, not the history."],
              ["One decision", "The policy sees KEV, internet exposure, high criticality, and high confidence — and puts it in Act now with the reason shown."],
              ["One fix plan", "Use a parameterized query. The plan names validation and rollback; the finding stays open until the fix is recorded."],
              ["One proof", "A complete rerun that covers src/ is ingested, then verification is recorded with that run id."],
            ].map(([title, text], index) => (
              <div key={title} className="flex gap-3 md:block">
                <div className="flex h-6 w-6 shrink-0 items-center justify-center rounded-full bg-accent-soft text-[11px] font-semibold text-accent-ink md:mb-2">
                  {index + 1}
                </div>
                <div>
                  <div className="font-semibold text-ink">{title}</div>
                  <p className="mt-1 text-muted">{text}</p>
                </div>
              </div>
            ))}
          </div>
        </div>
      </section>

      {/* Queue anatomy + lanes */}
      <section aria-labelledby="queue-heading">
        <div className="max-w-3xl">
          <h2 id="queue-heading" className="text-2xl font-semibold tracking-tight text-ink">
            How to read the priority queue
          </h2>
          <p className="mt-2 text-sm leading-6 text-muted">
            The queue is not another severity list. Each lane tells you what kind of action is needed, and each row
            explains why it is there. Lanes are ordered from most urgent to least urgent based on the active policy.
          </p>
        </div>

        <div className="mt-5 grid gap-5 lg:grid-cols-[minmax(0,0.95fr)_minmax(0,1.05fr)]">
          <Card className="p-5">
            <SectionTitle>Anatomy of a queue row</SectionTitle>
            <p className="mt-1 text-xs text-muted">This is an illustrative example of the same fields you see on the real queue.</p>
            <div className="mt-4 rounded-xl border border-line bg-[#fcfcfd] p-4">
              <div className="flex flex-wrap items-center gap-2">
                <Badge tone="critical">act now</Badge>
                <Badge tone="high">
                  <span className="h-1.5 w-1.5 rounded-full bg-high" /> High
                </Badge>
                <Badge tone="critical">KEV</Badge>
                <Badge tone="high">EPSS high</Badge>
              </div>
              <div className="mt-3 text-sm font-semibold text-ink">SQL injection in invoice search</div>
              <div className="mt-1 text-xs text-muted">
                demo-app · owner platform · high criticality · prod environment
              </div>
              <div className="mt-2 flex flex-wrap items-center gap-x-4 gap-y-1 text-xs">
                <span className="text-muted">Due in 24 hours</span>
                <span className="font-medium text-ink">Next: Use a parameterized query.</span>
              </div>
            </div>
            <dl className="mt-4 grid gap-x-4 gap-y-3 text-xs sm:grid-cols-2">
              <div>
                <dt className="font-semibold text-ink">Lane and score</dt>
                <dd className="mt-0.5 leading-5 text-muted">What kind of work this is. Score orders items inside a lane; the matched rule and all factors are stored on the item.</dd>
              </div>
              <div>
                <dt className="font-semibold text-ink">Severity</dt>
                <dd className="mt-0.5 leading-5 text-muted">The source severity, or <span className="font-medium text-ink">Unscored</span> when the source did not provide one. Unscored is not the same as low.</dd>
              </div>
              <div>
                <dt className="font-semibold text-ink">Signals</dt>
                <dd className="mt-0.5 leading-5 text-muted">KEV and EPSS badges surface exploit intelligence with the date it was retrieved.</dd>
              </div>
              <div>
                <dt className="font-semibold text-ink">Target and owner</dt>
                <dd className="mt-0.5 leading-5 text-muted">Where it lives, who owns it, and its effective criticality and environment.</dd>
              </div>
              <div>
                <dt className="font-semibold text-ink">Due</dt>
                <dd className="mt-0.5 leading-5 text-muted">The policy SLA for the lane, measured from the decision time.</dd>
              </div>
              <div>
                <dt className="font-semibold text-ink">Next action</dt>
                <dd className="mt-0.5 leading-5 text-muted">A concrete next step, such as upgrading a package or verifying a fix.</dd>
              </div>
            </dl>
          </Card>

          <div>
            <div className="space-y-2.5">
              {LANES.map((lane) => (
                <div key={lane.id} className="flex gap-3 rounded-xl border border-line bg-surface p-3.5">
                  <div className="w-[88px] shrink-0">
                    <Badge tone={lane.tone}>{lane.id.replaceAll("_", " ")}</Badge>
                  </div>
                  <div className="min-w-0">
                    <p className="text-xs font-medium leading-5 text-ink">{lane.meaning}</p>
                    <p className="mt-0.5 text-xs leading-5 text-muted">{lane.next}</p>
                  </div>
                </div>
              ))}
            </div>
            <p className="mt-3 text-xs leading-5 text-faint">
              Default lanes, rules, points, and SLAs are defined in the decision policy. An operator can review or
              replace the policy in <Link href="/settings" className="font-medium text-accent hover:underline">Settings</Link>;
              changing it creates a new policy version and recomputes the queue.
            </p>
          </div>
        </div>
      </section>

      {/* Workflow */}
      <section id="work-an-issue" aria-labelledby="work-heading" className="scroll-mt-20">
        <div className="max-w-3xl">
          <h2 id="work-heading" className="text-2xl font-semibold tracking-tight text-ink">
            Work an issue with an agent — or manually when needed
          </h2>
          <p className="mt-2 text-sm leading-6 text-muted">
            Start by handing the finding and evidence to a coding agent through a generated prompt. You can still drive
            the entire loop yourself from the web UI whenever that is the better fit. The data, decision, and
            verification rules are the same either way.
          </p>
        </div>
        <div className="mt-5">
          <GettingStartedWorkflows />
        </div>
      </section>

      {/* First 15 minutes */}
      <section aria-labelledby="first-steps-heading">
        <div className="max-w-3xl">
          <h2 id="first-steps-heading" className="text-2xl font-semibold tracking-tight text-ink">
            Your first 15 minutes
          </h2>
          <p className="mt-2 text-sm leading-6 text-muted">
            You do not need to configure everything before getting value. Start with one target and one scan, then
            follow the loop.
          </p>
        </div>

        <div className="mt-5 grid gap-4 lg:grid-cols-[minmax(0,1fr)_320px]">
          <Card className="p-5">
            <ol className="space-y-4">
              {[
                {
                  title: "Describe what you are protecting",
                  body: (
                    <>
                      Open <Link href="/targets" className="font-medium text-accent hover:underline">Targets</Link>, add a
                      repository, application, host, or network asset, and set its owner, environment, and criticality.
                      Criticality and production context change how the queue ranks work.
                    </>
                  ),
                },
                {
                  title: "Bring in findings",
                  body: (
                    <>
                      On a target, use <span className="font-medium text-ink">Import findings</span> to upload supported
                      reports, or run{" "}
                      <code className="rounded bg-canvas px-1 py-0.5 text-[11px]">secure-hub ingest audit findings.json --target &lt;slug&gt;</code>.
                      Supported inputs include source-audit output, SARIF, ARTEX, Aikido, and Trivy JSON. Re-importing
                      a scan updates existing findings instead of duplicating them.
                    </>
                  ),
                },
                {
                  title: "Sync exploit intelligence",
                  body: (
                    <>
                      Run <code className="rounded bg-canvas px-1 py-0.5 text-[11px]">npm run intel:sync</code> to refresh
                      KEV and EPSS signals, then check the last sync and as-of dates in{" "}
                      <Link href="/settings" className="font-medium text-accent hover:underline">Settings</Link>.
                      Decisions can be recomputed at any time with <code className="rounded bg-canvas px-1 py-0.5 text-[11px]">npm run decisions:rebuild</code>.
                    </>
                  ),
                },
                {
                  title: "Work from the top of the queue",
                  body: (
                    <>
                      Open <Link href="/findings" className="font-medium text-accent hover:underline">Priority queue</Link>.
                      Start with an <span className="font-medium text-ink">Act now</span> item, read the decision rationale,
                      and check the evidence. If you know exposure or reachability, record it as context; if you do not,
                      leave it unknown.
                    </>
                  ),
                },
                {
                  title: "Create a plan and make the change",
                  body: (
                    <>
                      Use <span className="font-medium text-ink">Generate draft plan</span> to get a concrete action,
                      validation steps, and rollback. Fix the issue, run tests, and update the finding status. Plans do
                      not mark findings fixed automatically.
                    </>
                  ),
                },
                {
                  title: "Prove the fix with coverage",
                  body: (
                    <>
                      Re-run the scanner, ingest the report with coverage of what it inspected, and record verification
                      with the run id. Use <Link href="/metrics" className="font-medium text-accent hover:underline">Metrics</Link>{" "}
                      to watch verified-fix rate, false closures, reopens, and risk reduced per effort hour.
                    </>
                  ),
                },
              ].map((step, index) => (
                <li key={step.title} className="flex gap-3">
                  <span className="mt-0.5 flex h-6 w-6 shrink-0 items-center justify-center rounded-full bg-accent-soft text-[11px] font-semibold text-accent-ink">
                    {index + 1}
                  </span>
                  <div>
                    <h3 className="text-sm font-semibold text-ink">{step.title}</h3>
                    <p className="mt-1 text-xs leading-5 text-muted">{step.body}</p>
                  </div>
                </li>
              ))}
            </ol>
          </Card>

          <div className="space-y-4">
            <Card className="p-4">
              <SectionTitle>Where things live</SectionTitle>
              <div className="mt-3 space-y-2">
                {[
                  { href: "/findings", icon: ListChecks, label: "Priority queue", hint: "Start here every day" },
                  { href: "/targets", icon: Crosshair, label: "Targets", hint: "Context, labels, and imports" },
                  { href: "/settings", icon: Settings, label: "Settings", hint: "Policy and intel sync status" },
                  { href: "/metrics", icon: BarChart3, label: "Metrics", hint: "Outcomes, closure, and trends" },
                  { href: "/runs", icon: Clock, label: "Runs", hint: "What was scanned and covered" },
                ].map((entry) => {
                  const Icon = entry.icon;
                  return (
                    <Link
                      key={entry.href}
                      href={entry.href}
                      className="flex items-center gap-2.5 rounded-lg px-2 py-2 text-xs transition-colors hover:bg-canvas focus:outline-none focus-visible:ring-2 focus-visible:ring-accent"
                    >
                      <Icon size={14} className="shrink-0 text-accent" />
                      <span className="min-w-0">
                        <span className="block font-medium text-ink">{entry.label}</span>
                        <span className="block text-[11px] text-faint">{entry.hint}</span>
                      </span>
                    </Link>
                  );
                })}
              </div>
            </Card>
            <Card className="p-4">
              <SectionTitle>A useful habit</SectionTitle>
              <p className="mt-2 text-xs leading-5 text-muted">
                Never type a guess into context just to clear a warning. Unknown is a first-class value here, and it
                routes work to Validate instead of pretending it is low risk.
              </p>
            </Card>
          </div>
        </div>
      </section>

      {/* Glossary */}
      <section aria-labelledby="glossary-heading">
        <div className="max-w-3xl">
          <h2 id="glossary-heading" className="text-2xl font-semibold tracking-tight text-ink">
            Plain-language glossary
          </h2>
          <p className="mt-2 text-sm leading-6 text-muted">
            Short definitions for the security terms that appear in the app. You do not need to memorize them — open
            this page whenever a label is unfamiliar.
          </p>
        </div>
        <Card className="mt-5 p-5">
          <dl className="grid gap-x-8 gap-y-4 sm:grid-cols-2">
            {GLOSSARY.map(([term, definition]) => (
              <div key={term}>
                <dt className="text-xs font-semibold text-ink">{term}</dt>
                <dd className="mt-0.5 text-xs leading-5 text-muted">{definition}</dd>
              </div>
            ))}
          </dl>
        </Card>
      </section>

      {/* Next */}
      <section className="rounded-xl border border-line bg-surface p-5">
        <div className="flex flex-wrap items-center justify-between gap-4">
          <div>
            <h2 className="text-sm font-semibold text-ink">Ready to try it?</h2>
            <p className="mt-1 text-xs text-muted">
              Open the queue, pick one item, and follow the decision. You can come back to this page at any time.
            </p>
          </div>
          <Link href="/findings" className={buttonClass("primary", "md")}>
            Open priority queue <ArrowRight size={14} />
          </Link>
        </div>
      </section>
    </div>
  );
}
