import type { ReactNode } from "react";
import { clsx } from "clsx";
import type { FindingStatus, Severity, VerificationStatus } from "@secure-hub/contracts";
import { humanize } from "@/lib/format";

type Tone = "neutral" | "accent" | "critical" | "high" | "medium" | "low" | "success" | "warning";

const TONE_CLASSES: Record<Tone, string> = {
  neutral: "bg-info-soft text-info border-transparent",
  accent: "bg-accent-soft text-accent-ink border-transparent",
  critical: "bg-critical-soft text-critical border-transparent",
  high: "bg-high-soft text-high border-transparent",
  medium: "bg-medium-soft text-medium border-transparent",
  low: "bg-low-soft text-low border-transparent",
  success: "bg-success-soft text-success border-transparent",
  warning: "bg-medium-soft text-medium border-transparent",
};

export function Badge({
  children,
  tone = "neutral",
  className,
}: {
  children: ReactNode;
  tone?: Tone;
  className?: string;
}) {
  return (
    <span
      className={clsx(
        "inline-flex items-center gap-1.5 rounded-full border px-2 py-0.5 text-[11px] font-semibold leading-5 whitespace-nowrap",
        TONE_CLASSES[tone],
        className,
      )}
    >
      {children}
    </span>
  );
}

const SEVERITY_TONE: Record<Severity, Tone> = {
  critical: "critical",
  high: "high",
  medium: "medium",
  low: "low",
  info: "neutral",
  unscored: "neutral",
};

const SEVERITY_DOT: Record<Severity, string> = {
  critical: "bg-critical",
  high: "bg-high",
  medium: "bg-medium",
  low: "bg-low",
  info: "bg-faint",
  unscored: "bg-faint ring-1 ring-line-strong",
};

export function SeverityBadge({ severity }: { severity: Severity }) {
  return (
    <Badge tone={SEVERITY_TONE[severity]}>
      <span className={clsx("h-1.5 w-1.5 rounded-full", SEVERITY_DOT[severity])} />
      {humanize(severity)}
    </Badge>
  );
}

const STATUS_TONE: Record<FindingStatus, Tone> = {
  open: "neutral",
  confirmed: "high",
  in_progress: "warning",
  fixed: "success",
  resolved: "success",
  false_positive: "neutral",
  risk_accepted: "medium",
  duplicate: "neutral",
  ignored: "neutral",
};

export function StatusBadge({ status }: { status: FindingStatus }) {
  return <Badge tone={STATUS_TONE[status]}>{humanize(status)}</Badge>;
}

const VERIFICATION_TONE: Record<VerificationStatus, Tone> = {
  not_assessed: "neutral",
  unverified: "medium",
  verified: "success",
  blocked: "warning",
  failed: "critical",
};

export function VerificationBadge({ status }: { status: VerificationStatus }) {
  return (
    <Badge tone={VERIFICATION_TONE[status]}>
      {status === "not_assessed" ? "Not assessed" : humanize(status)}
    </Badge>
  );
}

export function DetectionBadge({ state }: { state: "detected" | "not_detected" }) {
  if (state === "detected") return null;
  return <Badge tone="neutral">Not detected in latest run</Badge>;
}

export function Card({
  children,
  className,
}: {
  children: ReactNode;
  className?: string;
}) {
  return (
    <div className={clsx("rounded-xl border border-line bg-surface shadow-[0_1px_2px_rgba(16,24,40,0.04)]", className)}>
      {children}
    </div>
  );
}

export function StatCard({
  label,
  value,
  icon,
  accent = "text-ink",
}: {
  label: string;
  value: number | string;
  icon?: ReactNode;
  accent?: string;
}) {
  return (
    <Card className="px-4 py-3.5">
      <div className="flex items-center justify-between">
        <span className="text-xs font-medium text-muted">{label}</span>
        {icon ? <span className={clsx("opacity-80", accent)}>{icon}</span> : null}
      </div>
      <div className={clsx("mt-1 text-2xl font-semibold tracking-tight", accent)}>
        {typeof value === "number" ? value.toLocaleString() : value}
      </div>
    </Card>
  );
}

export function PageHeader({
  title,
  description,
  actions,
}: {
  title: string;
  description?: string;
  actions?: ReactNode;
}) {
  return (
    <div className="mb-5 flex flex-col gap-3 sm:flex-row sm:items-end sm:justify-between">
      <div>
        <h1 className="text-xl font-semibold tracking-tight text-ink">{title}</h1>
        {description ? <p className="mt-1 text-sm text-muted">{description}</p> : null}
      </div>
      {actions ? <div className="flex flex-wrap items-center gap-2">{actions}</div> : null}
    </div>
  );
}

export function buttonClass(
  variant: "primary" | "secondary" | "ghost" | "danger" = "secondary",
  size: "sm" | "md" = "md",
): string {
  return clsx(
    "inline-flex items-center justify-center gap-1.5 rounded-lg border font-medium transition-colors disabled:cursor-not-allowed disabled:opacity-50",
    size === "sm" ? "h-8 px-2.5 text-xs" : "h-9 px-3.5 text-sm",
    variant === "primary" && "border-accent bg-accent text-white hover:bg-accent-ink",
    variant === "secondary" && "border-line-strong bg-surface text-ink hover:bg-canvas",
    variant === "ghost" && "border-transparent bg-transparent text-muted hover:bg-canvas hover:text-ink",
    variant === "danger" && "border-critical/30 bg-critical-soft text-critical hover:border-critical/60",
  );
}

export function Button({
  children,
  variant = "secondary",
  size = "md",
  className,
  ...props
}: React.ButtonHTMLAttributes<HTMLButtonElement> & {
  variant?: "primary" | "secondary" | "ghost" | "danger";
  size?: "sm" | "md";
}) {
  return (
    <button className={clsx(buttonClass(variant, size), className)} {...props}>
      {children}
    </button>
  );
}

export const inputClass =
  "h-9 w-full rounded-lg border border-line-strong bg-surface px-3 text-sm text-ink placeholder:text-faint focus:border-accent focus:outline-none focus:ring-2 focus:ring-accent/15";

export const selectClass =
  "h-9 rounded-lg border border-line-strong bg-surface px-2.5 text-sm text-ink focus:border-accent focus:outline-none focus:ring-2 focus:ring-accent/15";

export function EmptyState({
  title,
  description,
  action,
}: {
  title: string;
  description?: string;
  action?: ReactNode;
}) {
  return (
    <div className="flex flex-col items-center justify-center gap-2 rounded-xl border border-dashed border-line-strong bg-surface px-6 py-14 text-center">
      <p className="text-sm font-semibold text-ink">{title}</p>
      {description ? <p className="max-w-xl text-sm text-muted">{description}</p> : null}
      {action ? <div className="mt-2">{action}</div> : null}
    </div>
  );
}

export function KeyValue({ label, children }: { label: string; children: ReactNode }) {
  return (
    <div className="flex items-start justify-between gap-4 py-2">
      <span className="shrink-0 text-xs text-muted">{label}</span>
      <span className="min-w-0 text-right text-sm text-ink">{children}</span>
    </div>
  );
}

export function SectionTitle({ children }: { children: ReactNode }) {
  return <h2 className="text-sm font-semibold text-ink">{children}</h2>;
}
