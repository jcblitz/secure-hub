"use client";

import Link from "next/link";
import { usePathname } from "next/navigation";
import {
  BarChart3,
  BookOpen,
  Crosshair,
  GitBranch,
  History,
  ListChecks,
  Settings,
  ShieldCheck,
  Tags,
} from "lucide-react";
import { clsx } from "clsx";

const NAV = [
  { href: "/getting-started", label: "Getting started", icon: BookOpen },
  { href: "/findings", label: "Findings", icon: ListChecks },
  { href: "/targets", label: "Targets", icon: Crosshair },
  { href: "/campaigns", label: "Campaigns", icon: GitBranch },
  { href: "/runs", label: "Runs", icon: History },
  { href: "/labels", label: "Labels", icon: Tags },
  { href: "/metrics", label: "Metrics", icon: BarChart3 },
  { href: "/settings", label: "Settings", icon: Settings },
];

function isActive(pathname: string, href: string): boolean {
  if (href === "/findings" && (pathname.startsWith("/vulnerabilities") || pathname.startsWith("/clusters"))) {
    return true;
  }
  return pathname === href || pathname.startsWith(`${href}/`);
}

export function Sidebar() {
  const pathname = usePathname();
  return (
    <aside className="fixed inset-y-0 left-0 z-30 hidden w-[232px] flex-col border-r border-line bg-surface md:flex">
      <div className="flex h-14 items-center gap-2.5 border-b border-line px-5">
        <div className="flex h-7 w-7 items-center justify-center rounded-lg bg-accent text-white">
          <ShieldCheck size={16} strokeWidth={2.2} />
        </div>
        <div className="leading-tight">
          <div className="text-sm font-semibold tracking-tight">Secure Hub</div>
          <div className="text-[10px] text-faint">Findings & remediation</div>
        </div>
      </div>
      <nav className="flex-1 overflow-y-auto px-3 py-4">
        <p className="px-2 pb-2 text-[10px] font-semibold uppercase tracking-wider text-faint">
          Workspace
        </p>
        <div className="space-y-0.5">
          {NAV.map((item) => {
            const Icon = item.icon;
            const active = isActive(pathname, item.href);
            return (
              <Link
                key={item.href}
                href={item.href}
                className={clsx(
                  "flex items-center gap-2.5 rounded-lg px-2.5 py-2 text-sm transition-colors",
                  active
                    ? "bg-accent-soft font-semibold text-accent-ink"
                    : "text-muted hover:bg-canvas hover:text-ink",
                )}
              >
                <Icon size={16} strokeWidth={2} />
                {item.label}
              </Link>
            );
          })}
        </div>
      </nav>
      <div className="border-t border-line px-5 py-3">
        <p className="text-[11px] font-medium text-muted">Centralized security findings</p>
        <p className="text-[10px] text-faint">v0.1 · self-hosted</p>
      </div>
    </aside>
  );
}

export function MobileNav() {
  const pathname = usePathname();
  return (
    <nav className="flex gap-1 overflow-x-auto border-b border-line bg-surface px-3 py-2 md:hidden">
      {NAV.map((item) => {
        const Icon = item.icon;
        const active = isActive(pathname, item.href);
        return (
          <Link
            key={item.href}
            href={item.href}
            className={clsx(
              "flex shrink-0 items-center gap-1.5 rounded-lg px-2.5 py-1.5 text-xs",
              active ? "bg-accent-soft font-semibold text-accent-ink" : "text-muted",
            )}
          >
            <Icon size={14} />
            {item.label}
          </Link>
        );
      })}
    </nav>
  );
}
