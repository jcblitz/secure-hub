import Link from "next/link";
import { ChevronLeft, ChevronRight } from "lucide-react";
import { clsx } from "clsx";
import { buttonClass } from "@/components/ui";
import { withSearchParams } from "@/lib/url";

export function Pagination({
  total,
  page,
  pageSize,
  params,
  basePath = "/findings",
}: {
  total: number;
  page: number;
  pageSize: number;
  params: URLSearchParams;
  basePath?: string;
}) {
  const pages = Math.max(1, Math.ceil(total / pageSize));
  if (pages <= 1) return null;
  const previous = Math.max(1, page - 1);
  const next = Math.min(pages, page + 1);
  return (
    <div className="mt-4 flex items-center justify-between text-xs text-muted">
      <span>
        Page {page} of {pages} · {total.toLocaleString()} findings
      </span>
      <div className="flex items-center gap-2">
        <Link
          aria-disabled={page <= 1}
          href={`${basePath}${withSearchParams(params, { page: String(previous) })}`}
          className={clsx(buttonClass("secondary", "sm"), page <= 1 && "pointer-events-none opacity-40")}
        >
          <ChevronLeft size={14} /> Previous
        </Link>
        <Link
          aria-disabled={page >= pages}
          href={`${basePath}${withSearchParams(params, { page: String(next) })}`}
          className={clsx(buttonClass("secondary", "sm"), page >= pages && "pointer-events-none opacity-40")}
        >
          Next <ChevronRight size={14} />
        </Link>
      </div>
    </div>
  );
}
