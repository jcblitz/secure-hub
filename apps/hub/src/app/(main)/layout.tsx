import { Suspense } from "react";
import { redirect } from "next/navigation";
import { getSession } from "@/lib/auth/session";
import { getCampaignOptions } from "@/lib/catalog/service";
import { CampaignSelector } from "@/components/campaign-selector";
import { LogoutButton } from "@/components/logout-button";
import { MobileNav, Sidebar } from "@/components/sidebar";

export default async function MainLayout({ children }: { children: React.ReactNode }) {
  const session = await getSession();
  if (!session) redirect("/login");
  const campaigns = await getCampaignOptions();

  return (
    <div className="min-h-screen bg-canvas">
      <Sidebar />
      <div className="md:pl-[232px]">
        <header className="sticky top-0 z-20 flex h-14 items-center justify-between gap-3 border-b border-line bg-surface/90 px-4 backdrop-blur sm:px-6">
          <div className="flex min-w-0 items-center gap-3">
            <div className="flex items-center gap-2 md:hidden">
              <div className="h-2.5 w-2.5 rounded-full bg-accent" />
              <span className="text-sm font-semibold">Secure Hub</span>
            </div>
            <Suspense fallback={<div className="h-8 w-40 rounded-lg bg-canvas" />}>
              <CampaignSelector campaigns={campaigns} />
            </Suspense>
          </div>
          <div className="flex items-center gap-2">
            <span className="hidden max-w-[240px] truncate text-xs text-muted sm:inline">
              {session.email}
            </span>
            <LogoutButton />
          </div>
        </header>
        <MobileNav />
        <main className="mx-auto w-full max-w-[1440px] px-4 py-6 sm:px-6">{children}</main>
      </div>
    </div>
  );
}
