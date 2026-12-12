"use client";

import { useRouter } from "next/navigation";
import { LogOut } from "lucide-react";
import { buttonClass } from "@/components/ui";

export function LogoutButton() {
  const router = useRouter();
  async function logout() {
    await fetch("/api/v1/auth/logout", { method: "POST" });
    router.push("/login");
    router.refresh();
  }
  return (
    <button type="button" onClick={logout} className={buttonClass("ghost", "sm")}>
      <LogOut size={14} />
      <span className="hidden sm:inline">Sign out</span>
    </button>
  );
}
