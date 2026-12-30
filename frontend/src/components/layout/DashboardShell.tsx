"use client";

import { useEffect } from "react";
import { useRouter } from "next/navigation";
import Sidebar from "@/components/layout/Sidebar";
import TopBar from "@/components/layout/TopBar";
import FloatingChat from "@/components/chat/FloatingChat";
import { useAuthStore } from "@/store/auth";
import { api } from "@/lib/api";

export default function DashboardShell({ children }: { children: React.ReactNode }) {
  const router = useRouter();
  const { setUser, setLoading } = useAuthStore();

  useEffect(() => {
    const token = localStorage.getItem("access_token");
    if (!token) { router.push("/login"); return; }
    api.get<{
      id: string; email: string; full_name: string;
      role: "SUPER_ADMIN" | "ORG_ADMIN" | "ORG_ANALYST" | "ORG_VIEWER";
      organization_id: string | null; mfa_enabled: boolean;
    }>("/auth/me")
      .then(user => { setUser(user); setLoading(false); })
      .catch(() => router.push("/login"));
  }, []);

  return (
    <div style={{ display: "flex", height: "100vh", overflow: "hidden", background: "#090E18" }}>
      <Sidebar />
      <div style={{ flex: 1, display: "flex", flexDirection: "column", overflow: "hidden", minWidth: 0 }}>
        <TopBar />
        <main style={{ flex: 1, overflow: "auto", background: "#090E18" }}>
          {children}
        </main>
      </div>
      <FloatingChat />
    </div>
  );
}
