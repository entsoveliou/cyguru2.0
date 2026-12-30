"use client";
import { useRouter } from "next/navigation";
import { useEffect } from "react";
export default function AgentsPage() {
  const router = useRouter();
  useEffect(() => { router.replace("/endpoints"); }, [router]);
  return null;
}
