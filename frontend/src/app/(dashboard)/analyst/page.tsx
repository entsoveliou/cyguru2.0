"use client";
import { useRouter } from "next/navigation";
import { useEffect } from "react";
export default function AnalystPage() {
  const router = useRouter();
  useEffect(() => { router.replace("/overview"); }, [router]);
  return null;
}
