import { clsx, type ClassValue } from "clsx";
import { twMerge } from "tailwind-merge";

export function cn(...inputs: ClassValue[]) {
  return twMerge(clsx(inputs));
}

export function formatDate(date: string | Date): string {
  return new Intl.DateTimeFormat("en-GB", {
    day: "2-digit",
    month: "short",
    year: "numeric",
    hour: "2-digit",
    minute: "2-digit",
  }).format(new Date(date));
}

export function severityColor(level: number): string {
  if (level >= 15) return "severity-critical";
  if (level >= 12) return "severity-high";
  if (level >= 7)  return "severity-medium";
  return "severity-low";
}

export function severityLabel(level: number): string {
  if (level >= 15) return "Critical";
  if (level >= 12) return "High";
  if (level >= 7)  return "Medium";
  return "Low";
}

export function truncate(str: string, max: number): string {
  return str.length > max ? str.slice(0, max) + "…" : str;
}
