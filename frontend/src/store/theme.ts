import { create } from "zustand";
import { persist } from "zustand/middleware";

export const ACCENT_COLORS = {
  blue:    { label: "Blue",    hex: "#3B82F6" },
  purple:  { label: "Purple",  hex: "#8B5CF6" },
  emerald: { label: "Emerald", hex: "#10B981" },
  orange:  { label: "Orange",  hex: "#F97316" },
} as const;

export type AccentKey = keyof typeof ACCENT_COLORS;

interface ThemeState {
  accent: AccentKey;
  setAccent: (key: AccentKey) => void;
  accentHex: () => string;
}

export const useThemeStore = create<ThemeState>()(
  persist(
    (set, get) => ({
      accent: "blue",
      setAccent: (key) => set({ accent: key }),
      accentHex: () => ACCENT_COLORS[get().accent].hex,
    }),
    { name: "cyguru-theme" }
  )
);
