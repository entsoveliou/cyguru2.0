import { create } from "zustand";

export interface User {
  id: string;
  email: string;
  full_name: string;
  role: "SUPER_ADMIN" | "ORG_ADMIN" | "ORG_ANALYST" | "ORG_VIEWER";
  organization_id: string | null;
  mfa_enabled: boolean;
}

interface AuthState {
  user: User | null;
  isLoading: boolean;
  setUser: (user: User | null) => void;
  setLoading: (loading: boolean) => void;
}

export const useAuthStore = create<AuthState>((set) => ({
  user: null,
  isLoading: true,
  setUser: (user) => set({ user }),
  setLoading: (isLoading) => set({ isLoading }),
}));

export const isSuperAdmin = (user: User | null) => user?.role === "SUPER_ADMIN";
export const isOrgAdmin = (user: User | null) =>
  user?.role === "SUPER_ADMIN" || user?.role === "ORG_ADMIN";
export const isAnalyst = (user: User | null) =>
  user?.role !== "ORG_VIEWER";
