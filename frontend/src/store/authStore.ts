import { create } from 'zustand'
import { persist } from 'zustand/middleware'
import type { Role } from '@/types/api'

interface AuthState {
  token: string | null
  username: string | null
  role: Role | null
  isAuthenticated: boolean
  login: (token: string, username: string, role: Role) => void
  logout: () => void
}

export const useAuthStore = create<AuthState>()(
  persist(
    (set) => ({
      token: null,
      username: null,
      role: null,
      isAuthenticated: false,
      login: (token, username, role) => set({ token, username, role, isAuthenticated: true }),
      logout: () => set({ token: null, username: null, role: null, isAuthenticated: false }),
    }),
    { name: 'cyberrecon-auth' },
  ),
)

const ROLE_RANK: Record<Role, number> = { ADMIN: 0, ANALYST: 1, VIEWER: 2 }

export function hasAtLeastRole(role: Role | null, minimum: Role): boolean {
  if (!role) return false
  return ROLE_RANK[role] <= ROLE_RANK[minimum]
}
