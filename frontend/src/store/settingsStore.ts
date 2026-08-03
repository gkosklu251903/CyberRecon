import { create } from 'zustand'
import { persist } from 'zustand/middleware'

export type Language = 'tr' | 'en'

interface SettingsState {
  apiBaseUrl: string
  language: Language
  notificationsEnabled: boolean
  setApiBaseUrl: (value: string) => void
  setLanguage: (value: Language) => void
  setNotificationsEnabled: (value: boolean) => void
}

export const useSettingsStore = create<SettingsState>()(
  persist(
    (set) => ({
      apiBaseUrl: '',
      language: 'tr',
      notificationsEnabled: true,
      setApiBaseUrl: (value) => set({ apiBaseUrl: value }),
      setLanguage: (value) => set({ language: value }),
      setNotificationsEnabled: (value) => set({ notificationsEnabled: value }),
    }),
    { name: 'cyberrecon-settings' },
  ),
)
