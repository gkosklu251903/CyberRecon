import { create } from 'zustand'
import { useSettingsStore } from '@/store/settingsStore'

export type NotificationKind = 'success' | 'error' | 'info'

export interface Notification {
  id: string
  kind: NotificationKind
  message: string
}

interface NotificationState {
  notifications: Notification[]
  push: (kind: NotificationKind, message: string) => void
  dismiss: (id: string) => void
}

export const useNotificationStore = create<NotificationState>()((set) => ({
  notifications: [],
  push: (kind, message) =>
    set((state) => ({
      notifications: [...state.notifications, { id: crypto.randomUUID(), kind, message }],
    })),
  dismiss: (id) => set((state) => ({ notifications: state.notifications.filter((item) => item.id !== id) })),
}))

function pushIfEnabled(kind: NotificationKind, message: string) {
  if (!useSettingsStore.getState().notificationsEnabled && kind !== 'error') return
  useNotificationStore.getState().push(kind, message)
}

export function notifySuccess(message: string) {
  pushIfEnabled('success', message)
}

export function notifyError(message: string) {
  pushIfEnabled('error', message)
}

export function notifyInfo(message: string) {
  pushIfEnabled('info', message)
}
