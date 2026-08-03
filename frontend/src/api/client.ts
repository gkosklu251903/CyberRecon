import axios, { AxiosError } from 'axios'
import { useAuthStore } from '@/store/authStore'
import { useSettingsStore } from '@/store/settingsStore'
import { notifyError } from '@/store/notificationStore'
import type { ApiError } from '@/types/api'

// The dev server proxies this prefix to the FastAPI backend (vite.config.ts), rewriting
// it away before forwarding - kept distinct from bare backend paths like /reports or
// /plugins because those are also SPA page routes (src/App.tsx), and a bare-path proxy
// would swallow the document request on a hard refresh of those pages.
export const DEFAULT_API_BASE = '/backend-api'

export const apiClient = axios.create({ baseURL: DEFAULT_API_BASE })

apiClient.interceptors.request.use((config) => {
  const { apiBaseUrl } = useSettingsStore.getState()
  if (apiBaseUrl) config.baseURL = apiBaseUrl

  const { token } = useAuthStore.getState()
  if (token) {
    config.headers.set('Authorization', `Bearer ${token}`)
  }
  return config
})

apiClient.interceptors.response.use(
  (response) => response,
  (error: AxiosError<ApiError>) => {
    if (!error.response) {
      notifyError('Connection Failed')
      return Promise.reject(error)
    }
    if (error.response.status === 401) {
      useAuthStore.getState().logout()
    }
    return Promise.reject(error)
  },
)

// For raw <a href> downloads that bypass axios entirely (browser-native file download),
// so they still resolve through the same proxy/base-URL axios uses.
export function apiUrl(path: string): string {
  const base = useSettingsStore.getState().apiBaseUrl || DEFAULT_API_BASE
  return `${base}${path}`
}

export function apiErrorMessage(error: unknown, fallback = 'Something went wrong'): string {
  if (axios.isAxiosError(error)) {
    const detail = (error.response?.data as { detail?: string; message?: string } | undefined)
    return detail?.detail || detail?.message || error.message || fallback
  }
  return fallback
}
