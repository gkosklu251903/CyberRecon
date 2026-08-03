import type { ReactElement } from 'react'
import { render } from '@testing-library/react'
import { MemoryRouter } from 'react-router-dom'
import { QueryClient, QueryClientProvider } from '@tanstack/react-query'
import { useAuthStore } from '@/store/authStore'
import { useSettingsStore } from '@/store/settingsStore'
import type { Role } from '@/types/api'

export function renderWithProviders(ui: ReactElement, { route = '/', role = 'ADMIN' }: { route?: string; role?: Role } = {}) {
  useAuthStore.setState({ token: 'test-token', username: 'tester', role, isAuthenticated: true })
  // Tests assert against stable English copy regardless of the persisted language pref.
  useSettingsStore.setState({ language: 'en', apiBaseUrl: '', notificationsEnabled: true })

  const queryClient = new QueryClient({
    defaultOptions: { queries: { retry: false }, mutations: { retry: false } },
  })

  return render(
    <QueryClientProvider client={queryClient}>
      <MemoryRouter initialEntries={[route]}>{ui}</MemoryRouter>
    </QueryClientProvider>,
  )
}
