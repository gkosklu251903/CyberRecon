import { describe, expect, it, vi } from 'vitest'
import { screen, waitFor } from '@testing-library/react'
import { renderWithProviders } from '@/test/renderWithProviders'
import { SettingsPage } from '@/pages/SettingsPage'

vi.mock('@/api/scan', () => ({
  getDashboardSettings: vi.fn().mockResolvedValue({ threads: 50, timeout: 5, default_report_format: 'html', theme_default: 'auto' }),
  updateDashboardSettings: vi.fn(),
}))

vi.mock('@/api/system', () => ({
  getSystemInfo: vi.fn().mockResolvedValue({
    python_version: '3.12.0',
    platform: 'Linux',
    cyberrecon_version: '0.3',
    api_version: '1.0.0',
  }),
  getSystemConfig: vi.fn().mockResolvedValue({
    scan: { mode: 'active', parallel_enabled: true, parallel_max_workers: 4 },
    plugins_enabled: true,
    logging_level: 'INFO',
    workflow: {},
    distributed: {},
  }),
}))

describe('SettingsPage', () => {
  it('loads backend scan defaults and system info', async () => {
    renderWithProviders(<SettingsPage />, { route: '/settings', role: 'ADMIN' })

    await waitFor(() => expect(screen.getByLabelText('Threads')).toHaveValue(50))
    expect(screen.getByText('0.3')).toBeInTheDocument()
  })
})
