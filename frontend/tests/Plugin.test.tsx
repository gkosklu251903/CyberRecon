import { describe, expect, it, vi } from 'vitest'
import { screen, waitFor } from '@testing-library/react'
import userEvent from '@testing-library/user-event'
import { renderWithProviders } from '@/test/renderWithProviders'
import { PluginsPage } from '@/pages/PluginsPage'
import * as pluginsApi from '@/api/plugins'

vi.mock('@/api/plugins', () => ({
  listPlugins: vi.fn().mockResolvedValue([
    { name: 'secret-scanner', version: '2.1', enabled: true, status: 'ENABLED', category: 'discovery' },
  ]),
  getPlugin: vi.fn().mockResolvedValue({ name: 'secret-scanner', version: '2.1', enabled: true, status: 'ENABLED', category: 'discovery' }),
  enablePlugin: vi.fn().mockResolvedValue(undefined),
  disablePlugin: vi.fn().mockResolvedValue(undefined),
}))

describe('PluginsPage', () => {
  it('lists plugins and disables one as an ADMIN', async () => {
    renderWithProviders(<PluginsPage />, { route: '/plugins', role: 'ADMIN' })

    await waitFor(() => expect(screen.getByText('secret-scanner')).toBeInTheDocument())

    await userEvent.click(screen.getByRole('button', { name: 'Disable' }))
    expect(pluginsApi.disablePlugin).toHaveBeenCalledWith('secret-scanner')
  })

  it('disables the toggle button for a VIEWER role', async () => {
    renderWithProviders(<PluginsPage />, { route: '/plugins', role: 'VIEWER' })

    await waitFor(() => expect(screen.getByRole('button', { name: 'Disable' })).toBeDisabled())
  })
})
