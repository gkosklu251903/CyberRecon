import { describe, expect, it, vi } from 'vitest'
import { screen, waitFor } from '@testing-library/react'
import userEvent from '@testing-library/user-event'
import { renderWithProviders } from '@/test/renderWithProviders'
import { ScansPage } from '@/pages/ScansPage'

vi.mock('@/api/scan', () => ({
  listScans: vi.fn().mockResolvedValue([
    {
      id: 'scan-1',
      target: 'example.com',
      status: 'running',
      risk_level: null,
      total_risk_score: null,
      created_at: new Date().toISOString(),
      completed_at: null,
      error: null,
      report_json_path: null,
      report_html_path: null,
      report_pdf_path: null,
      summary: null,
      progress: { stage: 'ports', label: 'Port/service scanning', percent: 50 },
    },
  ]),
  createScan: vi.fn().mockResolvedValue({ id: 'scan-2', status: 'queued' }),
  deleteScan: vi.fn().mockResolvedValue({ id: 'scan-1', status: 'cancelled' }),
  scanReportDownloadUrl: vi.fn().mockReturnValue('/api/scan/scan-1/report/html'),
}))

describe('ScansPage', () => {
  it('lists scans and opens the new scan modal', async () => {
    renderWithProviders(<ScansPage />, { route: '/scans' })

    await waitFor(() => expect(screen.getByText('example.com')).toBeInTheDocument())
    expect(screen.getByText('Port/service scanning')).toBeInTheDocument()

    await userEvent.click(screen.getByRole('button', { name: /new scan/i }))
    expect(screen.getByLabelText('Target')).toBeInTheDocument()
  })
})
