import { describe, expect, it, vi } from 'vitest'
import { screen, waitFor } from '@testing-library/react'
import { renderWithProviders } from '@/test/renderWithProviders'
import { ReportsPage } from '@/pages/ReportsPage'

vi.mock('@/api/reports', () => ({
  listReports: vi.fn().mockResolvedValue([
    {
      id: 'scan-1',
      target: 'example.com',
      status: 'completed',
      risk_level: 'Critical',
      total_risk_score: 92,
      created_at: new Date().toISOString(),
      completed_at: new Date().toISOString(),
      error: null,
      report_json_path: '/tmp/report.json',
      report_html_path: '/tmp/report.html',
      report_pdf_path: '/tmp/report.pdf',
      summary: null,
    },
  ]),
  reportDownloadUrl: vi.fn().mockReturnValue('/reports/scan-1/download?fmt=html'),
}))

describe('ReportsPage', () => {
  it('lists completed reports with download links', async () => {
    renderWithProviders(<ReportsPage />, { route: '/reports' })

    await waitFor(() => expect(screen.getByText('example.com')).toBeInTheDocument())
    expect(screen.getByText('92')).toBeInTheDocument()
    expect(screen.getByRole('link', { name: 'HTML' })).toHaveAttribute('href', '/reports/scan-1/download?fmt=html')
  })
})
