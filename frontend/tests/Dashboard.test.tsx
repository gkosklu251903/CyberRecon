import { describe, expect, it, vi } from 'vitest'
import { screen, waitFor } from '@testing-library/react'
import { renderWithProviders } from '@/test/renderWithProviders'
import { DashboardPage } from '@/pages/DashboardPage'

vi.mock('react-chartjs-2', () => ({
  Bar: () => <div data-testid="chart-mock" />,
}))

vi.mock('@/api/scan', () => ({
  getStats: vi.fn().mockResolvedValue({
    targets_scanned: 3,
    severity_counts: { Critical: 1, High: 2, Medium: 0, Low: 1 },
    latest_scan: null,
    active_count: 1,
  }),
  listScans: vi.fn().mockResolvedValue([
    { id: 'scan-1', target: 'example.com', status: 'completed', risk_level: 'High', created_at: new Date().toISOString(), completed_at: null, total_risk_score: 40, error: null, report_json_path: null, report_html_path: null, report_pdf_path: null, summary: null },
  ]),
}))

vi.mock('@/api/cluster', () => ({
  getClusterStatus: vi.fn().mockResolvedValue({ workers: 3, online: 3, offline: 0, tasks: 0, pending_tasks: 0, running_tasks: 0, completed_tasks: 0, failed_tasks: 0 }),
}))

vi.mock('@/api/plugins', () => ({
  listPlugins: vi.fn().mockResolvedValue([
    { name: 'demo', version: '1.0', enabled: true, status: 'ENABLED', category: 'core' },
    { name: 'demo-2', version: '1.0', enabled: false, status: 'DISABLED', category: 'core' },
  ]),
}))

vi.mock('@/api/reports', () => ({
  listReports: vi.fn().mockResolvedValue([]),
}))

describe('DashboardPage', () => {
  it('renders stat cards populated from the API', async () => {
    renderWithProviders(<DashboardPage />)

    await waitFor(() => expect(screen.getByText('example.com')).toBeInTheDocument())
    expect(screen.getByText('1')).toBeInTheDocument() // active scans card
    expect(screen.getByText('3')).toBeInTheDocument() // workers card
  })
})
