import { describe, expect, it, vi } from 'vitest'
import { screen } from '@testing-library/react'
import { renderWithProviders } from '@/test/renderWithProviders'
import { WorkflowPage } from '@/pages/WorkflowPage'

vi.mock('@/api/workflow', () => ({
  runWorkflow: vi.fn().mockResolvedValue({ target: 'example.com', status: 'started' }),
  getWorkflowStatus: vi.fn().mockRejectedValue(new Error('not found')),
  resumeWorkflow: vi.fn(),
  cancelWorkflow: vi.fn(),
}))

describe('WorkflowPage', () => {
  it('renders the run form and the step pipeline description', () => {
    renderWithProviders(<WorkflowPage />, { route: '/workflow' })

    expect(screen.getByText(/Recon → Technology → Secrets/)).toBeInTheDocument()
    expect(screen.getByRole('button', { name: 'Run' })).toBeInTheDocument()
  })

  it('disables run for a VIEWER role', () => {
    renderWithProviders(<WorkflowPage />, { route: '/workflow', role: 'VIEWER' })

    expect(screen.getByRole('button', { name: 'Run' })).toBeDisabled()
    expect(screen.getByText(/requires the ANALYST role/)).toBeInTheDocument()
  })
})
