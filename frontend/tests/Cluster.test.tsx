import { describe, expect, it, vi } from 'vitest'
import { screen, waitFor } from '@testing-library/react'
import { renderWithProviders } from '@/test/renderWithProviders'
import { ClusterPage } from '@/pages/ClusterPage'

vi.mock('@/api/cluster', () => ({
  getClusterStatus: vi.fn().mockResolvedValue({
    workers: 4,
    online: 3,
    offline: 1,
    tasks: 10,
    pending_tasks: 2,
    running_tasks: 1,
    completed_tasks: 6,
    failed_tasks: 1,
  }),
  listClusterWorkers: vi.fn().mockResolvedValue([
    {
      node_id: 'worker-1',
      status: 'ONLINE',
      max_concurrent_tasks: 2,
      registered_at: new Date().toISOString(),
      last_heartbeat_at: new Date().toISOString(),
      running_task_ids: ['task-9'],
      completed_tasks: 5,
      failed_tasks: 0,
      load: 0.5,
    },
  ]),
  restartWorker: vi.fn(),
}))

describe('ClusterPage', () => {
  it('renders cluster status and the worker table', async () => {
    renderWithProviders(<ClusterPage />, { route: '/cluster' })

    await waitFor(() => expect(screen.getByText('worker-1')).toBeInTheDocument())
    expect(screen.getByText('task-9')).toBeInTheDocument()
    expect(screen.getByText('ONLINE')).toBeInTheDocument()
  })
})
