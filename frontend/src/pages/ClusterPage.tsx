import { Card, StatCard } from '@/components/ui/Card'
import { Button } from '@/components/ui/Button'
import { Table } from '@/components/ui/Table'
import type { Column } from '@/components/ui/Table'
import { Loader } from '@/components/ui/Loader'
import { Badge } from '@/components/ui/Badge'
import { useClusterStatus, useClusterWorkers, useRestartWorker } from '@/hooks/useCluster'
import type { ClusterWorker } from '@/types/api'
import { useAuthStore, hasAtLeastRole } from '@/store/authStore'
import { formatDateTime, formatPercent } from '@/utils/format'
import { useI18n } from '@/utils/i18n'

export function ClusterPage() {
  const { t } = useI18n()
  const role = useAuthStore((state) => state.role)
  const canRestart = hasAtLeastRole(role, 'ADMIN')
  const statusQuery = useClusterStatus()
  const workersQuery = useClusterWorkers()
  const restartWorker = useRestartWorker()

  const status = statusQuery.data

  const columns: Column<ClusterWorker>[] = [
    { header: 'Worker', accessor: (worker) => <span className="font-medium text-slate-900 dark:text-white">{worker.node_id}</span> },
    { header: 'Status', accessor: (worker) => <Badge tone={worker.status === 'ONLINE' ? 'success' : 'neutral'}>{worker.status}</Badge> },
    {
      header: 'Load',
      accessor: (worker) => (
        <div className="w-24">
          <div className="h-1.5 rounded-full bg-slate-200 dark:bg-slate-700 overflow-hidden">
            <div className="h-full bg-brand-500" style={{ width: `${Math.min(worker.load * 100, 100)}%` }} />
          </div>
          <span className="text-xs text-slate-500 dark:text-slate-400">{formatPercent(worker.load)}</span>
        </div>
      ),
    },
    { header: 'Current Task', accessor: (worker) => worker.running_task_ids[0] ?? '—' },
    { header: 'Completed', accessor: (worker) => worker.completed_tasks },
    { header: 'Failed', accessor: (worker) => worker.failed_tasks },
    { header: 'Last Heartbeat', accessor: (worker) => formatDateTime(worker.last_heartbeat_at) },
    {
      header: 'Actions',
      accessor: (worker) => (
        <Button size="sm" variant="secondary" disabled={!canRestart} onClick={() => restartWorker.mutate(worker.node_id)}>
          {t('action_restart')}
        </Button>
      ),
    },
  ]

  return (
    <div className="space-y-4">
      <div>
        <h1 className="text-xl font-semibold text-slate-900 dark:text-white">{t('nav_cluster')}</h1>
        <p className="text-sm text-slate-500 dark:text-slate-400">Distributed scan engine worker pool.</p>
      </div>

      <div className="grid grid-cols-2 lg:grid-cols-4 gap-4">
        <StatCard label="Workers" value={status?.workers ?? '—'} />
        <StatCard label="Online" value={status?.online ?? '—'} accent="var(--color-low)" />
        <StatCard label="Running Tasks" value={status?.running_tasks ?? '—'} accent="var(--color-info)" />
        <StatCard label="Failed Tasks" value={status?.failed_tasks ?? '—'} accent="var(--color-critical)" />
      </div>

      <Card title="Workers">
        {workersQuery.isLoading ? (
          <Loader />
        ) : (
          <Table
            columns={columns}
            rows={workersQuery.data ?? []}
            keyFn={(worker) => worker.node_id}
            emptyMessage="No workers registered."
          />
        )}
      </Card>
    </div>
  )
}
