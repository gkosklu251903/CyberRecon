import { useState } from 'react'
import { useForm } from 'react-hook-form'
import { Link, useSearchParams } from 'react-router-dom'
import { Card } from '@/components/ui/Card'
import { Button } from '@/components/ui/Button'
import { Modal } from '@/components/ui/Modal'
import { Table } from '@/components/ui/Table'
import type { Column } from '@/components/ui/Table'
import { StatusBadge, SeverityBadge } from '@/components/ui/Badge'
import { Loader } from '@/components/ui/Loader'
import { useCreateScan, useDeleteScan, useScans } from '@/hooks/useScans'
import { scanReportDownloadUrl } from '@/api/scan'
import type { CreateScanPayload } from '@/api/scan'
import type { Scan } from '@/types/api'
import { formatDateTime, formatDuration } from '@/utils/format'
import { useI18n } from '@/utils/i18n'

const ACTIVE_STATUSES = new Set(['queued', 'running'])

function durationSeconds(scan: Scan): number | null {
  if (!scan.created_at) return null
  const start = new Date(scan.created_at).getTime()
  const end = scan.completed_at ? new Date(scan.completed_at).getTime() : Date.now()
  return (end - start) / 1000
}

export function ScansPage() {
  const { t } = useI18n()
  const [searchParams, setSearchParams] = useSearchParams()
  const query = searchParams.get('q') ?? ''
  const scansQuery = useScans(query || undefined)
  const deleteScan = useDeleteScan()
  const [isNewScanOpen, setNewScanOpen] = useState(false)

  const columns: Column<Scan>[] = [
    {
      header: 'Target',
      accessor: (scan) => (
        <Link to={`/scans/${scan.id}`} className="font-medium text-slate-900 dark:text-white hover:text-brand-600">
          {scan.target}
        </Link>
      ),
    },
    { header: 'Status', accessor: (scan) => <StatusBadge status={scan.status} /> },
    { header: 'Risk', accessor: (scan) => <SeverityBadge severity={scan.risk_level} /> },
    {
      header: 'Progress',
      accessor: (scan) =>
        scan.progress ? (
          <div className="w-28">
            <div className="h-1.5 rounded-full bg-slate-200 dark:bg-slate-700 overflow-hidden">
              <div className="h-full bg-brand-500" style={{ width: `${scan.progress.percent}%` }} />
            </div>
            <span className="text-xs text-slate-500 dark:text-slate-400">{scan.progress.label}</span>
          </div>
        ) : (
          '—'
        ),
    },
    { header: 'Started', accessor: (scan) => formatDateTime(scan.created_at) },
    { header: 'Duration', accessor: (scan) => formatDuration(durationSeconds(scan)) },
    {
      header: 'Actions',
      accessor: (scan) => (
        <div className="flex items-center gap-2">
          <Link to={`/scans/${scan.id}`} className="text-xs font-medium text-brand-600 dark:text-brand-400 hover:underline">
            {t('action_view')}
          </Link>
          <button
            onClick={() => deleteScan.mutate(scan.id)}
            className="text-xs font-medium text-critical hover:underline"
          >
            {ACTIVE_STATUSES.has(scan.status) ? t('action_cancel') : 'Delete'}
          </button>
          {scan.status === 'completed' && (
            <a
              href={scanReportDownloadUrl(scan.id, 'html')}
              target="_blank"
              rel="noreferrer"
              className="text-xs font-medium text-slate-600 dark:text-slate-300 hover:underline"
            >
              {t('action_report')}
            </a>
          )}
        </div>
      ),
    },
  ]

  return (
    <div className="space-y-4">
      <div className="flex items-center justify-between gap-3 flex-wrap">
        <div>
          <h1 className="text-xl font-semibold text-slate-900 dark:text-white">{t('nav_scans')}</h1>
          <p className="text-sm text-slate-500 dark:text-slate-400">Every scan CyberRecon has run or is running.</p>
        </div>
        <div className="flex items-center gap-2">
          <input
            value={query}
            onChange={(event) => setSearchParams(event.target.value ? { q: event.target.value } : {})}
            placeholder="Filter by target..."
            className="focus-ring rounded-lg border border-border-light dark:border-border-dark bg-transparent px-3 py-2 text-sm w-48"
          />
          <Button onClick={() => setNewScanOpen(true)}>{t('action_new_scan')}</Button>
        </div>
      </div>

      <Card>
        {scansQuery.isLoading ? (
          <Loader />
        ) : (
          <Table columns={columns} rows={scansQuery.data ?? []} keyFn={(scan) => scan.id} emptyMessage="No scans found." />
        )}
      </Card>

      <NewScanModal isOpen={isNewScanOpen} onClose={() => setNewScanOpen(false)} />
    </div>
  )
}

interface NewScanFormValues {
  target: string
  profile: string
  ports: string
  port_range: string
}

function NewScanModal({ isOpen, onClose }: { isOpen: boolean; onClose: () => void }) {
  const { t } = useI18n()
  const createScan = useCreateScan()
  const { register, handleSubmit, reset } = useForm<NewScanFormValues>({
    defaultValues: { target: '', profile: '', ports: '', port_range: '' },
  })

  const onSubmit = (values: NewScanFormValues) => {
    const payload: CreateScanPayload = { target: values.target.trim() }
    if (values.profile.trim()) payload.profile = values.profile.trim()
    if (values.ports.trim()) payload.ports = values.ports.trim()
    if (values.port_range.trim()) payload.port_range = values.port_range.trim()
    createScan.mutate(payload, {
      onSuccess: () => {
        reset()
        onClose()
      },
    })
  }

  return (
    <Modal isOpen={isOpen} onClose={onClose} title={t('action_new_scan')}>
      <form onSubmit={handleSubmit(onSubmit)} className="space-y-3">
        <div>
          <label htmlFor="scan-target" className="block text-sm font-medium text-slate-700 dark:text-slate-300 mb-1">
            Target
          </label>
          <input
            id="scan-target"
            {...register('target', { required: true })}
            placeholder="example.com"
            autoFocus
            className="focus-ring w-full rounded-lg border border-border-light dark:border-border-dark bg-transparent px-3 py-2 text-sm"
          />
        </div>
        <div>
          <label htmlFor="scan-profile" className="block text-sm font-medium text-slate-700 dark:text-slate-300 mb-1">
            Profile (optional)
          </label>
          <input
            id="scan-profile"
            {...register('profile')}
            placeholder="default"
            className="focus-ring w-full rounded-lg border border-border-light dark:border-border-dark bg-transparent px-3 py-2 text-sm"
          />
        </div>
        <div className="grid grid-cols-2 gap-3">
          <div>
            <label htmlFor="scan-ports" className="block text-sm font-medium text-slate-700 dark:text-slate-300 mb-1">
              Ports
            </label>
            <input
              id="scan-ports"
              {...register('ports')}
              placeholder="80,443"
              className="focus-ring w-full rounded-lg border border-border-light dark:border-border-dark bg-transparent px-3 py-2 text-sm"
            />
          </div>
          <div>
            <label htmlFor="scan-port-range" className="block text-sm font-medium text-slate-700 dark:text-slate-300 mb-1">
              Port range
            </label>
            <input
              id="scan-port-range"
              {...register('port_range')}
              placeholder="1-1024"
              className="focus-ring w-full rounded-lg border border-border-light dark:border-border-dark bg-transparent px-3 py-2 text-sm"
            />
          </div>
        </div>
        <Button type="submit" className="w-full" isLoading={createScan.isPending}>
          {t('action_start_scan')}
        </Button>
      </form>
    </Modal>
  )
}
