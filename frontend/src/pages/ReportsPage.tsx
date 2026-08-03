import { Link } from 'react-router-dom'
import { Card } from '@/components/ui/Card'
import { Button } from '@/components/ui/Button'
import { Table } from '@/components/ui/Table'
import type { Column } from '@/components/ui/Table'
import { Loader } from '@/components/ui/Loader'
import { SeverityBadge } from '@/components/ui/Badge'
import { useReports } from '@/hooks/useReports'
import { reportDownloadUrl } from '@/api/reports'
import type { Scan } from '@/types/api'
import { formatDateTime } from '@/utils/format'
import { useI18n } from '@/utils/i18n'

export function ReportsPage() {
  const { t } = useI18n()
  const reportsQuery = useReports()

  const columns: Column<Scan>[] = [
    {
      header: 'Report',
      accessor: (scan) => (
        <Link to={`/scans/${scan.id}`} className="font-medium text-slate-900 dark:text-white hover:text-brand-600">
          {scan.target}
        </Link>
      ),
    },
    { header: 'Risk', accessor: (scan) => <SeverityBadge severity={scan.risk_level} /> },
    { header: 'Score', accessor: (scan) => scan.total_risk_score ?? '—' },
    { header: 'Date', accessor: (scan) => formatDateTime(scan.completed_at ?? scan.created_at) },
    {
      header: 'Download',
      accessor: (scan) => (
        <div className="flex gap-2">
          {(['json', 'html', 'pdf'] as const).map((fmt) => (
            <a key={fmt} href={reportDownloadUrl(scan.id, fmt)} target="_blank" rel="noreferrer">
              <Button variant="ghost" size="sm">
                {fmt.toUpperCase()}
              </Button>
            </a>
          ))}
        </div>
      ),
    },
  ]

  return (
    <div className="space-y-4">
      <div>
        <h1 className="text-xl font-semibold text-slate-900 dark:text-white">{t('nav_reports')}</h1>
        <p className="text-sm text-slate-500 dark:text-slate-400">Every completed scan produces a downloadable report.</p>
      </div>
      <Card>
        {reportsQuery.isLoading ? (
          <Loader />
        ) : (
          <Table columns={columns} rows={reportsQuery.data ?? []} keyFn={(scan) => scan.id} emptyMessage="No reports yet." />
        )}
      </Card>
    </div>
  )
}
