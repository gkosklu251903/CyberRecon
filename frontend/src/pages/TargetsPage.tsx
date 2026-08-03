import { useMemo } from 'react'
import { Link } from 'react-router-dom'
import { Card } from '@/components/ui/Card'
import { Table } from '@/components/ui/Table'
import type { Column } from '@/components/ui/Table'
import { Loader } from '@/components/ui/Loader'
import { SeverityBadge } from '@/components/ui/Badge'
import { useScans } from '@/hooks/useScans'
import type { Scan } from '@/types/api'
import { formatDateTime } from '@/utils/format'
import { useI18n } from '@/utils/i18n'

// No dedicated /targets endpoint exists on the backend - a target is simply the
// distinct set of hosts every scan row already names (dashboard/store.py's `scans`
// table has no separate targets table), so this view derives it client-side.
interface TargetRow {
  target: string
  scanCount: number
  lastScan: Scan
  worstRisk: string | null
}

const RISK_RANK: Record<string, number> = { Critical: 0, High: 1, Medium: 2, Low: 3 }

function deriveTargets(scans: Scan[]): TargetRow[] {
  const byTarget = new Map<string, Scan[]>()
  for (const scan of scans) {
    const list = byTarget.get(scan.target) ?? []
    list.push(scan)
    byTarget.set(scan.target, list)
  }
  return Array.from(byTarget.entries()).map(([target, list]) => {
    const sorted = [...list].sort((a, b) => (a.created_at < b.created_at ? 1 : -1))
    const worstRisk = list.reduce<string | null>((worst, scan) => {
      if (!scan.risk_level) return worst
      if (!worst || (RISK_RANK[scan.risk_level] ?? 9) < (RISK_RANK[worst] ?? 9)) return scan.risk_level
      return worst
    }, null)
    return { target, scanCount: list.length, lastScan: sorted[0], worstRisk }
  })
}

export function TargetsPage() {
  const { t } = useI18n()
  const scansQuery = useScans()
  const targets = useMemo(() => deriveTargets(scansQuery.data ?? []), [scansQuery.data])

  const columns: Column<TargetRow>[] = [
    {
      header: 'Target',
      accessor: (row) => (
        <Link
          to={`/scans?q=${encodeURIComponent(row.target)}`}
          className="font-medium text-slate-900 dark:text-white hover:text-brand-600"
        >
          {row.target}
        </Link>
      ),
    },
    { header: 'Scans', accessor: (row) => row.scanCount },
    { header: 'Worst Risk', accessor: (row) => <SeverityBadge severity={row.worstRisk} /> },
    { header: 'Last Scan', accessor: (row) => formatDateTime(row.lastScan?.created_at) },
  ]

  return (
    <div className="space-y-4">
      <div>
        <h1 className="text-xl font-semibold text-slate-900 dark:text-white">{t('nav_targets')}</h1>
        <p className="text-sm text-slate-500 dark:text-slate-400">Every distinct target CyberRecon has scanned.</p>
      </div>
      <Card>
        {scansQuery.isLoading ? (
          <Loader />
        ) : (
          <Table columns={columns} rows={targets} keyFn={(row) => row.target} emptyMessage="No targets yet." />
        )}
      </Card>
    </div>
  )
}
