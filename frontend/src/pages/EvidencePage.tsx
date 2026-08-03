import { useMemo, useState } from 'react'
import { Card } from '@/components/ui/Card'
import { Table } from '@/components/ui/Table'
import type { Column } from '@/components/ui/Table'
import { Loader } from '@/components/ui/Loader'
import { Badge, SeverityBadge } from '@/components/ui/Badge'
import { useEvidence } from '@/hooks/useEvidence'
import { confidenceBucket } from '@/api/evidence'
import type { EvidenceRow } from '@/types/api'
import { formatDateTime, formatPercent } from '@/utils/format'
import { useI18n } from '@/utils/i18n'

const CONFIDENCE_TONE = { LOW: 'neutral', MEDIUM: 'medium', HIGH: 'high' } as const

export function EvidencePage() {
  const { t } = useI18n()
  const { data, isLoading } = useEvidence()
  const rows = data ?? []

  const [typeFilter, setTypeFilter] = useState('ALL')
  const [confidenceFilter, setConfidenceFilter] = useState('ALL')
  const [severityFilter, setSeverityFilter] = useState('ALL')

  const types = useMemo(() => Array.from(new Set(rows.map((row) => row.type))).sort(), [rows])
  const severities = useMemo(
    () => Array.from(new Set(rows.map((row) => row.severity).filter(Boolean))).sort() as string[],
    [rows],
  )

  const filtered = rows.filter((row) => {
    if (typeFilter !== 'ALL' && row.type !== typeFilter) return false
    if (confidenceFilter !== 'ALL' && confidenceBucket(row.confidence) !== confidenceFilter) return false
    if (severityFilter !== 'ALL' && row.severity !== severityFilter) return false
    return true
  })

  const columns: Column<EvidenceRow>[] = [
    { header: 'Type', accessor: (row) => <Badge tone="info">{row.type}</Badge> },
    {
      header: 'Description',
      accessor: (row) => (
        <div className="max-w-sm">
          <p className="text-sm text-slate-800 dark:text-slate-100">{row.description}</p>
          <p className="text-xs text-slate-500 dark:text-slate-400 truncate">{row.location}</p>
        </div>
      ),
    },
    { header: 'Target', accessor: (row) => row.target },
    { header: 'Source', accessor: (row) => row.source },
    {
      header: 'Confidence',
      accessor: (row) => <Badge tone={CONFIDENCE_TONE[confidenceBucket(row.confidence)]}>{formatPercent(row.confidence)}</Badge>,
    },
    { header: 'Severity', accessor: (row) => <SeverityBadge severity={row.severity} /> },
    { header: 'Detected', accessor: (row) => formatDateTime(row.timestamp ?? row.created_at) },
  ]

  return (
    <div className="space-y-4">
      <div>
        <h1 className="text-xl font-semibold text-slate-900 dark:text-white">{t('nav_evidence')}</h1>
        <p className="text-sm text-slate-500 dark:text-slate-400">
          Every evidence item collected across completed scans (recon, secrets, vulnerabilities, flags, …).
        </p>
      </div>

      <Card>
        <div className="flex flex-wrap gap-3 mb-4">
          <FilterSelect label="Type" value={typeFilter} onChange={setTypeFilter} options={types} />
          <FilterSelect label="Confidence" value={confidenceFilter} onChange={setConfidenceFilter} options={['LOW', 'MEDIUM', 'HIGH']} />
          <FilterSelect label="Severity" value={severityFilter} onChange={setSeverityFilter} options={severities} />
        </div>

        {isLoading ? (
          <Loader label="Loading evidence" />
        ) : (
          <Table columns={columns} rows={filtered} keyFn={(row) => `${row.scan_id}-${row.id}`} emptyMessage="No evidence collected yet." />
        )}
      </Card>
    </div>
  )
}

function FilterSelect({
  label,
  value,
  onChange,
  options,
}: {
  label: string
  value: string
  onChange: (value: string) => void
  options: string[]
}) {
  return (
    <label className="text-sm text-slate-600 dark:text-slate-300 flex items-center gap-2">
      {label}
      <select
        value={value}
        onChange={(event) => onChange(event.target.value)}
        className="focus-ring rounded-lg border border-border-light dark:border-border-dark bg-transparent px-2 py-1.5 text-sm"
      >
        <option value="ALL">All</option>
        {options.map((option) => (
          <option key={option} value={option}>
            {option}
          </option>
        ))}
      </select>
    </label>
  )
}
