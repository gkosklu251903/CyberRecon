import { Link, useParams } from 'react-router-dom'
import { Card } from '@/components/ui/Card'
import { Button } from '@/components/ui/Button'
import { Loader } from '@/components/ui/Loader'
import { SeverityBadge, StatusBadge } from '@/components/ui/Badge'
import { useScan } from '@/hooks/useScans'
import { scanReportDownloadUrl } from '@/api/scan'
import { formatDateTime } from '@/utils/format'

export function ScanDetailPage() {
  const { scanId } = useParams<{ scanId: string }>()
  const scanQuery = useScan(scanId)

  if (scanQuery.isLoading) return <Loader fullPage label="Loading scan" />
  if (!scanQuery.data) {
    return <p className="text-sm text-slate-500 dark:text-slate-400">Scan not found.</p>
  }

  const scan = scanQuery.data

  return (
    <div className="space-y-4">
      <div className="flex items-center justify-between flex-wrap gap-3">
        <div>
          <Link to="/scans" className="text-xs font-medium text-brand-600 dark:text-brand-400 hover:underline">
            ← All scans
          </Link>
          <h1 className="text-xl font-semibold text-slate-900 dark:text-white mt-1">{scan.target}</h1>
          <p className="text-sm text-slate-500 dark:text-slate-400">Started {formatDateTime(scan.created_at)}</p>
        </div>
        <div className="flex items-center gap-2">
          <StatusBadge status={scan.status} />
          <SeverityBadge severity={scan.risk_level} />
        </div>
      </div>

      {scan.progress && scan.status !== 'completed' && (
        <Card title="Progress">
          <div className="h-2 rounded-full bg-slate-200 dark:bg-slate-700 overflow-hidden mb-2">
            <div className="h-full bg-brand-500 transition-all" style={{ width: `${scan.progress.percent}%` }} />
          </div>
          <p className="text-sm text-slate-600 dark:text-slate-300">
            {scan.progress.label} ({scan.progress.percent}%)
          </p>
          {scan.error && <p className="text-sm text-critical mt-2">{scan.error}</p>}
        </Card>
      )}

      {scan.status === 'completed' && (
        <>
          <Card title="Reports">
            <div className="flex gap-2">
              {(['json', 'html', 'pdf'] as const).map((fmt) => (
                <a key={fmt} href={scanReportDownloadUrl(scan.id, fmt, true)} target="_blank" rel="noreferrer">
                  <Button variant="secondary" size="sm">
                    Download {fmt.toUpperCase()}
                  </Button>
                </a>
              ))}
            </div>
          </Card>

          {scan.summary && (
            <div className="grid md:grid-cols-2 gap-4">
              <Card title="Technologies">
                {scan.summary.technologies.length === 0 ? (
                  <p className="text-sm text-slate-500 dark:text-slate-400">None detected.</p>
                ) : (
                  <div className="flex flex-wrap gap-1.5">
                    {scan.summary.technologies.map((tech) => (
                      <span
                        key={tech}
                        className="text-xs rounded-full border border-border-light dark:border-border-dark px-2 py-0.5 text-slate-600 dark:text-slate-300"
                      >
                        {tech}
                      </span>
                    ))}
                  </div>
                )}
              </Card>
              <Card title="Open Ports">
                {scan.summary.open_ports.length === 0 ? (
                  <p className="text-sm text-slate-500 dark:text-slate-400">None detected.</p>
                ) : (
                  <div className="flex flex-wrap gap-1.5">
                    {scan.summary.open_ports.map((port) => (
                      <span
                        key={port}
                        className="text-xs font-mono rounded-md bg-slate-100 dark:bg-panel-dark-hover px-2 py-0.5 text-slate-700 dark:text-slate-200"
                      >
                        {port}
                      </span>
                    ))}
                  </div>
                )}
              </Card>
            </div>
          )}

          {scan.summary && scan.summary.findings.length > 0 && (
            <Card title="Findings">
              <ul className="divide-y divide-border-light dark:divide-border-dark">
                {scan.summary.findings.map((finding, index) => (
                  <li key={index} className="py-2.5 flex items-start justify-between gap-3">
                    <div className="min-w-0">
                      <p className="text-sm font-medium text-slate-900 dark:text-white">{finding.title ?? 'Finding'}</p>
                      {finding.description && (
                        <p className="text-xs text-slate-500 dark:text-slate-400 mt-0.5">{String(finding.description)}</p>
                      )}
                    </div>
                    <SeverityBadge severity={finding.severity} />
                  </li>
                ))}
              </ul>
            </Card>
          )}
        </>
      )}

      {scan.status === 'failed' && (
        <Card title="Error">
          <p className="text-sm text-critical">{scan.error ?? 'Scan failed for an unknown reason.'}</p>
        </Card>
      )}
    </div>
  )
}
