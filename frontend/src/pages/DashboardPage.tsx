import { useMemo } from 'react'
import { Link } from 'react-router-dom'
import { Card, StatCard } from '@/components/ui/Card'
import { Loader } from '@/components/ui/Loader'
import { StatusBadge, SeverityBadge } from '@/components/ui/Badge'
import { RiskDistributionChart } from '@/components/charts/RiskDistributionChart'
import { ScansPerDayChart } from '@/components/charts/ScansPerDayChart'
import { ClusterIcon, PluginIcon, ReportIcon, ScanIcon } from '@/components/icons'
import { useStats, useScans } from '@/hooks/useScans'
import { useClusterStatus } from '@/hooks/useCluster'
import { usePlugins } from '@/hooks/usePlugins'
import { useReports } from '@/hooks/useReports'
import { useThemeStore } from '@/store/themeStore'
import { formatDateTime } from '@/utils/format'
import { useI18n } from '@/utils/i18n'

function lastNDays(n: number): string[] {
  const days: string[] = []
  for (let i = n - 1; i >= 0; i -= 1) {
    const date = new Date()
    date.setDate(date.getDate() - i)
    days.push(date.toISOString().slice(0, 10))
  }
  return days
}

export function DashboardPage() {
  const { t } = useI18n()
  const theme = useThemeStore((state) => state.theme)
  const statsQuery = useStats()
  const scansQuery = useScans()
  const clusterQuery = useClusterStatus()
  const pluginsQuery = usePlugins()
  const reportsQuery = useReports()

  const scansPerDay = useMemo(() => {
    const days = lastNDays(7)
    const counts = Object.fromEntries(days.map((day) => [day, 0])) as Record<string, number>
    for (const scan of scansQuery.data ?? []) {
      const day = scan.created_at?.slice(0, 10)
      if (day && day in counts) counts[day] += 1
    }
    return {
      labels: days.map((day) => day.slice(5)),
      counts: days.map((day) => counts[day]),
    }
  }, [scansQuery.data])

  if (statsQuery.isLoading) return <Loader fullPage label="Loading dashboard" />

  const stats = statsQuery.data
  const recentScans = (scansQuery.data ?? []).slice(0, 6)

  return (
    <div className="space-y-6">
      <div>
        <h1 className="text-xl font-semibold text-slate-900 dark:text-white">{t('nav_dashboard')}</h1>
        <p className="text-sm text-slate-500 dark:text-slate-400">CyberRecon operations at a glance.</p>
      </div>

      <div className="grid grid-cols-2 lg:grid-cols-4 gap-4">
        <StatCard
          label={t('card_active_scans')}
          value={stats?.active_count ?? 0}
          icon={<ScanIcon className="size-5" />}
          accent="var(--color-info)"
        />
        <StatCard
          label={t('card_workers')}
          value={clusterQuery.data?.workers ?? '—'}
          icon={<ClusterIcon className="size-5" />}
          accent="var(--color-brand-600)"
        />
        <StatCard
          label={t('card_plugins')}
          value={pluginsQuery.data?.length ?? '—'}
          icon={<PluginIcon className="size-5" />}
          accent="var(--color-low)"
        />
        <StatCard
          label={t('card_reports')}
          value={reportsQuery.data?.length ?? '—'}
          icon={<ReportIcon className="size-5" />}
          accent="var(--color-medium)"
        />
      </div>

      <div className="grid lg:grid-cols-2 gap-4">
        <Card>
          {stats && <RiskDistributionChart counts={stats.severity_counts} theme={theme} />}
        </Card>
        <Card>
          <ScansPerDayChart labels={scansPerDay.labels} counts={scansPerDay.counts} theme={theme} />
        </Card>
      </div>

      <Card
        title="Recent Scans"
        action={
          <Link to="/scans" className="text-xs font-medium text-brand-600 dark:text-brand-400 hover:underline">
            View all
          </Link>
        }
      >
        {recentScans.length === 0 ? (
          <p className="text-sm text-slate-500 dark:text-slate-400 py-4">No scans yet — start one from the Scans page.</p>
        ) : (
          <ul className="divide-y divide-border-light dark:divide-border-dark">
            {recentScans.map((scan) => (
              <li key={scan.id} className="py-2.5 flex items-center justify-between gap-3">
                <Link to={`/scans/${scan.id}`} className="min-w-0 flex-1">
                  <p className="text-sm font-medium text-slate-900 dark:text-white truncate">{scan.target}</p>
                  <p className="text-xs text-slate-500 dark:text-slate-400">{formatDateTime(scan.created_at)}</p>
                </Link>
                <SeverityBadge severity={scan.risk_level} />
                <StatusBadge status={scan.status} />
              </li>
            ))}
          </ul>
        )}
      </Card>
    </div>
  )
}
