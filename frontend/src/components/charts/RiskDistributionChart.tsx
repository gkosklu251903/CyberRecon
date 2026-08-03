import { Bar } from 'react-chartjs-2'
import { chartChrome, SEVERITY_COLORS, valueLabelPlugin } from '@/components/charts/chartSetup'
import type { Theme } from '@/store/themeStore'
import { useI18n } from '@/utils/i18n'

interface Props {
  counts: Record<'Critical' | 'High' | 'Medium' | 'Low', number>
  theme: Theme
}

const ORDER: Array<'Critical' | 'High' | 'Medium' | 'Low'> = ['Critical', 'High', 'Medium', 'Low']

export function RiskDistributionChart({ counts, theme }: Props) {
  const { t } = useI18n()
  const chrome = chartChrome(theme)

  return (
    <div>
      <h3 className="text-sm font-semibold text-slate-700 dark:text-slate-200 mb-3">{t('chart_risk_distribution')}</h3>
      <div className="h-56">
        <Bar
          plugins={[valueLabelPlugin]}
          data={{
            labels: ORDER,
            datasets: [
              {
                data: ORDER.map((level) => counts[level] ?? 0),
                backgroundColor: ORDER.map((level) => SEVERITY_COLORS[level]),
                borderRadius: 4,
                barThickness: 36,
              },
            ],
          }}
          options={{
            responsive: true,
            maintainAspectRatio: false,
            color: chrome.ink,
            layout: { padding: { top: 20 } },
            plugins: {
              legend: { display: false },
              tooltip: { enabled: true },
            },
            scales: {
              x: { grid: { display: false }, ticks: { color: chrome.mutedInk } },
              y: {
                beginAtZero: true,
                grid: { color: chrome.gridline },
                ticks: { color: chrome.mutedInk, precision: 0 },
              },
            },
          }}
        />
      </div>
    </div>
  )
}
