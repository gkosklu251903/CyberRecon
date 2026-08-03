import { Bar } from 'react-chartjs-2'
import { chartChrome, SEQUENTIAL_BLUE } from '@/components/charts/chartSetup'
import type { Theme } from '@/store/themeStore'
import { useI18n } from '@/utils/i18n'

interface Props {
  labels: string[]
  counts: number[]
  theme: Theme
}

export function ScansPerDayChart({ labels, counts, theme }: Props) {
  const { t } = useI18n()
  const chrome = chartChrome(theme)

  return (
    <div>
      <h3 className="text-sm font-semibold text-slate-700 dark:text-slate-200 mb-3">{t('chart_scans_per_day')}</h3>
      <div className="h-56">
        <Bar
          data={{
            labels,
            datasets: [
              {
                data: counts,
                backgroundColor: theme === 'dark' ? SEQUENTIAL_BLUE.dark : SEQUENTIAL_BLUE.light,
                borderRadius: 4,
              },
            ],
          }}
          options={{
            responsive: true,
            maintainAspectRatio: false,
            color: chrome.ink,
            plugins: {
              legend: { display: false },
              tooltip: { enabled: true },
            },
            scales: {
              x: { grid: { display: false }, ticks: { color: chrome.mutedInk, maxRotation: 0 } },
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
