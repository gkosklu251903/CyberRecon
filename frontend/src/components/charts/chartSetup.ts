import { BarController, BarElement, CategoryScale, Chart as ChartJS, Legend, LinearScale, Tooltip } from 'chart.js'

ChartJS.register(BarController, BarElement, CategoryScale, LinearScale, Tooltip, Legend)

// Status palette (fixed, never themed) - dataviz skill's references/palette.md.
export const STATUS_COLORS = {
  good: '#0ca30c',
  warning: '#fab219',
  serious: '#ec835a',
  critical: '#d03b3b',
} as const

export const SEVERITY_COLORS: Record<'Critical' | 'High' | 'Medium' | 'Low', string> = {
  Critical: STATUS_COLORS.critical,
  High: STATUS_COLORS.serious,
  Medium: STATUS_COLORS.warning,
  Low: STATUS_COLORS.good,
}

// Sequential single hue (blue), step 400/450 - dataviz skill's references/palette.md.
export const SEQUENTIAL_BLUE = { light: '#2a78d6', dark: '#3987e5' }

export interface ChartChrome {
  ink: string
  mutedInk: string
  gridline: string
}

export function chartChrome(theme: 'dark' | 'light'): ChartChrome {
  return theme === 'dark'
    ? { ink: '#ffffff', mutedInk: '#898781', gridline: '#2c2c2a' }
    : { ink: '#0b0b0b', mutedInk: '#898781', gridline: '#e1e0d9' }
}

// Draws each bar's value above it - the "relief rule" mitigation for status colors
// (warning/serious) that fall below 3:1 contrast on the light surface.
export const valueLabelPlugin = {
  id: 'valueLabel',
  afterDatasetsDraw(chart: ChartJS) {
    const { ctx } = chart
    const meta = chart.getDatasetMeta(0)
    ctx.save()
    ctx.fillStyle = (chart.options.color as string) || '#0b0b0b'
    ctx.font = '600 12px system-ui, sans-serif'
    ctx.textAlign = 'center'
    meta.data.forEach((element, index) => {
      const raw = chart.data.datasets[0].data[index]
      const value = typeof raw === 'number' ? raw : 0
      if (value <= 0) return
      const pos = element.tooltipPosition(true)
      ctx.fillText(String(value), pos.x ?? 0, (pos.y ?? 0) - 6)
    })
    ctx.restore()
  },
}
