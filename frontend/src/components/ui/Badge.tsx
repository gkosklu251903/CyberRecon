import type { ReactNode } from 'react'
import clsx from 'clsx'

type Tone = 'critical' | 'high' | 'medium' | 'low' | 'info' | 'neutral' | 'success'

const TONE_CLASSES: Record<Tone, string> = {
  critical: 'bg-critical/10 text-critical border-critical/30',
  high: 'bg-high/10 text-high border-high/30',
  medium: 'bg-medium/10 text-medium border-medium/30',
  low: 'bg-low/10 text-low border-low/30',
  info: 'bg-info/10 text-info border-info/30',
  success: 'bg-low/10 text-low border-low/30',
  neutral: 'bg-slate-500/10 text-slate-500 dark:text-slate-400 border-slate-500/20',
}

const SEVERITY_TONE: Record<string, Tone> = {
  Critical: 'critical',
  High: 'high',
  Medium: 'medium',
  Low: 'low',
  Info: 'info',
}

const STATUS_TONE: Record<string, Tone> = {
  queued: 'neutral',
  running: 'info',
  completed: 'success',
  failed: 'critical',
  cancelled: 'neutral',
  COMPLETED: 'success',
  RUNNING: 'info',
  FAILED: 'critical',
  SKIPPED: 'neutral',
  CANCELLED: 'neutral',
  NOT_STARTED: 'neutral',
  ONLINE: 'success',
  OFFLINE: 'neutral',
  ENABLED: 'success',
  DISABLED: 'neutral',
}

interface BadgeProps {
  children: ReactNode
  tone?: Tone
  className?: string
}

export function Badge({ children, tone = 'neutral', className }: BadgeProps) {
  return (
    <span
      className={clsx(
        'inline-flex items-center gap-1 rounded-full border px-2 py-0.5 text-xs font-medium whitespace-nowrap',
        TONE_CLASSES[tone],
        className,
      )}
    >
      {children}
    </span>
  )
}

export function SeverityBadge({ severity }: { severity?: string | null }) {
  if (!severity) return <Badge tone="neutral">Unknown</Badge>
  return <Badge tone={SEVERITY_TONE[severity] ?? 'neutral'}>{severity}</Badge>
}

export function StatusBadge({ status }: { status: string }) {
  return <Badge tone={STATUS_TONE[status] ?? 'neutral'}>{status}</Badge>
}
