import type { ReactNode } from 'react'
import clsx from 'clsx'

interface CardProps {
  children: ReactNode
  className?: string
  title?: string
  action?: ReactNode
}

export function Card({ children, className, title, action }: CardProps) {
  return (
    <div className={clsx('card-surface p-5', className)}>
      {(title || action) && (
        <div className="flex items-center justify-between mb-4">
          {title && <h2 className="text-sm font-semibold text-slate-700 dark:text-slate-200">{title}</h2>}
          {action}
        </div>
      )}
      {children}
    </div>
  )
}

interface StatCardProps {
  label: string
  value: ReactNode
  icon?: ReactNode
  accent?: string
}

export function StatCard({ label, value, icon, accent }: StatCardProps) {
  return (
    <div className="card-surface p-4 flex items-center gap-3">
      {icon && (
        <div
          className="size-10 shrink-0 rounded-lg flex items-center justify-center text-white"
          style={{ background: accent ?? 'var(--color-brand-600)' }}
        >
          {icon}
        </div>
      )}
      <div className="min-w-0">
        <p className="text-xs font-medium text-slate-500 dark:text-slate-400 truncate">{label}</p>
        <p className="text-xl font-semibold text-slate-900 dark:text-white tabular-nums">{value}</p>
      </div>
    </div>
  )
}
