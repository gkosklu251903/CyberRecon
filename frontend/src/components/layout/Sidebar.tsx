import { NavLink } from 'react-router-dom'
import clsx from 'clsx'
import {
  ClusterIcon,
  DashboardIcon,
  EvidenceIcon,
  PluginIcon,
  ReportIcon,
  ScanIcon,
  SettingsIcon,
  TargetIcon,
  WorkflowIcon,
} from '@/components/icons'
import { useI18n } from '@/utils/i18n'
import type { TranslationKey } from '@/utils/i18n'

const NAV_ITEMS = [
  { to: '/', labelKey: 'nav_dashboard' as TranslationKey, icon: DashboardIcon, end: true },
  { to: '/scans', labelKey: 'nav_scans' as TranslationKey, icon: ScanIcon },
  { to: '/targets', labelKey: 'nav_targets' as TranslationKey, icon: TargetIcon },
  { to: '/evidence', labelKey: 'nav_evidence' as TranslationKey, icon: EvidenceIcon },
  { to: '/reports', labelKey: 'nav_reports' as TranslationKey, icon: ReportIcon },
  { to: '/workflow', labelKey: 'nav_workflow' as TranslationKey, icon: WorkflowIcon },
  { to: '/plugins', labelKey: 'nav_plugins' as TranslationKey, icon: PluginIcon },
  { to: '/cluster', labelKey: 'nav_cluster' as TranslationKey, icon: ClusterIcon },
  { to: '/settings', labelKey: 'nav_settings' as TranslationKey, icon: SettingsIcon },
]

export function Sidebar({ onNavigate }: { onNavigate?: () => void }) {
  const { t } = useI18n()

  return (
    <aside className="flex h-full w-64 shrink-0 flex-col border-r border-border-light dark:border-border-dark bg-panel-light dark:bg-panel-dark">
      <div className="flex items-center gap-2 px-5 h-16 border-b border-border-light dark:border-border-dark">
        <div className="size-8 rounded-lg bg-brand-600 flex items-center justify-center text-white font-bold text-sm">
          CR
        </div>
        <span className="font-semibold text-slate-900 dark:text-white tracking-tight">CyberRecon</span>
      </div>
      <nav className="flex-1 overflow-y-auto px-3 py-4 space-y-1">
        {NAV_ITEMS.map(({ to, labelKey, icon: ItemIcon, end }) => (
          <NavLink
            key={to}
            to={to}
            end={end}
            onClick={onNavigate}
            className={({ isActive }) =>
              clsx(
                'focus-ring flex items-center gap-3 rounded-lg px-3 py-2 text-sm font-medium transition-colors',
                isActive
                  ? 'bg-brand-50 text-brand-700 dark:bg-brand-600/15 dark:text-brand-400'
                  : 'text-slate-600 dark:text-slate-300 hover:bg-slate-100 dark:hover:bg-panel-dark-hover',
              )
            }
          >
            <ItemIcon className="size-4.5 shrink-0" />
            {t(labelKey)}
          </NavLink>
        ))}
      </nav>
    </aside>
  )
}
