import { useState } from 'react'
import { Card } from '@/components/ui/Card'
import { Button } from '@/components/ui/Button'
import { Table } from '@/components/ui/Table'
import type { Column } from '@/components/ui/Table'
import { Loader } from '@/components/ui/Loader'
import { Badge } from '@/components/ui/Badge'
import { Modal } from '@/components/ui/Modal'
import { usePlugin, usePlugins, useTogglePlugin } from '@/hooks/usePlugins'
import type { Plugin } from '@/types/api'
import { useAuthStore, hasAtLeastRole } from '@/store/authStore'
import { useI18n } from '@/utils/i18n'

export function PluginsPage() {
  const { t } = useI18n()
  const role = useAuthStore((state) => state.role)
  const canManage = hasAtLeastRole(role, 'ANALYST')
  const pluginsQuery = usePlugins()
  const toggle = useTogglePlugin()
  const [infoPlugin, setInfoPlugin] = useState<string | null>(null)

  const columns: Column<Plugin>[] = [
    { header: 'Plugin', accessor: (plugin) => <span className="font-medium text-slate-900 dark:text-white">{plugin.name}</span> },
    { header: 'Version', accessor: (plugin) => plugin.version },
    { header: 'Category', accessor: (plugin) => plugin.category },
    { header: 'Status', accessor: (plugin) => <Badge tone={plugin.enabled ? 'success' : 'neutral'}>{plugin.status}</Badge> },
    {
      header: 'Actions',
      accessor: (plugin) => (
        <div className="flex items-center gap-2">
          <Button
            size="sm"
            variant={plugin.enabled ? 'secondary' : 'primary'}
            disabled={!canManage}
            onClick={() => toggle.mutate({ name: plugin.name, enabled: !plugin.enabled })}
          >
            {plugin.enabled ? t('action_disable') : t('action_enable')}
          </Button>
          <Button size="sm" variant="ghost" onClick={() => setInfoPlugin(plugin.name)}>
            {t('action_info')}
          </Button>
        </div>
      ),
    },
  ]

  return (
    <div className="space-y-4">
      <div>
        <h1 className="text-xl font-semibold text-slate-900 dark:text-white">{t('nav_plugins')}</h1>
        <p className="text-sm text-slate-500 dark:text-slate-400">Extend CyberRecon with plugin SDK modules.</p>
      </div>
      <Card>
        {pluginsQuery.isLoading ? (
          <Loader />
        ) : (
          <Table columns={columns} rows={pluginsQuery.data ?? []} keyFn={(plugin) => plugin.name} emptyMessage="No plugins registered." />
        )}
      </Card>
      <PluginInfoModal name={infoPlugin} onClose={() => setInfoPlugin(null)} />
    </div>
  )
}

function PluginInfoModal({ name, onClose }: { name: string | null; onClose: () => void }) {
  const pluginQuery = usePlugin(name ?? undefined)

  return (
    <Modal isOpen={Boolean(name)} onClose={onClose} title={name ?? ''}>
      {pluginQuery.isLoading ? (
        <Loader />
      ) : (
        <pre className="text-xs bg-slate-100 dark:bg-panel-dark-hover rounded-lg p-3 overflow-x-auto whitespace-pre-wrap">
          {JSON.stringify(pluginQuery.data, null, 2)}
        </pre>
      )}
    </Modal>
  )
}
