import { useEffect } from 'react'
import { useForm } from 'react-hook-form'
import { Card } from '@/components/ui/Card'
import { Button } from '@/components/ui/Button'
import { Loader } from '@/components/ui/Loader'
import { useDashboardSettings, useUpdateDashboardSettings } from '@/hooks/useDashboardSettings'
import { useSystemInfo, useSystemConfig } from '@/hooks/useSystem'
import { useSettingsStore } from '@/store/settingsStore'
import { useThemeStore } from '@/store/themeStore'
import { useAuthStore, hasAtLeastRole } from '@/store/authStore'
import type { Language } from '@/store/settingsStore'
import { useI18n } from '@/utils/i18n'

interface BackendSettingsForm {
  threads: number
  timeout: number
  default_report_format: string
}

export function SettingsPage() {
  const { t } = useI18n()
  const { theme, setTheme } = useThemeStore()
  const { apiBaseUrl, setApiBaseUrl, language, setLanguage, notificationsEnabled, setNotificationsEnabled } =
    useSettingsStore()
  const role = useAuthStore((state) => state.role)

  const backendSettingsQuery = useDashboardSettings()
  const updateBackendSettings = useUpdateDashboardSettings()
  const systemInfoQuery = useSystemInfo()
  const systemConfigQuery = useSystemConfig()

  const { register, handleSubmit, reset } = useForm<BackendSettingsForm>()

  useEffect(() => {
    if (backendSettingsQuery.data) {
      reset({
        threads: backendSettingsQuery.data.threads,
        timeout: backendSettingsQuery.data.timeout,
        default_report_format: backendSettingsQuery.data.default_report_format,
      })
    }
  }, [backendSettingsQuery.data, reset])

  const onSubmitBackend = (values: BackendSettingsForm) => {
    updateBackendSettings.mutate({
      threads: Number(values.threads),
      timeout: Number(values.timeout),
      default_report_format: values.default_report_format,
    })
  }

  return (
    <div className="space-y-4 max-w-3xl">
      <div>
        <h1 className="text-xl font-semibold text-slate-900 dark:text-white">{t('nav_settings')}</h1>
        <p className="text-sm text-slate-500 dark:text-slate-400">Dashboard appearance, connection, and scan defaults.</p>
      </div>

      <Card title="Appearance">
        <div className="grid sm:grid-cols-2 gap-4">
          <div>
            <label htmlFor="settings-theme" className="block text-sm font-medium text-slate-700 dark:text-slate-300 mb-1">
              {t('settings_theme')}
            </label>
            <select
              id="settings-theme"
              value={theme}
              onChange={(event) => setTheme(event.target.value as 'dark' | 'light')}
              className="focus-ring w-full rounded-lg border border-border-light dark:border-border-dark bg-transparent px-3 py-2 text-sm"
            >
              <option value="dark">Dark</option>
              <option value="light">Light</option>
            </select>
          </div>
          <div>
            <label htmlFor="settings-language" className="block text-sm font-medium text-slate-700 dark:text-slate-300 mb-1">
              {t('settings_language')}
            </label>
            <select
              id="settings-language"
              value={language}
              onChange={(event) => setLanguage(event.target.value as Language)}
              className="focus-ring w-full rounded-lg border border-border-light dark:border-border-dark bg-transparent px-3 py-2 text-sm"
            >
              <option value="tr">Türkçe</option>
              <option value="en">English</option>
            </select>
          </div>
        </div>
        <label className="mt-4 flex items-center gap-2 text-sm text-slate-600 dark:text-slate-300">
          <input
            type="checkbox"
            checked={notificationsEnabled}
            onChange={(event) => setNotificationsEnabled(event.target.checked)}
            className="rounded"
          />
          {t('settings_notifications')}
        </label>
      </Card>

      <Card title="Connection">
        <label htmlFor="settings-api-url" className="block text-sm font-medium text-slate-700 dark:text-slate-300 mb-1">
          {t('settings_api_url')}
        </label>
        <input
          id="settings-api-url"
          value={apiBaseUrl}
          onChange={(event) => setApiBaseUrl(event.target.value)}
          placeholder="Leave empty to use the dev proxy (/api, /auth, ...)"
          className="focus-ring w-full rounded-lg border border-border-light dark:border-border-dark bg-transparent px-3 py-2 text-sm"
        />
      </Card>

      <Card title="Scan defaults">
        {backendSettingsQuery.isLoading ? (
          <Loader />
        ) : (
          <form onSubmit={handleSubmit(onSubmitBackend)} className="grid sm:grid-cols-3 gap-4">
            <div>
              <label htmlFor="settings-threads" className="block text-sm font-medium text-slate-700 dark:text-slate-300 mb-1">
                Threads
              </label>
              <input
                id="settings-threads"
                type="number"
                {...register('threads', { valueAsNumber: true })}
                className="focus-ring w-full rounded-lg border border-border-light dark:border-border-dark bg-transparent px-3 py-2 text-sm"
              />
            </div>
            <div>
              <label htmlFor="settings-timeout" className="block text-sm font-medium text-slate-700 dark:text-slate-300 mb-1">
                {t('settings_timeout')} (s)
              </label>
              <input
                id="settings-timeout"
                type="number"
                step="0.5"
                {...register('timeout', { valueAsNumber: true })}
                className="focus-ring w-full rounded-lg border border-border-light dark:border-border-dark bg-transparent px-3 py-2 text-sm"
              />
            </div>
            <div>
              <label htmlFor="settings-report-format" className="block text-sm font-medium text-slate-700 dark:text-slate-300 mb-1">
                Default report format
              </label>
              <select
                id="settings-report-format"
                {...register('default_report_format')}
                className="focus-ring w-full rounded-lg border border-border-light dark:border-border-dark bg-transparent px-3 py-2 text-sm"
              >
                <option value="html">HTML</option>
                <option value="json">JSON</option>
                <option value="pdf">PDF</option>
              </select>
            </div>
            <div className="sm:col-span-3">
              <Button type="submit" isLoading={updateBackendSettings.isPending}>
                {t('action_save')}
              </Button>
            </div>
          </form>
        )}
      </Card>

      <Card title="System">
        {systemInfoQuery.data && (
          <dl className="grid sm:grid-cols-2 gap-3 text-sm">
            <Row label="CyberRecon" value={systemInfoQuery.data.cyberrecon_version} />
            <Row label="API" value={systemInfoQuery.data.api_version} />
            <Row label="Python" value={systemInfoQuery.data.python_version} />
            <Row label="Platform" value={systemInfoQuery.data.platform} />
          </dl>
        )}
        {hasAtLeastRole(role, 'ADMIN') && systemConfigQuery.data && (
          <pre className="mt-4 text-xs bg-slate-100 dark:bg-panel-dark-hover rounded-lg p-3 overflow-x-auto whitespace-pre-wrap">
            {JSON.stringify(systemConfigQuery.data, null, 2)}
          </pre>
        )}
      </Card>
    </div>
  )
}

function Row({ label, value }: { label: string; value: string }) {
  return (
    <div className="flex justify-between border-b border-border-light/60 dark:border-border-dark/60 pb-1.5">
      <dt className="text-slate-500 dark:text-slate-400">{label}</dt>
      <dd className="font-medium text-slate-800 dark:text-slate-100">{value}</dd>
    </div>
  )
}
