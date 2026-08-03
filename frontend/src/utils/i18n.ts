import { useSettingsStore } from '@/store/settingsStore'

const dictionary = {
  nav_dashboard: { tr: 'Dashboard', en: 'Dashboard' },
  nav_scans: { tr: 'Scans', en: 'Scans' },
  nav_targets: { tr: 'Targets', en: 'Targets' },
  nav_evidence: { tr: 'Evidence', en: 'Evidence' },
  nav_reports: { tr: 'Reports', en: 'Reports' },
  nav_workflow: { tr: 'Workflow', en: 'Workflow' },
  nav_plugins: { tr: 'Plugins', en: 'Plugins' },
  nav_cluster: { tr: 'Cluster', en: 'Cluster' },
  nav_settings: { tr: 'Settings', en: 'Settings' },
  action_new_scan: { tr: 'Yeni Tarama', en: 'New Scan' },
  action_start_scan: { tr: 'Taramayı Başlat', en: 'Start Scan' },
  action_view: { tr: 'Görüntüle', en: 'View' },
  action_cancel: { tr: 'İptal', en: 'Cancel' },
  action_report: { tr: 'Rapor', en: 'Report' },
  action_download: { tr: 'İndir', en: 'Download' },
  action_enable: { tr: 'Etkinleştir', en: 'Enable' },
  action_disable: { tr: 'Devre Dışı', en: 'Disable' },
  action_info: { tr: 'Bilgi', en: 'Info' },
  action_restart: { tr: 'Yeniden Başlat', en: 'Restart' },
  action_save: { tr: 'Kaydet', en: 'Save' },
  action_sign_out: { tr: 'Çıkış Yap', en: 'Sign Out' },
  card_active_scans: { tr: 'Aktif Tarama', en: 'Active Scans' },
  card_workers: { tr: 'Worker', en: 'Workers' },
  card_plugins: { tr: 'Plugin', en: 'Plugins' },
  card_reports: { tr: 'Rapor', en: 'Reports' },
  chart_risk_distribution: { tr: 'Risk Dağılımı', en: 'Risk Distribution' },
  chart_scans_per_day: { tr: 'Günlük Tarama', en: 'Scans per Day' },
  settings_theme: { tr: 'Tema', en: 'Theme' },
  settings_api_url: { tr: 'API Adresi', en: 'API URL' },
  settings_language: { tr: 'Dil', en: 'Language' },
  settings_timeout: { tr: 'Zaman Aşımı', en: 'Timeout' },
  settings_notifications: { tr: 'Bildirimler', en: 'Notifications' },
} as const

export type TranslationKey = keyof typeof dictionary

export function translate(key: TranslationKey, language: 'tr' | 'en'): string {
  return dictionary[key][language]
}

export function useI18n() {
  const language = useSettingsStore((state) => state.language)
  return { language, t: (key: TranslationKey) => translate(key, language) }
}
