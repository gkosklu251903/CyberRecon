import { useState } from 'react'
import { useNavigate } from 'react-router-dom'
import { BellIcon, MenuIcon, MoonIcon, SearchIcon, SunIcon } from '@/components/icons'
import { useAuthStore } from '@/store/authStore'
import { useThemeStore } from '@/store/themeStore'
import { useNotificationStore } from '@/store/notificationStore'
import { useI18n } from '@/utils/i18n'

export function Navbar({ onMenuClick }: { onMenuClick: () => void }) {
  const navigate = useNavigate()
  const { theme, toggleTheme } = useThemeStore()
  const { username, role, logout } = useAuthStore()
  const { notifications, dismiss } = useNotificationStore()
  const { t } = useI18n()

  const [search, setSearch] = useState('')
  const [showNotifications, setShowNotifications] = useState(false)
  const [showUserMenu, setShowUserMenu] = useState(false)

  const onSearchSubmit = (event: React.FormEvent) => {
    event.preventDefault()
    navigate(`/scans${search ? `?q=${encodeURIComponent(search)}` : ''}`)
  }

  return (
    <header className="flex h-16 shrink-0 items-center gap-3 border-b border-border-light dark:border-border-dark bg-panel-light dark:bg-panel-dark px-4 sm:px-6">
      <button
        className="focus-ring lg:hidden size-9 flex items-center justify-center rounded-lg text-slate-600 dark:text-slate-300 hover:bg-slate-100 dark:hover:bg-panel-dark-hover"
        onClick={onMenuClick}
        aria-label="Toggle menu"
      >
        <MenuIcon className="size-5" />
      </button>

      <form onSubmit={onSearchSubmit} className="flex-1 max-w-sm">
        <div className="relative">
          <SearchIcon className="absolute left-3 top-1/2 -translate-y-1/2 size-4 text-slate-400" />
          <input
            value={search}
            onChange={(event) => setSearch(event.target.value)}
            placeholder="Search targets, scans..."
            className="focus-ring w-full rounded-lg border border-border-light dark:border-border-dark bg-transparent py-2 pl-9 pr-3 text-sm placeholder:text-slate-400"
          />
        </div>
      </form>

      <div className="ml-auto flex items-center gap-1.5">
        <div className="relative">
          <button
            className="focus-ring relative size-9 flex items-center justify-center rounded-lg text-slate-600 dark:text-slate-300 hover:bg-slate-100 dark:hover:bg-panel-dark-hover"
            onClick={() => setShowNotifications((value) => !value)}
            aria-label="Notifications"
          >
            <BellIcon className="size-5" />
            {notifications.length > 0 && (
              <span className="absolute top-1.5 right-1.5 size-2 rounded-full bg-critical" />
            )}
          </button>
          {showNotifications && (
            <div className="absolute right-0 mt-2 w-72 card-surface p-2 z-40 max-h-80 overflow-y-auto">
              {notifications.length === 0 ? (
                <p className="text-sm text-slate-500 p-3 text-center">No notifications</p>
              ) : (
                notifications
                  .slice()
                  .reverse()
                  .map((item) => (
                    <div
                      key={item.id}
                      className="flex items-start justify-between gap-2 rounded-md px-2.5 py-2 text-sm hover:bg-slate-50 dark:hover:bg-panel-dark-hover"
                    >
                      <span className={item.kind === 'error' ? 'text-critical' : 'text-slate-700 dark:text-slate-200'}>
                        {item.kind === 'success' ? '✓ ' : item.kind === 'error' ? '✗ ' : 'ℹ '}
                        {item.message}
                      </span>
                      <button
                        onClick={() => dismiss(item.id)}
                        className="text-slate-400 hover:text-slate-600 dark:hover:text-slate-200 shrink-0"
                      >
                        ✕
                      </button>
                    </div>
                  ))
              )}
            </div>
          )}
        </div>

        <button
          className="focus-ring size-9 flex items-center justify-center rounded-lg text-slate-600 dark:text-slate-300 hover:bg-slate-100 dark:hover:bg-panel-dark-hover"
          onClick={toggleTheme}
          aria-label="Toggle theme"
        >
          {theme === 'dark' ? <SunIcon className="size-5" /> : <MoonIcon className="size-5" />}
        </button>

        <div className="relative">
          <button
            className="focus-ring flex items-center gap-2 rounded-lg px-2 py-1.5 hover:bg-slate-100 dark:hover:bg-panel-dark-hover"
            onClick={() => setShowUserMenu((value) => !value)}
          >
            <span className="size-8 rounded-full bg-brand-500 text-white flex items-center justify-center text-xs font-semibold">
              {username?.slice(0, 2).toUpperCase() ?? '??'}
            </span>
          </button>
          {showUserMenu && (
            <div className="absolute right-0 mt-2 w-48 card-surface p-2 z-40">
              <p className="px-2.5 py-1.5 text-sm font-medium text-slate-900 dark:text-white truncate">{username}</p>
              <p className="px-2.5 pb-2 text-xs text-slate-500 dark:text-slate-400">{role}</p>
              <button
                onClick={logout}
                className="focus-ring w-full text-left rounded-md px-2.5 py-1.5 text-sm text-critical hover:bg-critical/10"
              >
                {t('action_sign_out')}
              </button>
            </div>
          )}
        </div>
      </div>
    </header>
  )
}
