import { useEffect } from 'react'
import clsx from 'clsx'
import { useNotificationStore } from '@/store/notificationStore'

const AUTO_DISMISS_MS = 4500

export function ToastStack() {
  const { notifications, dismiss } = useNotificationStore()

  useEffect(() => {
    const timers = notifications.map((item) => setTimeout(() => dismiss(item.id), AUTO_DISMISS_MS))
    return () => timers.forEach(clearTimeout)
  }, [notifications, dismiss])

  if (notifications.length === 0) return null

  return (
    <div className="fixed bottom-4 right-4 z-50 flex flex-col gap-2 w-80 max-w-[calc(100vw-2rem)]">
      {notifications.slice(-4).map((item) => (
        <div
          key={item.id}
          className={clsx(
            'card-surface flex items-start gap-2 px-4 py-3 text-sm shadow-lg border-l-4',
            item.kind === 'success' && 'border-l-low',
            item.kind === 'error' && 'border-l-critical',
            item.kind === 'info' && 'border-l-info',
          )}
        >
          <span className="font-medium">
            {item.kind === 'success' ? '✓' : item.kind === 'error' ? '✗' : 'ℹ'}
          </span>
          <span className="flex-1 text-slate-700 dark:text-slate-200">{item.message}</span>
          <button onClick={() => dismiss(item.id)} className="text-slate-400 hover:text-slate-600 dark:hover:text-slate-200">
            ✕
          </button>
        </div>
      ))}
    </div>
  )
}
