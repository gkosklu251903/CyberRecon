import { Outlet } from 'react-router-dom'

export function AuthLayout() {
  return (
    <div className="min-h-svh flex items-center justify-center bg-surface-light dark:bg-surface-dark p-4">
      <div className="w-full max-w-sm">
        <div className="flex items-center justify-center gap-2 mb-6">
          <div className="size-9 rounded-lg bg-brand-600 flex items-center justify-center text-white font-bold text-sm">
            CR
          </div>
          <span className="font-semibold text-lg text-slate-900 dark:text-white tracking-tight">CyberRecon</span>
        </div>
        <div className="card-surface p-6">
          <Outlet />
        </div>
      </div>
    </div>
  )
}
