import { Link } from 'react-router-dom'

export function NotFoundPage() {
  return (
    <div className="flex flex-col items-center justify-center py-24 text-center">
      <p className="text-5xl font-bold text-slate-300 dark:text-slate-700">404</p>
      <p className="mt-2 text-sm text-slate-500 dark:text-slate-400">This page does not exist.</p>
      <Link to="/" className="mt-4 text-sm font-medium text-brand-600 dark:text-brand-400 hover:underline">
        Back to dashboard
      </Link>
    </div>
  )
}
