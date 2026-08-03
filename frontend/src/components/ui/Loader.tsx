import clsx from 'clsx'

export function Loader({ label, fullPage }: { label?: string; fullPage?: boolean }) {
  return (
    <div
      className={clsx(
        'flex items-center justify-center gap-3 text-slate-500 dark:text-slate-400',
        fullPage ? 'min-h-[60vh]' : 'py-10',
      )}
    >
      <span className="size-5 animate-spin rounded-full border-2 border-brand-500 border-t-transparent" />
      {label && <span className="text-sm">{label}</span>}
    </div>
  )
}
