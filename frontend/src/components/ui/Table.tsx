import type { ReactNode } from 'react'

export interface Column<T> {
  header: string
  accessor: (row: T) => ReactNode
  className?: string
}

interface TableProps<T> {
  columns: Column<T>[]
  rows: T[]
  keyFn: (row: T) => string
  emptyMessage?: string
}

export function Table<T>({ columns, rows, keyFn, emptyMessage = 'No data yet.' }: TableProps<T>) {
  return (
    <div className="overflow-x-auto">
      <table className="w-full text-left text-sm">
        <thead>
          <tr className="border-b border-border-light dark:border-border-dark">
            {columns.map((column) => (
              <th
                key={column.header}
                className="px-3 py-2 font-medium text-xs uppercase tracking-wide text-slate-500 dark:text-slate-400 whitespace-nowrap"
              >
                {column.header}
              </th>
            ))}
          </tr>
        </thead>
        <tbody>
          {rows.length === 0 ? (
            <tr>
              <td colSpan={columns.length} className="px-3 py-8 text-center text-slate-500 dark:text-slate-400">
                {emptyMessage}
              </td>
            </tr>
          ) : (
            rows.map((row) => (
              <tr
                key={keyFn(row)}
                className="border-b border-border-light/70 dark:border-border-dark/70 last:border-0 hover:bg-slate-50 dark:hover:bg-panel-dark-hover transition-colors"
              >
                {columns.map((column) => (
                  <td key={column.header} className={`px-3 py-2.5 align-middle ${column.className ?? ''}`}>
                    {column.accessor(row)}
                  </td>
                ))}
              </tr>
            ))
          )}
        </tbody>
      </table>
    </div>
  )
}
