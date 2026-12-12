/**
 * The shared table convention.
 *
 * Columns are declarative, headers are already translated, and the CSS turns rows into
 * labelled blocks on narrow screens instead of requiring horizontal scrolling. Tables are the
 * default dense view; pages should not introduce a table library for the first screens.
 */

import type { ReactNode } from 'react'

import { EmptyState } from '../i18n'

/** One column definition. */
export interface DataTableColumn<T> {
  /** Stable key, also used as the mobile cell label source. */
  readonly key: string
  /** Translated column heading. */
  readonly header: string
  readonly render: (row: T) => ReactNode
  /** Secondary columns may be visually de-emphasised without hiding their data. */
  readonly priority?: 'primary' | 'secondary'
}

/** Props for {@link DataTable}. */
export interface DataTableProps<T> {
  readonly columns: readonly DataTableColumn<T>[]
  readonly rows: readonly T[]
  readonly rowKey: (row: T, index: number) => string
  /** Translated table caption for assistive technology. */
  readonly caption?: string
  /** Custom empty state; defaults to the shared one-sentence empty state. */
  readonly empty?: ReactNode
}

function columnClass<T>(column: DataTableColumn<T>): string {
  return column.priority === 'secondary'
    ? 'data-table__cell data-table__cell--secondary'
    : 'data-table__cell'
}

/** Renders a responsive, semantically correct table. */
export function DataTable<T>({ columns, rows, rowKey, caption, empty }: DataTableProps<T>) {
  if (rows.length === 0) {
    return <>{empty ?? <EmptyState className="empty-state" />}</>
  }

  return (
    <div className="data-table__frame">
      <table className="data-table">
        {caption === undefined ? null : <caption className="visually-hidden">{caption}</caption>}
        <thead>
          <tr>
            {columns.map((column) => (
              <th
                key={column.key}
                scope="col"
                className={
                  column.priority === 'secondary' ? 'data-table__head--secondary' : undefined
                }
              >
                {column.header}
              </th>
            ))}
          </tr>
        </thead>
        <tbody>
          {rows.map((row, index) => (
            <tr key={rowKey(row, index)}>
              {columns.map((column) => (
                <td key={column.key} data-label={column.header} className={columnClass(column)}>
                  {column.render(row)}
                </td>
              ))}
            </tr>
          ))}
        </tbody>
      </table>
    </div>
  )
}
