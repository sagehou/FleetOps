/**
 * The shared table convention, backed by TanStack Table v9.
 *
 * Columns remain declarative with pre-translated headers, while TanStack Table owns sorting
 * state and row models. The wrapper stays keyboard-scrollable (`tabIndex={0}`, `role="region"`)
 * and CSS container queries stack rows only on genuinely narrow viewports (< 29rem).
 */

import {
  createSortedRowModel,
  rowSortingFeature,
  sortFn_alphanumeric,
  sortFn_basic,
  sortFn_text,
  tableFeatures,
  useTable,
  type ColumnDef,
  type RowData,
  type SortingState,
} from '@tanstack/react-table'
import { useMemo, useState, type ReactNode } from 'react'

import { EmptyState, useTranslation } from '../i18n'

const features = tableFeatures({
  rowSortingFeature,
  sortedRowModel: createSortedRowModel(),
  sortFns: {
    alphanumeric: sortFn_alphanumeric,
    basic: sortFn_basic,
    text: sortFn_text,
  },
})

/** One column definition. */
export interface DataTableColumn<T> {
  /** Stable key, also used as the mobile cell label source. */
  readonly key: string
  /** Translated column heading. */
  readonly header: string
  readonly render: (row: T) => ReactNode
  /** Secondary columns may be visually de-emphasised without hiding their data. */
  readonly priority?: 'primary' | 'secondary'
  /** Numeric and timestamp columns align to the right edge. */
  readonly align?: 'left' | 'right'
  /** Optional raw value extractor enabling client-side sorting on this column. */
  readonly sortValue?: (row: T) => string | number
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
  /** Optional row click handler for master-detail views. */
  readonly onRowClick?: ((row: T) => void) | undefined
  /** Stable key of the currently selected row, if any. */
  readonly selectedRowKey?: string | undefined
}

function headerClass<T>(column: DataTableColumn<T>): string | undefined {
  const classes: string[] = []
  if (column.priority === 'secondary') classes.push('data-table__head--secondary')
  if (column.align === 'right') classes.push('data-table__head--right')
  return classes.length === 0 ? undefined : classes.join(' ')
}

function cellClass<T>(column: DataTableColumn<T>): string {
  const classes = ['data-table__cell']
  if (column.priority === 'secondary') classes.push('data-table__cell--secondary')
  if (column.align === 'right') classes.push('data-table__cell--right')
  return classes.join(' ')
}

/** Renders a responsive, optionally sortable semantic table. */
export function DataTable<T extends RowData>({
  columns,
  rows,
  rowKey,
  caption,
  empty,
  onRowClick,
  selectedRowKey,
}: DataTableProps<T>) {
  const t = useTranslation()
  const [sorting, setSorting] = useState<SortingState>([])

  const data = useMemo(() => [...rows], [rows])
  const columnMap = useMemo(() => new Map(columns.map((col) => [col.key, col])), [columns])

  const columnDefs = useMemo<ColumnDef<typeof features, T>[]>(
    () =>
      columns.map((col) =>
        col.sortValue === undefined
          ? {
              id: col.key,
              header: col.header,
              enableSorting: false,
            }
          : {
              id: col.key,
              header: col.header,
              enableSorting: true,
              sortDescFirst: false,
              accessorFn: (row: T) => col.sortValue?.(row) ?? '',
            },
      ),
    [columns],
  )

  const table = useTable({
    features,
    data,
    columns: columnDefs,
    state: { sorting },
    onSortingChange: setSorting,
    getRowId: (row, index) => rowKey(row, index),
  })

  if (rows.length === 0) {
    return <>{empty ?? <EmptyState className="empty-state" />}</>
  }

  return (
    <div className="data-table__frame" tabIndex={0} role="region" aria-label={caption}>
      <table className="data-table">
        {caption === undefined ? null : <caption className="visually-hidden">{caption}</caption>}
        <thead>
          {table.getHeaderGroups().map((headerGroup) => (
            <tr key={headerGroup.id}>
              {headerGroup.headers.map((header) => {
                const col = columnMap.get(header.column.id)
                if (col === undefined) return null
                const sorted = header.column.getIsSorted()
                const ariaSort =
                  sorted === 'asc' ? 'ascending' : sorted === 'desc' ? 'descending' : undefined
                return (
                  <th key={header.id} scope="col" className={headerClass(col)} aria-sort={ariaSort}>
                    {header.column.getCanSort() ? (
                      <button
                        type="button"
                        className="data-table__sort"
                        aria-description={t('table.sortable')}
                        onClick={header.column.getToggleSortingHandler()}
                      >
                        {col.header}
                      </button>
                    ) : (
                      col.header
                    )}
                  </th>
                )
              })}
            </tr>
          ))}
        </thead>
        <tbody>
          {table.getRowModel().rows.map((row) => {
            const selected = selectedRowKey !== undefined && row.id === selectedRowKey
            return (
              <tr
                key={row.id}
                aria-selected={selected ? 'true' : undefined}
                className={onRowClick === undefined ? undefined : 'data-table__row--clickable'}
                onClick={onRowClick === undefined ? undefined : () => onRowClick(row.original)}
              >
                {row.getAllCells().map((cell) => {
                  const col = columnMap.get(cell.column.id)
                  if (col === undefined) return null
                  return (
                    <td key={cell.id} data-label={col.header} className={cellClass(col)}>
                      {col.render(row.original)}
                    </td>
                  )
                })}
              </tr>
            )
          })}
        </tbody>
      </table>
    </div>
  )
}
