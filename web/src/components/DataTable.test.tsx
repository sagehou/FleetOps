import { fireEvent, render, screen } from '@testing-library/react'
import type { ReactElement } from 'react'
import { describe, expect, it } from 'vitest'

import { LocaleProvider } from '../i18n'
import { DataTable, type DataTableColumn } from './DataTable'

interface Row {
  readonly id: string
  readonly name: string
  readonly status: string
}

const columns: readonly DataTableColumn<Row>[] = [
  { key: 'name', header: 'Name', render: (row) => row.name },
  { key: 'status', header: 'Status', render: (row) => row.status, priority: 'secondary' },
]

function withProvider(ui: ReactElement) {
  return render(
    <LocaleProvider acceptedLanguages={['en-US']} storage={null}>
      {ui}
    </LocaleProvider>,
  )
}

describe('DataTable', () => {
  it('renders translated headers, rows and mobile labels', () => {
    withProvider(
      <DataTable
        caption="Nodes"
        columns={columns}
        rows={[{ id: 'node-1', name: 'edge-1', status: 'online' }]}
        rowKey={(row) => row.id}
      />,
    )

    expect(screen.getByRole('table', { name: 'Nodes' })).toBeInTheDocument()
    expect(screen.getByRole('columnheader', { name: 'Name' })).toBeInTheDocument()
    expect(screen.getByRole('cell', { name: 'edge-1' })).toHaveAttribute('data-label', 'Name')
    expect(screen.getByRole('cell', { name: 'online' })).toHaveAttribute('data-label', 'Status')
    expect(screen.getByRole('cell', { name: 'online' })).toHaveClass('data-table__cell--secondary')
  })

  it('renders the shared one-sentence empty state when there are no rows', () => {
    withProvider(<DataTable columns={columns} rows={[]} rowKey={() => 'unused'} />)

    expect(screen.getByTestId('empty-state')).toHaveTextContent('Nothing to show yet.')
  })

  it('accepts a custom empty state', () => {
    withProvider(
      <DataTable columns={columns} rows={[]} rowKey={() => 'unused'} empty={<p>No nodes</p>} />,
    )

    expect(screen.getByText('No nodes')).toBeInTheDocument()
  })

  it('sorts rows when a column provides sortValue', () => {
    const sortableColumns: readonly DataTableColumn<Row>[] = [
      { key: 'name', header: 'Name', render: (row) => row.name, sortValue: (row) => row.name },
      { key: 'status', header: 'Status', render: (row) => row.status, align: 'right' },
    ]
    const { container } = withProvider(
      <DataTable
        caption="Sortable nodes"
        columns={sortableColumns}
        rows={[
          { id: '2', name: 'zeta', status: 'online' },
          { id: '1', name: 'alpha', status: 'offline' },
        ]}
        rowKey={(row) => row.id}
      />,
    )

    const sortBtn = screen.getByRole('button', { name: 'Name' })
    fireEvent.click(sortBtn)
    const cellsAsc = [...container.querySelectorAll('tbody tr td:first-child')].map(
      (cell) => cell.textContent,
    )
    expect(cellsAsc).toEqual(['alpha', 'zeta'])

    fireEvent.click(sortBtn)
    const cellsDesc = [...container.querySelectorAll('tbody tr td:first-child')].map(
      (cell) => cell.textContent,
    )
    expect(cellsDesc).toEqual(['zeta', 'alpha'])
  })
})
