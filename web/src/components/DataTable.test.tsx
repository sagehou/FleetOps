import { render, screen } from '@testing-library/react'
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
      <DataTable
        columns={columns}
        rows={[]}
        rowKey={() => 'unused'}
        empty={<p>No nodes</p>}
      />,
    )

    expect(screen.getByText('No nodes')).toBeInTheDocument()
  })
})