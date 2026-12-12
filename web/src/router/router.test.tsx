import { fireEvent, render, screen } from '@testing-library/react'
import { describe, expect, it, vi } from 'vitest'

import { Router } from './Router'
import { Link } from './Link'
import { useRouter } from './context'
import { createMemoryHistory } from './history'

function Probe() {
  const { location, navigate } = useRouter()

  return (
    <div>
      <span data-testid="path">{location.pathname}</span>
      <Link to="/nodes">Nodes</Link>
      <button
        type="button"
        onClick={() => {
          navigate('/tasks', { replace: true })
        }}
      >
        Tasks
      </button>
    </div>
  )
}

describe('Router', () => {
  it('renders the initial location and follows in-app links', () => {
    const history = createMemoryHistory('/')
    const push = vi.spyOn(history, 'push')

    render(
      <Router history={history}>
        <Probe />
      </Router>,
    )

    expect(screen.getByTestId('path')).toHaveTextContent('/')
    fireEvent.click(screen.getByRole('link', { name: 'Nodes' }))
    expect(screen.getByTestId('path')).toHaveTextContent('/nodes')
    expect(push).toHaveBeenCalledWith('/nodes')
  })

  it('supports replace navigation', () => {
    const history = createMemoryHistory('/')
    const replace = vi.spyOn(history, 'replace')

    render(
      <Router history={history}>
        <Probe />
      </Router>,
    )

    fireEvent.click(screen.getByRole('button', { name: 'Tasks' }))
    expect(screen.getByTestId('path')).toHaveTextContent('/tasks')
    expect(replace).toHaveBeenCalledWith('/tasks')
  })

  it('leaves modified clicks to the browser', () => {
    const history = createMemoryHistory('/')
    const push = vi.spyOn(history, 'push')

    render(
      <Router history={history}>
        <Probe />
      </Router>,
    )

    fireEvent.click(screen.getByRole('link', { name: 'Nodes' }), { ctrlKey: true })
    expect(push).not.toHaveBeenCalled()
    expect(screen.getByTestId('path')).toHaveTextContent('/')
  })

  it('leaves download and explicit-target links to the browser', () => {
    const history = createMemoryHistory('/')
    const push = vi.spyOn(history, 'push')

    render(
      <Router history={history}>
        <Link to="/nodes" download>
          Download
        </Link>
        <Link to="/nodes" target="_blank">
          New tab
        </Link>
      </Router>,
    )

    fireEvent.click(screen.getByRole('link', { name: 'Download' }))
    fireEvent.click(screen.getByRole('link', { name: 'New tab' }))
    expect(push).not.toHaveBeenCalled()
  })

  it('throws when the router hook is used without a router', () => {
    function Broken() {
      useRouter()
      return null
    }

    const errorSpy = vi.spyOn(console, 'error').mockImplementation(() => undefined)
    expect(() => render(<Broken />)).toThrow('useRouter must be used inside a Router')
    errorSpy.mockRestore()
  })
})
