import { beforeEach, describe, expect, it, vi } from 'vitest'

import { createBrowserHistory, createMemoryHistory } from './history'

describe('createMemoryHistory', () => {
  it('starts at a parsed location and notifies on push and replace', () => {
    const history = createMemoryHistory('/nodes?tab=one#top')
    const listener = vi.fn()
    const unsubscribe = history.listen(listener)

    expect(history.location()).toEqual({ pathname: '/nodes', search: '?tab=one', hash: '#top' })

    history.push('/tasks?page=2')
    expect(history.location()).toEqual({ pathname: '/tasks', search: '?page=2', hash: '' })
    expect(listener).toHaveBeenCalledTimes(1)

    history.replace('/settings')
    expect(history.location()).toEqual({ pathname: '/settings', search: '', hash: '' })
    expect(listener).toHaveBeenCalledTimes(2)

    unsubscribe()
    history.push('/')
    expect(listener).toHaveBeenCalledTimes(2)
  })
})

describe('createBrowserHistory', () => {
  beforeEach(() => {
    window.history.replaceState(null, '', '/')
  })

  it('reflects pushState, replaceState and popstate', () => {
    const history = createBrowserHistory(window)
    const listener = vi.fn()
    const unsubscribe = history.listen(listener)

    history.push('/nodes?view=list#main')
    expect(history.location()).toEqual({
      pathname: '/nodes',
      search: '?view=list',
      hash: '#main',
    })
    expect(listener).toHaveBeenCalledTimes(1)

    history.replace('/tasks')
    expect(history.location()).toEqual({ pathname: '/tasks', search: '', hash: '' })
    expect(listener).toHaveBeenCalledTimes(2)

    window.dispatchEvent(new PopStateEvent('popstate'))
    expect(listener).toHaveBeenCalledTimes(3)

    unsubscribe()
    window.dispatchEvent(new PopStateEvent('popstate'))
    expect(listener).toHaveBeenCalledTimes(3)
  })
})
