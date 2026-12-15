/**
 * The console route table.
 *
 * One table drives navigation, page titles and rendering, so adding a page in Issue #8/#12 is
 * a single entry plus a component. Detail routes use the same matcher with `:param` segments;
 * a future `/nodes/:nodeId` entry needs no router change.
 */

import type { ComponentType } from 'react'

import { AccountPage } from './pages/AccountPage'
import { CollectionPoliciesPage } from './pages/CollectionPoliciesPage'
import { DashboardPage } from './pages/DashboardPage'
import { LoginPage } from './pages/LoginPage'
import { NodeDetailPage } from './pages/NodeDetailPage'
import { McpClientConfigPage } from './pages/McpClientConfigPage'
import { NodesPage } from './pages/NodesPage'
import { SettingsPage } from './pages/SettingsPage'
import { SetupPage } from './pages/SetupPage'
import { TasksPage } from './pages/TasksPage'
import { matchPath } from './router/path'

/** Which chrome a route renders under. */
export type RouteLayout = 'shell' | 'auth'

/** Props every route component receives. Pages without parameters simply ignore them. */
export interface RouteComponentProps {
  readonly params: Readonly<Record<string, string>>
}

/**
 * Title keys used by routes.
 *
 * This is a literal subset of the catalog keys, and none of them has a placeholder. The
 * narrow type is what lets `t(route.labelKey)` stay fully type-checked: a union that included
 * `app.documentTitle` would demand a `{ page }` argument at every dynamic call site.
 */
export type RouteLabelKey =
  | 'nav.dashboard'
  | 'nav.nodes'
  | 'nav.tasks'
  | 'nav.collectionPolicies'
  | 'nav.mcpClients'
  | 'nav.settings'
  | 'nav.account'
  | 'pages.login.title'
  | 'pages.setup.title'

/** One route definition. */
export interface RouteDefinition {
  readonly path: string
  /** Localized page and navigation title. */
  readonly labelKey: RouteLabelKey
  readonly element: ComponentType<RouteComponentProps>
  readonly layout: RouteLayout
  /** Whether the route appears in the primary navigation. */
  readonly nav: boolean
}

/** Every routable page. Order does not matter because matching is exact. */
export const ROUTES: readonly RouteDefinition[] = [
  {
    path: '/',
    labelKey: 'nav.dashboard',
    element: DashboardPage,
    layout: 'shell',
    nav: true,
  },
  {
    path: '/nodes',
    labelKey: 'nav.nodes',
    element: NodesPage,
    layout: 'shell',
    nav: true,
  },
  {
    path: '/nodes/:nodeId',
    labelKey: 'nav.nodes',
    element: NodeDetailPage,
    layout: 'shell',
    nav: false,
  },
  {
    path: '/tasks',
    labelKey: 'nav.tasks',
    element: TasksPage,
    layout: 'shell',
    nav: true,
  },
  {
    path: '/collection-policies',
    labelKey: 'nav.collectionPolicies',
    element: CollectionPoliciesPage,
    layout: 'shell',
    nav: true,
  },
  {
    path: '/mcp-clients',
    labelKey: 'nav.mcpClients',
    element: McpClientConfigPage,
    layout: 'shell',
    nav: true,
  },
  {
    path: '/settings',
    labelKey: 'nav.settings',
    element: SettingsPage,
    layout: 'shell',
    nav: true,
  },
  {
    path: '/account',
    labelKey: 'nav.account',
    element: AccountPage,
    layout: 'shell',
    nav: true,
  },
  {
    path: '/login',
    labelKey: 'pages.login.title',
    element: LoginPage,
    layout: 'auth',
    nav: false,
  },
  {
    path: '/setup',
    labelKey: 'pages.setup.title',
    element: SetupPage,
    layout: 'auth',
    nav: false,
  },
]

/** The entries rendered in the primary navigation. */
export const NAV_ITEMS: readonly RouteDefinition[] = ROUTES.filter((route) => route.nav)

/** A matched route and its decoded parameters. */
export interface RouteMatch {
  readonly route: RouteDefinition
  readonly params: Readonly<Record<string, string>>
}

/** Finds the route for a pathname. */
export function matchRoute(pathname: string): RouteMatch | null {
  for (const route of ROUTES) {
    const params = matchPath(route.path, pathname)
    if (params !== null) return { route, params }
  }
  return null
}
