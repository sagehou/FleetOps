/**
 * An in-app link.
 *
 * Left-clicks without modifiers stay in the SPA; modified clicks, downloads and explicit
 * targets keep normal browser behaviour, so opening a page in a new tab still works.
 */

import type { AnchorHTMLAttributes, MouseEvent, ReactNode } from 'react'

import { useRouter } from './context'

/** Props for {@link Link}. */
export interface LinkProps extends Omit<AnchorHTMLAttributes<HTMLAnchorElement>, 'href'> {
  readonly to: string
  readonly children: ReactNode
}

/** Reports whether a target is an application path rather than another origin or scheme. */
function isInternalTarget(to: string): boolean {
  return to.startsWith('/') && !to.startsWith('//')
}

/** Renders an anchor that navigates through the router unless the browser should handle it. */
export function Link({ to, onClick, children, ...rest }: LinkProps) {
  const { navigate } = useRouter()
  const internal = isInternalTarget(to)
  const browserHandled = rest.target !== undefined || rest.download !== undefined

  const handleClick = (event: MouseEvent<HTMLAnchorElement>): void => {
    onClick?.(event)
    if (event.defaultPrevented || !internal || browserHandled) return
    if (event.button !== 0 || event.metaKey || event.altKey || event.ctrlKey || event.shiftKey) {
      return
    }
    event.preventDefault()
    navigate(to)
  }

  return (
    <a href={to} onClick={handleClick} {...rest}>
      {children}
    </a>
  )
}
