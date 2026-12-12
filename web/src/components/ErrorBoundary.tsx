/**
 * The application error boundary.
 *
 * A render failure in a page must not leave a blank screen. The boundary renders a localized
 * recovery panel and offers a retry that re-mounts the subtree; it never displays the raw
 * error, which could contain request data or server text.
 */

import { Component, type ErrorInfo, type ReactNode } from 'react'

import { useTranslation } from '../i18n'

/** Props for {@link ErrorBoundary}. */
export interface ErrorBoundaryProps {
  readonly children: ReactNode
}

interface ErrorBoundaryState {
  readonly hasError: boolean
}

function ErrorFallback({ onRetry }: { readonly onRetry: () => void }) {
  const t = useTranslation()

  return (
    <main id="main-content" className="error-panel" role="alert" aria-labelledby="error-title">
      <h1 id="error-title" className="error-panel__title">
        {t('shell.errorTitle')}
      </h1>
      <p className="error-panel__body">{t('shell.errorBody')}</p>
      <button type="button" className="button" onClick={onRetry}>
        {t('common.retry')}
      </button>
    </main>
  )
}

/** Catches render errors below the localized providers. */
export class ErrorBoundary extends Component<ErrorBoundaryProps, ErrorBoundaryState> {
  override state: ErrorBoundaryState = { hasError: false }

  static getDerivedStateFromError(): ErrorBoundaryState {
    return { hasError: true }
  }

  override componentDidCatch(error: Error, info: ErrorInfo): void {
    // Keep the diagnostic in the browser console; the UI itself shows only catalog copy.
    console.error('Unhandled console render error', error, info.componentStack)
  }

  private readonly retry = (): void => {
    this.setState({ hasError: false })
  }

  override render(): ReactNode {
    if (this.state.hasError) return <ErrorFallback onRetry={this.retry} />
    return this.props.children
  }
}
