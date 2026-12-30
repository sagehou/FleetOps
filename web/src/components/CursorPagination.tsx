import { useTranslation } from '../i18n'

interface CursorPaginationProps {
  cursors: readonly string[]
  next: string | undefined
  onChange: (history: string[]) => void
}

/** Only keep cursor history so navigating back requests a fresh authorized page. */
export function CursorPagination({ cursors, next, onChange }: CursorPaginationProps) {
  const t = useTranslation()
  if (cursors.length === 0 && next === undefined) return null
  return (
    <div className="page__actions">
      <span className="text-muted">{t('table.pageSort')}</span>
      {cursors.length > 0 ? (
        <button type="button" className="button button--secondary" onClick={() => onChange([])}>
          {t('table.firstPage')}
        </button>
      ) : null}
      {cursors.length > 1 ? (
        <button
          type="button"
          className="button button--secondary"
          onClick={() => onChange(cursors.slice(0, -1))}
        >
          {t('table.previousPage')}
        </button>
      ) : null}
      {next !== undefined ? (
        <button
          type="button"
          className="button button--secondary"
          onClick={() => onChange([...cursors, next])}
        >
          {t('table.nextPage')}
        </button>
      ) : null}
    </div>
  )
}
