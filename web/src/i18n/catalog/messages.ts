/**
 * The canonical message schema shared by every locale.
 *
 * This interface is the translation contract: each locale catalog is declared
 * `as const satisfies Messages`, so a missing namespace, a missing key or an unknown key is a
 * compile error rather than a runtime fallback. `errors` is keyed by the generated
 * `ErrorCode` union from the Issue #3 contract, which means adding an error code upstream
 * fails the build until every locale translates it — exactly the guarantee the "backend
 * returns stable codes, the client renders them" rule needs.
 *
 * Types only: `tools/i18n/validate.mjs` imports the locale modules directly with plain
 * `node`, so nothing here may have runtime cost.
 */

import type { ErrorCode } from '../../api/schema.gen.js'
import type { PluralMessage } from './types'

/**
 * Every user-visible string the shared foundation ships.
 *
 * Namespaces are grouped by feature domain (`common`, `locale`, `errors`, `emptyState`) and
 * named after the thing the text describes, never after a page position, so moving a button
 * never renames its key. Feature issues add their own namespace here and in every locale.
 */
export interface Messages {
  readonly common: {
    readonly retry: string
    readonly dismiss: string
    /** Example of a required interpolation: the argument name appears in the type. */
    readonly requestId: string
  }
  readonly locale: {
    readonly picker: {
      readonly label: string
      readonly auto: string
      /** Example of a plural message with a formatted number argument. */
      readonly available: PluralMessage
      readonly hint: string
    }
  }
  readonly errors: Record<ErrorCode, string> & {
    /** Used when a newer server sends a code this client does not know yet. */
    readonly unknown: string
  }
  readonly emptyState: {
    readonly default: string
  }
}
