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
  /** Setup wizard, native login, MFA and the signed-in account page (Issue #8). */
  readonly auth: {
    readonly common: {
      readonly loading: string
      readonly back: string
    }
    readonly setup: {
      readonly title: string
      readonly intro: string
      readonly token: string
      readonly tokenHint: string
      readonly username: string
      readonly displayName: string
      readonly email: string
      readonly password: string
      readonly passwordHint: string
      readonly begin: string
      readonly totpTitle: string
      readonly totpHint: string
      readonly secret: string
      readonly uri: string
      readonly code: string
      readonly verify: string
      readonly recoveryTitle: string
      readonly recoveryHint: string
      readonly finish: string
    }
    readonly login: {
      readonly title: string
      readonly username: string
      readonly password: string
      readonly submit: string
      readonly oidc: string
      readonly providerError: string
    }
    readonly mfa: {
      readonly title: string
      readonly verifyHint: string
      readonly enrollHint: string
      readonly secret: string
      readonly uri: string
      readonly code: string
      readonly recoveryCode: string
      readonly verify: string
      readonly useRecovery: string
      readonly useTotp: string
      readonly recoveryTitle: string
      readonly recoveryHint: string
      readonly continue: string
    }
    readonly home: {
      readonly title: string
      readonly signedInAs: string
      readonly role: string
      readonly logout: string
      readonly sessions: string
      readonly current: string
      readonly revoke: string
      readonly noSessions: string
      readonly changePassword: string
      readonly currentPassword: string
      readonly newPassword: string
      readonly updatePassword: string
      readonly passwordChanged: string
      readonly recovery: string
      readonly regenerate: string
      readonly links: string
      readonly noLinks: string
      readonly unlink: string
      readonly link: string
      readonly linkPassword: string
    }
  }
}
