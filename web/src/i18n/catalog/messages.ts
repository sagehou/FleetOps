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
  /** Product-level chrome that every layout uses. */
  readonly app: {
    readonly name: string
    /** Browser tab title; `{page}` is the localized route title. */
    readonly documentTitle: string
    readonly skipToContent: string
    readonly primaryNavigation: string
  }
  readonly common: {
    readonly retry: string
    readonly dismiss: string
    /** Example of a required interpolation: the argument name appears in the type. */
    readonly requestId: string
  }
  /** Navigation labels are also the route titles, so a page move never renames a key. */
  readonly nav: {
    readonly dashboard: string
    readonly nodes: string
    readonly tasks: string
    readonly collectionPolicies: string
    readonly settings: string
    readonly account: string
  }
  readonly pages: {
    /** Shared copy for routes whose feature page ships in a later Issue. */
    readonly placeholder: {
      readonly body: string
    }
    readonly login: {
      readonly title: string
    }
    readonly setup: {
      readonly title: string
    }
    readonly settings: {
      readonly appearance: string
      readonly account: string
      readonly username: string
      readonly memberSince: string
      readonly mfa: string
      readonly mfaEnrolled: string
      readonly mfaMissing: string
    }
    readonly notFound: {
      readonly title: string
      readonly body: string
      readonly back: string
    }
  }
  /** Shell-level state and recovery copy. */
  readonly shell: {
    readonly loading: string
    readonly loadFailed: string
    readonly errorTitle: string
    readonly errorBody: string
  }
  readonly theme: {
    readonly label: string
    readonly system: string
    readonly light: string
    readonly dark: string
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
