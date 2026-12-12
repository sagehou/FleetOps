import type { MfaMethod } from '../api/schema.gen.js'

/** The four screens the authentication shell can show. */
export type AuthView = 'loading' | 'setup' | 'login' | 'mfa' | 'home'

/**
 * A second-factor step handed from login or the OIDC callback to the MFA page.
 *
 * The challenge token is a bearer value for that single step; it is kept in sessionStorage (or
 * the URL fragment for an OIDC redirect) and is cleared as soon as the step completes.
 */
export interface PendingMfa {
  readonly challengeId: string
  readonly nextStep: 'mfa_verify' | 'mfa_enroll'
  readonly methods: readonly MfaMethod[]
  readonly totpSecret?: string
  readonly otpauthUri?: string
  readonly next?: string
}
