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
    readonly back: string
    readonly cancel: string
    readonly close: string
    readonly copy: string
    readonly copied: string
    readonly copyFailed: string
    readonly disabled: string
    readonly enabled: string
    readonly issuing: string
    readonly loading: string
    readonly no: string
    readonly refresh: string
    readonly revoking: string
    readonly saving: string
    readonly yes: string
  }
  /** Navigation labels are also the route titles, so a page move never renames a key. */
  readonly nav: {
    readonly dashboard: string
    readonly nodes: string
    readonly tasks: string
    readonly collectionPolicies: string
    readonly mcpClients: string
    readonly settings: string
    readonly account: string
  }
  readonly navGroup: {
    readonly fleet: string
    readonly operations: string
    readonly governance: string
    readonly system: string
  }
  readonly command: {
    readonly suggestions: string
    readonly notifications: string
    readonly trigger: string
    readonly openLabel: string
    readonly placeholder: string
    readonly empty: string
    readonly groupNavigation: string
    readonly groupTheme: string
    readonly themeChanged: string
    readonly shortcut: string
    readonly escape: string
  }
  readonly table: {
    readonly firstPage: string
    readonly previousPage: string
    readonly nextPage: string
    readonly pageSort: string
    readonly sortable: string
  }
  readonly pages: {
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
      readonly oidc: {
        readonly title: string
        readonly open: string
        readonly empty: string
        readonly add: string
        readonly edit: string
        readonly save: string
        readonly test: string
        readonly passed: string
        readonly failed: string
        readonly remove: string
        readonly confirm: string
        readonly slug: string
        readonly name: string
        readonly issuer: string
        readonly client: string
        readonly file: string
        readonly redirect: string
        readonly scopes: string
        readonly trust: string
        readonly auto: string
        readonly allow: string
      }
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
  /** Read failure states shared by every feature page. */
  readonly state: {
    readonly permissionDeniedTitle: string
    readonly notFoundTitle: string
  }
  /** Machine status vocabulary rendered as localized labels. */
  readonly status: {
    readonly node: {
      readonly pending: string
      readonly active: string
      readonly degraded: string
      readonly unreachable: string
      readonly disabled: string
      readonly retired: string
    }
    readonly connectivity: {
      readonly online: string
      readonly stale: string
      readonly offline: string
      readonly unknown: string
    }
    readonly bucket: {
      readonly online: string
      readonly attention: string
      readonly offline: string
      readonly inactive: string
    }
    readonly task: {
      readonly queued: string
      readonly awaitingApproval: string
      readonly approved: string
      readonly claimed: string
      readonly running: string
      readonly cancelling: string
      readonly unknown: string
      readonly partiallySucceeded: string
      readonly succeeded: string
      readonly failed: string
      readonly cancelled: string
      readonly expired: string
    }
    readonly severity: {
      readonly info: string
      readonly warning: string
      readonly error: string
      readonly critical: string
    }
    readonly agent: {
      readonly pendingEnrollment: string
      readonly active: string
      readonly rotationRequired: string
      readonly suspended: string
      readonly revoked: string
    }
    readonly clock: {
      readonly high: string
      readonly medium: string
      readonly low: string
      readonly unknown: string
    }
  }
  readonly dashboard: {
    readonly description: string
    readonly summary: {
      readonly title: string
      readonly total: string
      readonly alerts: string
      readonly empty: string
      readonly createAction: string
      readonly updated: string
    }
    readonly events: {
      readonly title: string
      readonly empty: string
    }
    readonly tasks: {
      readonly title: string
      readonly empty: string
      readonly viewAll: string
    }
  }
  readonly nodes: {
    readonly description: string
    readonly count: PluralMessage
    readonly listTitle: string
    readonly createAction: string
    readonly empty: string
    readonly emptyFiltered: string
    readonly agentUnknown: string
    readonly filters: {
      readonly title: string
      readonly search: string
      readonly status: string
      readonly group: string
      readonly allStatuses: string
      readonly allGroups: string
      readonly apply: string
      readonly clear: string
    }
    readonly columns: {
      readonly name: string
      readonly status: string
      readonly group: string
      readonly platform: string
      readonly agent: string
      readonly tags: string
      readonly heartbeat: string
    }
    readonly create: {
      readonly title: string
      readonly description: string
      readonly displayName: string
      readonly hostname: string
      readonly group: string
      readonly noGroup: string
      readonly tags: string
      readonly tagsHint: string
      readonly submit: string
      readonly errors: {
        readonly nameRequired: string
        readonly nameTooLong: string
        readonly hostnameTooLong: string
        readonly tooManyTags: string
        readonly tagTooLong: string
      }
    }
    readonly detail: {
      readonly title: string
      readonly identity: string
      readonly nodeId: string
      readonly hostname: string
      readonly group: string
      readonly status: string
      readonly agentRegistered: string
      readonly tags: string
      readonly created: string
      readonly updated: string
      readonly lastHeartbeat: string
      readonly neverReported: string
      readonly platform: string
      readonly os: string
      readonly osVersion: string
      readonly kernel: string
      readonly architecture: string
      readonly virtualization: string
      readonly clockSync: string
      readonly clockConfidence: string
      readonly clockOffset: string
      readonly agent: string
      readonly agentVersion: string
      readonly agentStatus: string
      readonly fingerprint: string
      readonly lastSeen: string
      readonly revokedAt: string
      readonly noAgent: string
      readonly offlineNotice: string
      readonly staleNotice: string
      readonly noHeartbeat: string
      readonly tabsLabel: string
      readonly tabs: {
        readonly overview: string
        readonly metrics: string
        readonly inventory: string
        readonly policy: string
        readonly events: string
        readonly tasks: string
      }
      readonly metricsUnavailable: string
      readonly inventoryUnavailable: string
      readonly openPolicy: string
    }
    readonly bootstrap: {
      readonly action: string
      readonly title: string
      readonly description: string
      readonly expiry: string
      readonly expires15m: string
      readonly expires1h: string
      readonly expires24h: string
      readonly note: string
      readonly submit: string
      readonly tokenTitle: string
      readonly tokenDescription: string
      readonly tokenWarning: string
      readonly expiresAt: string
      readonly revokeHint: string
      readonly revoke: string
      readonly revokeDone: string
    }
    readonly revoke: {
      readonly action: string
      readonly title: string
      readonly description: string
      readonly warning: string
      readonly reason: string
      readonly reasons: {
        readonly operator: string
        readonly compromised: string
        readonly retired: string
      }
      readonly note: string
      readonly submit: string
      readonly done: string
    }
  }
  readonly events: {
    readonly caption: string
    readonly columns: {
      readonly severity: string
      readonly type: string
      readonly occurredAt: string
    }
    readonly empty: string
  }
  readonly tasks: {
    readonly unknownOnly: string
    readonly noUnknown: string
    readonly description: string
    readonly caption: string
    readonly columns: {
      readonly status: string
      readonly type: string
      readonly risk: string
      readonly updatedAt: string
    }
    readonly empty: string
    readonly detail: {
      readonly title: string
      readonly id: string
      readonly status: string
      readonly risk: string
      readonly planId: string
      readonly createdAt: string
      readonly updatedAt: string
      readonly unknownTitle: string
      readonly unknownBody: string
    }
    readonly reconciliations: {
      readonly title: string
      readonly refreshHistory: string
      readonly empty: string
      readonly sequence: string
      readonly decision: string
      readonly status: string
      readonly evidence: string
      readonly reason: string
      readonly actor: string
      readonly correction: string
      readonly createdAt: string
      readonly manualTitle: string
      readonly manualHint: string
      readonly outcome: string
      readonly note: string
      readonly stepUpMethod: string
      readonly submit: string
      readonly submitting: string
      readonly submitted: string
      readonly outcomes: {
        readonly succeeded: string
        readonly failed: string
        readonly partiallySucceeded: string
        readonly cancelled: string
        readonly unknown: string
      }
      readonly methods: {
        readonly totp: string
        readonly recoveryCode: string
      }
    }
    readonly risk: {
      readonly low: string
      readonly medium: string
      readonly high: string
      readonly critical: string
    }
  }
  readonly mcp: {
    readonly title: string
    readonly description: string
    readonly formTitle: string
    readonly listTitle: string
    readonly new: string
    readonly alias: string
    readonly aliasHint: string
    readonly profile: string
    readonly endpoint: string
    readonly auth: string
    readonly authStatic: string
    readonly authOAuth: string
    readonly credentialRef: string
    readonly credentialRefHint: string
    readonly scopes: string
    readonly scopesHint: string
    readonly save: string
    readonly saving: string
    readonly remove: string
    readonly empty: string
    readonly selectHint: string
    readonly template: string
    readonly secretNotice: string
    readonly status: string
    readonly upToDate: string
    readonly stale: string
    readonly staleHint: string
    readonly installed: string
    readonly currentVersion: string
    readonly saved: string
    readonly removed: string
  }
  readonly policy: {
    readonly description: string
    readonly global: {
      readonly title: string
      readonly description: string
      readonly empty: string
    }
    readonly node: {
      readonly title: string
      readonly description: string
      readonly selectLabel: string
      readonly selectPlaceholder: string
      readonly selectHint: string
    }
    readonly effectiveTitle: string
    readonly effectiveFrom: string
    readonly inheritanceHint: string
    readonly empty: string
    readonly saved: string
    readonly fields: {
      readonly name: string
      readonly revision: string
      readonly revisionValue: string
      readonly source: string
      readonly resolvedFrom: string
      readonly categories: string
      readonly sampling: string
      readonly upload: string
      readonly samplingNormal: string
      readonly samplingAnomaly: string
      readonly samplingSevere: string
      readonly samplingNormalValue: string
      readonly samplingAnomalyValue: string
      readonly samplingSevereValue: string
      readonly uploadNormal: string
      readonly uploadAnomaly: string
      readonly uploadSevere: string
      readonly uploadNormalValue: string
      readonly uploadAnomalyValue: string
      readonly uploadSevereValue: string
      readonly criticalImmediate: string
      readonly anomaly: string
      readonly anomalyEnabled: string
      readonly anomalyWindow: string
      readonly anomalyWarning: string
      readonly anomalyCritical: string
      readonly anomalyConfirmation: string
      readonly anomalyRecovery: string
      readonly anomalyPauseLearning: string
      readonly samplesValue: PluralMessage
    }
    readonly form: {
      readonly legend: string
      readonly categoriesHint: string
      readonly secondsHint: string
    }
    readonly errors: {
      readonly required: string
      readonly integer: string
      readonly range: string
      readonly nameTooLong: string
    }
    readonly actions: {
      readonly create: string
      readonly save: string
      readonly createGlobal: string
      readonly editGlobal: string
      readonly editNode: string
      readonly override: string
      readonly manage: string
    }
    readonly defaults: {
      readonly globalName: string
      readonly nodeName: string
    }
    readonly dialog: {
      readonly createGlobal: string
      readonly editGlobal: string
      readonly createNode: string
      readonly editNode: string
    }
    readonly scope: {
      readonly global: string
      readonly nodeGroup: string
      readonly node: string
    }
    readonly tiers: {
      readonly caption: string
      readonly tier: string
      readonly policy: string
      readonly state: string
      readonly groupName: string
    }
    readonly state: {
      readonly inUse: string
      readonly overridden: string
      readonly notSet: string
    }
    readonly categories: {
      readonly basic: string
      readonly cpu: string
      readonly memory: string
      readonly disk: string
      readonly network: string
      readonly process: string
      readonly docker: string
      readonly systemd: string
      readonly temperature: string
      readonly power: string
    }
  }
}
