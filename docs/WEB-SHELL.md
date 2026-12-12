# Web Console shell

This document covers the shell delivered by Issue #6. It is the integration point for the
authentication pages (#8) and the dashboard/node pages (#12); both consume these contracts
instead of adding a second router, API client, theme store or language store.

## Composition

`src/main.tsx` mounts `App`. `App` composes, in order:

1. `ThemeProvider` — one device theme (`system`, `light`, `dark`) applied to
   `document.documentElement[data-theme]`.
2. `SessionProvider` — one boot request for the setup/anonymous/authenticated decision.
3. `LocaleProvider` from Issue #57 — the only language state, seeded with the profile's
   `preferred_locale`, `timezone` and `time_format` once the session is known.
4. `ErrorBoundary` — localized recovery panel for render failures.
5. `Router` — history adapter plus the route table in `src/routes.ts`.

No feature page mounts its own provider or fetches the session. Routes are guarded for
presentation only; the Control Plane still authorizes every API call.

## Routes and page extension

The route table is `src/routes.ts`. It drives the sidebar, the page title and rendering at the
same time. A page is one entry plus one component:

```ts
{
  path: '/nodes/:nodeId',
  labelKey: 'nav.nodes',
  element: NodeDetailPage,
  layout: 'shell',
  nav: false,
}
```

- `layout: 'shell'` renders inside `AppShell`; `layout: 'auth'` renders the route's own
  `AuthLayout` without navigation.
- Named segments are decoded by `matchPath`; no router change is needed for detail pages.
- `nav: false` keeps detail pages out of the sidebar.
- The current route is active on its detail paths as well (`/nodes` stays active on
  `/nodes/:nodeId`).
- Every page must render one `Page` (or `AuthLayout`) with an `h1`; the page title comes from
  the catalog through `labelKey`.

The boot rules live in `src/app/guards.ts` and are covered by unit tests:

- `setup_required` on `/setup` renders; on any other path the console replaces the entry with
  `/setup`.
- `anonymous` on `/login` renders; on any other path the console replaces the entry with
  `/login`.
- `authenticated` on `/login` or `/setup` is moved to `/`; any other path renders normally.

## Session bootstrap (#8 seam)

`src/api/session.ts` defines `SessionGateway` and the HTTP implementation. It is the only
place that knows how boot state is read:

1. `GET /api/v1/setup/status` — an uninitialized instance returns
   `{ "setup_required": true }`. A `404`/`405`/`501` means the endpoint is not present yet;
   the gateway treats the instance as initialized and continues.
2. `GET /api/v1/profile` with the generated `Profile` type — `200` is authenticated, `401` is
   the expected anonymous state, any other failure is a boot error with a retry.

The setup probe is **provisional**: it is not yet in `api/openapi`. Issue #8 owns the setup
mode and should add it to the contract; when it does, replace the local `SetupStatus` shape and
regenerate `schema.gen.ts`. The rest of the gateway already uses the generated contract.

Issue #8 can replace the placeholder bodies of `SetupPage` and `LoginPage` without touching
the shell. When login succeeds it should call `SessionProvider`'s `reload()` (or remount the
app) so the boot state is re-read.

## API client

`src/api/client.ts` is the single transport. Feature pages use generated types:

```ts
const client = createApiClient()
const profile = await client.get<Profile>('/profile')
await client.patch<Profile>('/profile', { preferred_locale: 'zh-CN' })
```

- Base URL defaults to the same-origin `/api/v1`; override with `createApiClient({ baseUrl })`.
- `credentials: 'same-origin'` lets the server session cookie authenticate requests; no token
  is stored in JavaScript.
- Mutations accept `{ idempotencyKey }`; retries are bounded and observable.
- `{ signal }` cancels a request; a caller abort is rethrown, not reported as a server error.
- Non-2xx responses become `ApiError` with `status`, `code` and `requestId`. Render
  `error.code` through the shared `ErrorMessage`; never render `detail` or `title` from the
  problem document (it is untrusted server text).
- `204` resolves to `undefined`; a malformed body is treated as no payload.

There is no page-local DTO. If a field is missing, the contract changes in Issue #3 and the
generator regenerates `schema.gen.ts`.

## Shared components

- `Page` / `AuthLayout` — landmarks and one `h1`.
- `DataTable` — declarative columns; on narrow screens `data-label` turns each row into
  labelled blocks, so the default interaction never needs horizontal scrolling.
- `StatusBadge` — semantic tone plus translated text; meaning is never colour-only.
- `Timestamp` — locale/time-zone-aware `<time>`; invalid values render a dash.
- `LoadingState`, `ErrorMessage` (Issue #57), `EmptyState` (Issue #57) and `ErrorBoundary`.

## Internationalization

Every visible string is a catalog key. Add a key to `src/i18n/catalog/messages.ts`, both
locales, and use it through `useTranslation`; `make i18n-validate` fails for missing parity,
unused keys or inline text. The HTML `lang`/`dir` and the browser title follow the provider, so
they switch with the language. Language selection is available in Settings and on the auth
panel through the shared `LanguagePicker`; the choice is stored per device by
`LocaleProvider`.

The profile's language and time zone seed the provider. Persisting a change back to
`ProfilePreferences` is Issue #8's authenticated settings flow: pass
`LocaleProvider`'s `onPreferenceChange` to the Profile PATCH endpoint there, using the
single-field patch from `web/src/api/locale.ts` so a language change cannot overwrite a zone.

## Theme

`ThemeProvider` stores `fleetops.theme` on the device only, never sends it to the API, follows
`prefers-color-scheme` while set to `system`, and exposes the current value through `useTheme`.
`ThemeSelect` is the only control. CSS tokens for both palettes live in `src/index.css`; adding
a component means using the tokens, not hard-coded colours.

## Verification

GitHub Actions runs the existing `web` job (ESLint, Prettier, typecheck, Vitest coverage and
production build) and the `i18n` job (catalog validation and i18n tests). The unit suite covers
the router, guards, API transport, session gateway, theme and shared components; `App.test.tsx`
smoke-tests every route, both locales, unsupported-locale fallback, setup/anonymous/redirect
states, retry and theme persistence.