/**
 * Web Console application shell.
 *
 * Issue #2 deliberately ships no product UI: routing, layout and every
 * user-visible string belong to Issue #6 and Issue #57. AGENTS.md requires all
 * user-facing text to come from the shared locale catalog, so this skeleton
 * renders structure only — no hard-coded copy — and must not introduce a local
 * translation mechanism of its own.
 */
export function App() {
  return (
    <main className="app-shell" data-testid="app-shell">
      <div className="app-shell__frame" aria-hidden="true" />
    </main>
  )
}
