// Package domain contains the FleetOps business model: identities, inventory,
// telemetry, tasks, plans, approvals and audit.
//
// Two rules hold across this package:
//
//  1. State is private. Every lifecycle field is held in an unexported field and can
//     only change through a method that consults the generated transition table, so a
//     caller cannot write an arbitrary state even by mistake.
//  2. No infrastructure. The domain imports only the standard library and the generated
//     contract vocabulary. It never imports HTTP handlers, SQLite drivers or the MCP SDK,
//     which is enforced by a table test in domain_test.go.
//
// Persisted values are the contract enum strings (snake_case). They are machine
// identifiers: never localized, never renamed inside API v1.
package domain
