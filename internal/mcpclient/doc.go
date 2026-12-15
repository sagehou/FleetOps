// Package mcpclient generates and maintains the FleetOps MCP client configuration for the
// supported third-party MCP clients (Issue #39).
//
// The package is deliberately free of HTTP, database and UI concerns. It owns four pieces of
// behaviour, and every adapter (Web, CLI, docs) calls exactly these:
//
//   - a profile catalogue: which clients are supported, their configuration format, the entry
//     name FleetOps owns and the default configuration path per operating system;
//   - rendering: one deterministic configuration entry per profile, which references a secret
//     through an environment placeholder or a keystore reference and never contains plaintext;
//   - merging: a read-modify-write that preserves every foreign MCP server, backs up the original
//     file before writing and refuses to overwrite a user edit;
//   - freshness: comparing an installed entry with the current contract so an operator is told
//     that a configuration is stale instead of silently using an old endpoint or scope set.
//
// Two rules shape the API:
//
//   - A keystore failure is fatal. The package has no path that writes a credential into an
//     ordinary configuration file, logs it, or falls back to an insecure store.
//   - A user edit is authoritative. An update replaces only the entry this package wrote, and only
//     when the on-disk entry still matches the digest recorded at install time.
package mcpclient
