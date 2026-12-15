// Package evidencepkg writes and verifies evidence packages (Issue #46).
//
// A package is a ZIP with a fixed internal layout: README.txt, manifest.json and the six
// standard directories the export baseline names (metadata/, timeline/, commands/, logs/,
// resources/, audit/). Two formats share that layout:
//
//   - `aes256_zip` encrypts every file entry with WinZip AES-256 (AE-2), using an independent
//     password per package. The password is generated in-process from the system CSPRNG and
//     never leaves the caller that showed it once: nothing in this package stores, logs or
//     embeds it.
//   - `strict_redacted_zip` is not encrypted. It is admitted only when every entry is a
//     #45 derived copy and every attachment decision came back clean — or, for a
//     passphrase-protected archive, unscanned with an explicit confirmation. A package built
//     from anything else is refused rather than produced.
//
// Integrity is ZIP-wide only. There are no per-file hashes and no checksum file inside the
// archive, which matches the baseline and the contract's EvidenceManifest/ExportPackageIntegrity
// schemas. The complete-file SHA-256 is delivered in an external `.sha256` sidecar; the
// manifest records the digest of the package payload (every byte before manifest.json), because
// a file cannot contain the hash of itself.
//
// The package never rebuilds redaction or scanning: it consumes the frozen
// domain.EvidenceRedactionRun (#45), re-derives every attachment decision, verifies each
// document against the digest the run recorded, and refuses the whole package on any
// disagreement. That is the #45/#46 boundary: #45 produces the derived copy and its decisions,
// #46 decides only how the copy is packaged.
package evidencepkg
