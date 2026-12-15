package evidencepkg

import (
	"fmt"
	"strings"
	"time"

	"github.com/sagehou/FleetOps/internal/domain/contract"
)

// README.txt generation.
//
// The README records objective facts only: what the package is, which frozen scope and cutoff it
// belongs to, what it contains, which redaction profile and rule set produced it, and what is
// declared missing. It never states a cause, a diagnosis or a conclusion — a reader must be able
// to tell what was observed from what was inferred, and this file only carries the former.

// renderReadme builds the human summary from the request and the manifest it will accompany.
func renderReadme(request Request, manifest Manifest) []byte {
	var text strings.Builder
	writeLine := func(line string) {
		text.WriteString(line)
		text.WriteByte('\n')
	}
	writeLine("FleetOps evidence package")
	writeLine("=========================")
	writeLine("")
	writeLine("Export ID: " + manifest.ExportID)
	writeLine("Format: " + manifest.Format)
	writeLine("Generated at (UTC): " + manifest.GeneratedAt.Format(time.RFC3339))
	writeLine("Evidence cutoff (UTC): " + manifest.CutoffAt.Format(time.RFC3339))
	writeLine("")
	writeLine("Task ID: " + manifest.Core.TaskID)
	if manifest.Core.PlanID != nil {
		writeLine("Plan ID: " + *manifest.Core.PlanID)
	}
	if manifest.Core.PlanFingerprint != "" {
		writeLine("Plan fingerprint: " + manifest.Core.PlanFingerprint)
	}
	writeLine(fmt.Sprintf("Frozen scope entries: %d", len(manifest.Scope)))
	writeLine("")
	writeLine("Contents")
	writeLine("--------")
	writeLine(fmt.Sprintf("Redacted documents: %d", len(request.Run.Documents)))
	writeLine(fmt.Sprintf("Attachments included: %d",
		countStatus(manifest.Files, contract.ManifestEntryStatusIncluded)))
	writeLine(fmt.Sprintf("Attachments included after redaction: %d",
		countStatus(manifest.Files, contract.ManifestEntryStatusRedacted)))
	writeLine(fmt.Sprintf("Attachments marked unscanned: %d",
		countStatus(manifest.Files, contract.ManifestEntryStatusUnscanned)))
	writeLine(fmt.Sprintf("Attachments excluded from this format: %d", request.Run.ExcludedCount()))
	writeLine(fmt.Sprintf("Quarantined attachments (never packaged): %d", request.Run.QuarantinedCount()))
	writeLine("")
	writeLine("Redaction")
	writeLine("---------")
	writeLine("Profile: " + manifest.Redaction.Profile)
	writeLine("Rule set version: " + manifest.Redaction.RuleSetVersion)
	writeLine("Collection pass completed: yes")
	writeLine("Export pass completed: yes")
	writeLine(fmt.Sprintf("Redacted field count: %d", manifest.Redaction.RedactedFieldCount))
	if manifest.Redaction.ScanFailures > 0 {
		writeLine(fmt.Sprintf("Attachments whose scan did not complete: %d",
			manifest.Redaction.ScanFailures))
	}
	writeLine("")
	writeLine("Missing evidence")
	writeLine("----------------")
	if len(manifest.Missing) == 0 {
		writeLine("None declared.")
	} else {
		for _, missing := range manifest.Missing {
			line := fmt.Sprintf("- %s: %s (recorded %s)",
				missing.Source, missing.Reason, missing.RecordedAt.Format(time.RFC3339))
			if missing.Detail != "" {
				line += " — " + missing.Detail
			}
			writeLine(line)
		}
	}
	writeLine("")
	writeLine("Integrity")
	writeLine("---------")
	writeLine("The SHA-256 of the complete ZIP file is delivered in the external .sha256 sidecar.")
	writeLine("manifest.json records the payload SHA-256 in its additive payload_sha256 field:")
	writeLine("the digest of every archive byte before manifest.json. No per-file hashes and no")
	writeLine("checksum file are stored inside this ZIP.")
	return []byte(text.String())
}
