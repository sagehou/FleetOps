package redaction_test

import (
	"strings"
	"testing"

	"github.com/sagehou/FleetOps/internal/domain"
	"github.com/sagehou/FleetOps/internal/domain/contract"
	"github.com/sagehou/FleetOps/internal/redaction"
)

// TestCollectorRunsTheCollectionStage proves the Agent-side entry point applies the same catalogue
// and version as the export pass, so stage one and stage two cannot drift apart.
func TestCollectorRunsTheCollectionStage(t *testing.T) {
	t.Parallel()
	collector := redaction.NewCollector(contract.RedactionProfileStandard, fixedClock{now: pipeAt})
	if collector.RuleSetVersion() != domain.CurrentRedactionRuleSetVersion {
		t.Fatalf("collector version = %q, want the current catalogue", collector.RuleSetVersion())
	}
	if collector.Profile() != contract.RedactionProfileStandard {
		t.Fatalf("collector profile = %q", collector.Profile())
	}
	secret := syntheticSecret("collect")
	line := "started ok Authorization: Bearer " + secret + " done"
	cleaned, changed := collector.Scrub(line)
	if !changed {
		t.Fatal("the collector reported no change for a credential-bearing line")
	}
	if strings.Contains(cleaned, secret) {
		t.Fatalf("the collector left the secret: %q", cleaned)
	}
	if !strings.Contains(cleaned, "started ok") {
		t.Fatalf("the collector destroyed ordinary text: %q", cleaned)
	}
	// A credential header is consumed through the end of its line on purpose: a header value can
	// continue past the first token, so keeping a trailing word would risk keeping part of a secret.
	if strings.Contains(cleaned, "done") {
		t.Fatalf("a credential header value survived: %q", cleaned)
	}
	// A clean line reports no change, which is a fact about the line, not a skipped pass: the export
	// pass runs regardless.
	if _, changed := collector.Scrub("ordinary log line"); changed {
		t.Fatal("an ordinary line was reported as redacted")
	}
}
