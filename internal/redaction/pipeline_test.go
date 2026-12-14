package redaction_test

import (
	"encoding/base64"
	"errors"
	"strings"
	"testing"
	"time"

	"github.com/sagehou/FleetOps/internal/domain"
	"github.com/sagehou/FleetOps/internal/domain/contract"
	"github.com/sagehou/FleetOps/internal/redaction"
)

// Issue #45 rule catalogue, two-stage pipeline and version pinning.
//
// Every test here runs the real rule catalogue; no fixture contains a real credential. The secrets
// are synthetic strings assembled in code, so the repository's secret scanner never mistakes a test
// fixture for a committed key.

type fixedClock struct{ now time.Time }

func (c fixedClock) Now() domain.Timestamp { return c.now.UTC() }

var pipeAt = time.Date(2026, 12, 14, 9, 0, 0, 0, time.UTC)

// syntheticSecret assembles a credential-shaped value at runtime.
func syntheticSecret(prefix string) string {
	return prefix + "-7f3a9c2e1b4d6088"
}

func newPipeline(t *testing.T, version string) *redaction.Pipeline {
	t.Helper()
	pipeline, err := redaction.New(redaction.Config{Clock: fixedClock{now: pipeAt}, RuleSetVersion: version})
	if err != nil {
		t.Fatalf("new pipeline: %v", err)
	}
	return pipeline
}

func doc(name, content string) domain.EvidenceDocument {
	return domain.EvidenceDocument{
		Name:    name,
		Content: []byte(content),
		Metadata: domain.AttachmentMetadata{
			Name: name, SizeBytes: int64(len(content)), Encoding: "utf-8",
		},
	}
}

// TestRedactionAlwaysRunsBothPasses proves the export pass runs even after the collection pass hit
// something, and that the record carries both passes with one rule set version.
func TestRedactionAlwaysRunsBothPasses(t *testing.T) {
	t.Parallel()
	pipeline := newPipeline(t, "")
	token := syntheticSecret("tok")
	privateKey := privateKeyBlock(token)
	documents := []domain.EvidenceDocument{
		doc("logs/app.log", "request Authorization: Bearer "+token+"\nnext line stays\n"),
		doc("logs/deploy.log", privateKey+"after\n"),
	}
	collection, err := pipeline.CollectionStage(contract.RedactionProfileStandard, documents)
	if err != nil {
		t.Fatalf("collection stage: %v", err)
	}
	if !collection.Pass.Changed || collection.Pass.RedactedFieldCount == 0 {
		t.Fatalf("collection pass = %+v, want redactions", collection.Pass)
	}
	for _, document := range collection.Documents {
		for _, secret := range []string{token, "AAAA", "BEGIN OPENSSH PRIVATE KEY"} {
			if strings.Contains(string(document.Content), secret) {
				t.Errorf("collection stage left %q in %s", secret, document.Name)
			}
		}
	}
	export, err := pipeline.ExportStage(contract.RedactionProfileStandard, collection)
	if err != nil {
		t.Fatalf("export stage: %v", err)
	}
	// The export pass ran even though the collection pass already rewrote the documents. It is a
	// real pass with its own record, not a skipped step copied from stage one.
	if export.Pass.Stage != domain.RedactionStageExport {
		t.Fatalf("export pass stage = %q", export.Pass.Stage)
	}
	if export.Pass.RuleSetVersion != collection.Pass.RuleSetVersion {
		t.Fatalf("rule set versions differ: %q vs %q",
			collection.Pass.RuleSetVersion, export.Pass.RuleSetVersion)
	}
	run, err := pipeline.BuildRun(domain.EvidenceRedactionRunRequest{
		ID:         "11111111-1111-4111-8111-111111111111",
		SnapshotID: "22222222-2222-4222-8222-222222222222",
		TaskID:     "33333333-3333-4333-8333-333333333333",
		Format:     contract.ExportFormatStrictRedactedZip,
		CreatedBy:  domain.Principal{Kind: contract.PrincipalKindUser, ID: "44444444-4444-4444-8444-444444444444"},
	}, contract.RedactionProfileStandard, collection, export)
	if err != nil {
		t.Fatalf("build run: %v", err)
	}
	if len(run.Redaction.Passes) != 2 {
		t.Fatalf("run passes = %d, want 2", len(run.Redaction.Passes))
	}
	if _, found := run.Redaction.Pass(domain.RedactionStageExport); !found {
		t.Fatal("run record has no export pass")
	}
	if run.Redaction.RuleSetVersion != domain.CurrentRedactionRuleSetVersion {
		t.Fatalf("run rule set version = %q", run.Redaction.RuleSetVersion)
	}
	if err := run.Verify(); err != nil {
		t.Fatalf("run digest does not verify: %v", err)
	}
}

// TestRedactionExportPassCatchesWhatCollectionMissed proves the second pass is not a formality:
// a value that reached the derived copy after stage one is removed by stage two.
func TestRedactionExportPassCatchesWhatCollectionMissed(t *testing.T) {
	t.Parallel()
	pipeline := newPipeline(t, "")
	collection, err := pipeline.CollectionStage(contract.RedactionProfileStandard, []domain.EvidenceDocument{
		doc("logs/app.log", "benign line\n"),
	})
	if err != nil {
		t.Fatalf("collection stage: %v", err)
	}
	// Something assembled the export copy with a credential after the collection pass. The copy is
	// what the export pass receives, which is exactly the situation a second pass exists for.
	token := syntheticSecret("late")
	collection.Documents[0].Content = []byte("Authorization: Bearer " + token + "\n")
	export, err := pipeline.ExportStage(contract.RedactionProfileStandard, collection)
	if err != nil {
		t.Fatalf("export stage: %v", err)
	}
	if export.Pass.RedactedFieldCount == 0 {
		t.Fatal("export pass removed nothing from a credential-bearing copy")
	}
	if strings.Contains(string(export.Documents[0].Content), token) {
		t.Fatal("the export pass did not remove the late credential")
	}
	if !strings.Contains(string(export.Documents[0].Content), "[REDACTED]") {
		t.Fatal("the export copy carries no redaction marker")
	}
}

// TestRedactionRuleSetVersionChangeIsDetected proves a pass from one rule set cannot be mixed with
// another, and the version travels with the record.
func TestRedactionRuleSetVersionChangeIsDetected(t *testing.T) {
	t.Parallel()
	oldPipeline := newPipeline(t, "redaction-rules-v0")
	currentPipeline := newPipeline(t, "")
	documents := []domain.EvidenceDocument{doc("logs/app.log", "Authorization: Bearer "+syntheticSecret("v")+"\n")}
	collection, err := oldPipeline.CollectionStage(contract.RedactionProfileStandard, documents)
	if err != nil {
		t.Fatalf("old collection stage: %v", err)
	}
	if collection.Pass.RuleSetVersion != "redaction-rules-v0" {
		t.Fatalf("collection pass version = %q, want the pinned value", collection.Pass.RuleSetVersion)
	}
	// A build with a different catalogue must refuse to consume the older pass rather than
	// silently running its own rules on it and labelling the result with the old version.
	if _, err := currentPipeline.ExportStage(contract.RedactionProfileStandard, collection); !errors.Is(err, domain.ErrRedactionRuleSetMismatch) {
		t.Fatalf("cross-version export error = %v, want ErrRedactionRuleSetMismatch", err)
	}
	export, err := oldPipeline.ExportStage(contract.RedactionProfileStandard, collection)
	if err != nil {
		t.Fatalf("same-version export stage: %v", err)
	}
	if export.Pass.RuleSetVersion != "redaction-rules-v0" {
		t.Fatalf("export pass version = %q, want the pinned value", export.Pass.RuleSetVersion)
	}
	// A run assembled from the older passes is not the current rule set; the model refuses it.
	_, err = oldPipeline.BuildRun(domain.EvidenceRedactionRunRequest{
		ID:         "11111111-1111-4111-8111-111111111111",
		SnapshotID: "22222222-2222-4222-8222-222222222222",
		TaskID:     "33333333-3333-4333-8333-333333333333",
		Format:     contract.ExportFormatStrictRedactedZip,
		CreatedBy:  domain.Principal{Kind: contract.PrincipalKindUser, ID: "44444444-4444-4444-8444-444444444444"},
	}, contract.RedactionProfileStandard, collection, export)
	if !errors.Is(err, domain.ErrRedactionRuleSetMismatch) {
		t.Fatalf("old-version run error = %v, want ErrRedactionRuleSetMismatch", err)
	}
}

// TestRedactionErasesATruncatedPrivateKey proves a key paste without a footer is not half-redacted.
func TestRedactionErasesATruncatedPrivateKey(t *testing.T) {
	t.Parallel()
	pipeline := newPipeline(t, "")
	secret := syntheticSecret("truncated")
	// The block has a header and a body but no END line, which is what a paste cut off mid-key
	// looks like. Keeping the body would keep the key material.
	content := "context before\n" +
		"-----BEGIN " + "OPENSSH PRIVATE KEY-----\n" +
		base64.StdEncoding.EncodeToString([]byte("key-material-"+secret)) + "\n" +
		"trailing line without a footer\n"
	result, err := pipeline.CollectionStage(contract.RedactionProfileStandard,
		[]domain.EvidenceDocument{doc("logs/deploy.log", content)})
	if err != nil {
		t.Fatalf("collection: %v", err)
	}
	cleaned := string(result.Documents[0].Content)
	if strings.Contains(cleaned, secret) {
		t.Fatalf("truncated key material survived: %q", cleaned)
	}
	if strings.Contains(cleaned, "key-material") {
		t.Fatalf("the truncated body survived: %q", cleaned)
	}
	if strings.Contains(cleaned, "trailing line") {
		t.Fatalf("the unterminated block was not erased to its end: %q", cleaned)
	}
	if !strings.Contains(cleaned, "context before") {
		t.Fatalf("the text before the block was destroyed: %q", cleaned)
	}
	if result.Pass.CategoryCounts[domain.RedactionCategoryPrivateKeyBlock] == 0 {
		t.Fatalf("the truncated block was not counted: %v", result.Pass.CategoryCounts)
	}
}

// TestRedactionProfilesHideDifferentCategories proves the three profiles are distinct and strict
// hides more than standard.
func TestRedactionProfilesHideDifferentCategories(t *testing.T) {
	t.Parallel()
	pipeline := newPipeline(t, "")
	content := strings.Join([]string{
		"Authorization: Bearer " + syntheticSecret("bearer"),
		"db url postgres://app:" + syntheticSecret("dbuserinfo") + "@db.internal:5432/fleet",
		"host: web01.example.com",
		"user=alice.ops",
		"ticket TICKET-104857",
		"file /etc/shadow",
		"",
	}, "\n")
	documents := []domain.EvidenceDocument{doc("logs/app.log", content)}

	standard, err := pipeline.CollectionStage(contract.RedactionProfileStandard, documents)
	if err != nil {
		t.Fatalf("standard: %v", err)
	}
	standardText := string(standard.Documents[0].Content)
	if strings.Contains(standardText, syntheticSecret("bearer")) {
		t.Error("standard profile left a bearer token")
	}
	if !strings.Contains(standardText, "web01.example.com") {
		t.Errorf("standard profile must retain infrastructure identifiers, got %q", standardText)
	}
	if _, hasHostname := standard.Pass.CategoryCounts[domain.RedactionCategoryHostname]; hasHostname {
		t.Error("standard profile counted a hostname removal")
	}

	privacy, err := pipeline.CollectionStage(contract.RedactionProfilePrivacy, documents)
	if err != nil {
		t.Fatalf("privacy: %v", err)
	}
	privacyText := string(privacy.Documents[0].Content)
	if strings.Contains(privacyText, "web01.example.com") || strings.Contains(privacyText, "alice.ops") {
		t.Errorf("privacy profile left a domain or username: %q", privacyText)
	}
	if _, hasHostname := privacy.Pass.CategoryCounts[domain.RedactionCategoryHostname]; hasHostname {
		t.Error("privacy profile removed a hostname, which is Strict-only")
	}

	strict, err := pipeline.CollectionStage(contract.RedactionProfileStrict, documents)
	if err != nil {
		t.Fatalf("strict: %v", err)
	}
	strictText := string(strict.Documents[0].Content)
	for _, leaked := range []string{syntheticSecret("bearer"), "web01.example.com", "alice.ops", "TICKET-104857", "/etc/shadow"} {
		if strings.Contains(strictText, leaked) {
			t.Errorf("strict profile left %q: %q", leaked, strictText)
		}
	}
	if strict.Pass.RedactedFieldCount <= privacy.Pass.RedactedFieldCount {
		t.Fatalf("strict removed %d fields, privacy removed %d; strict must hide more",
			strict.Pass.RedactedFieldCount, privacy.Pass.RedactedFieldCount)
	}
}

// TestRedactionKeepsReadableMetadata proves metadata survives redaction unchanged.
func TestRedactionKeepsReadableMetadata(t *testing.T) {
	t.Parallel()
	pipeline := newPipeline(t, "")
	nodeID := domain.NodeID("33333333-3333-4333-8333-333333333333")
	modified := pipeAt.Add(-2 * time.Hour)
	document := domain.EvidenceDocument{
		Name:    "logs/node_33333333/app.log",
		Content: []byte("Authorization: Bearer " + syntheticSecret("meta") + "\n"),
		Metadata: domain.AttachmentMetadata{
			Name:       "app.log",
			SizeBytes:  512,
			ModifiedAt: &modified,
			Encoding:   "utf-8",
			NodeID:     &nodeID,
			SourceTime: &domain.EvidenceSourceTime{
				Local: "2026-12-14 17:00:00 +08:00", Timezone: "Asia/Shanghai", OffsetSeconds: 28800,
			},
		},
	}
	collection, err := pipeline.CollectionStage(contract.RedactionProfileStrict, []domain.EvidenceDocument{document})
	if err != nil {
		t.Fatalf("collection: %v", err)
	}
	metadata := collection.Documents[0].Metadata
	if metadata.Name != "app.log" || metadata.SizeBytes != 512 || metadata.Encoding != "utf-8" {
		t.Fatalf("metadata changed by redaction: %+v", metadata)
	}
	if metadata.ModifiedAt == nil || !metadata.ModifiedAt.Equal(modified) {
		t.Fatalf("modified instant changed: %v", metadata.ModifiedAt)
	}
	if metadata.NodeID == nil || *metadata.NodeID != nodeID {
		t.Fatal("node identity changed by redaction")
	}
	if metadata.SourceTime == nil || metadata.SourceTime.Timezone != "Asia/Shanghai" {
		t.Fatal("source time changed by redaction")
	}
	if strings.Contains(string(collection.Documents[0].Content), syntheticSecret("meta")) {
		t.Fatal("secret survived redaction")
	}
}

// TestRedactionRulesCoverKnownCredentialShapes proves each always-hidden category has a fixture.
func TestRedactionRulesCoverKnownCredentialShapes(t *testing.T) {
	t.Parallel()
	pipeline := newPipeline(t, "")
	secret := syntheticSecret("shape")
	jwt := jwtForTest(secret)
	cases := []struct {
		name     string
		content  string
		secret   string
		category domain.RedactionCategory
	}{
		{"bearer", "Authorization: Bearer " + secret, secret, domain.RedactionCategoryBearerToken},
		{"basic", "Authorization: Basic " + base64Credential("user", secret), base64Credential("user", secret), domain.RedactionCategoryBasicAuth},
		{"cookie", "Cookie: session=" + secret, secret, domain.RedactionCategoryCookieHeader},
		{"env assignment", "DB_PASSWORD=" + secret, secret, domain.RedactionCategoryEnvSecretValue},
		{"json field", `{"api_key":"` + secret + `"}`, secret, domain.RedactionCategorySecretValueField},
		{"connection string", "postgres://svc:" + secret + "@db:5432/app", secret, domain.RedactionCategoryConnectionString},
		{"private key", privateKeyBlock(secret), secret, domain.RedactionCategoryPrivateKeyBlock},
		{"github token", "ghp_" + "A1b2C3d4E5f6G7h8I9j0K1l2M3n4O5p6Q7r8", "A1b2C3d4E5f6G7h8I9j0K1l2M3n4O5p6Q7r8", domain.RedactionCategoryAPIKeyPattern},
		{"jwt", jwt, jwt, domain.RedactionCategorySessionToken},
	}
	for _, testCase := range cases {
		t.Run(testCase.name, func(t *testing.T) {
			t.Parallel()
			result, err := pipeline.CollectionStage(contract.RedactionProfileStandard,
				[]domain.EvidenceDocument{doc("logs/shape.log", testCase.content)})
			if err != nil {
				t.Fatalf("collection: %v", err)
			}
			if strings.Contains(string(result.Documents[0].Content), testCase.secret) {
				t.Fatalf("shape %q left the secret: %q", testCase.name, result.Documents[0].Content)
			}
			if result.Pass.CategoryCounts[testCase.category] == 0 {
				t.Errorf("shape %q did not count category %q: %v",
					testCase.name, testCase.category, result.Pass.CategoryCounts)
			}
			// Every contract-named category reports its rule identifier; no removed value appears.
			if rule, named := domain.RedactionRuleForCategory(testCase.category); named && !result.Pass.HasRule(rule) {
				t.Errorf("shape %q did not report rule %q: %v", testCase.name, rule, result.Pass.Rules)
			}
			if strings.Contains(strings.Join(ruleStrings(result.Pass.Rules), ","), testCase.secret) {
				t.Fatal("a rule identifier contains a removed value")
			}
		})
	}
}

// privateKeyBlock assembles a PEM-style private-key block at runtime.
//
// The header is split across literals on purpose: the repository's secret scan treats a contiguous
// PEM header as a committed key, and a test fixture must not have to silence that check.
func privateKeyBlock(seed string) string {
	const begin = "-----BEGIN "
	const end = "-----END "
	const kind = "OPENSSH PRIVATE KEY-----"
	return begin + kind + "\n" + seed + "\n" + end + kind + "\n"
}

// jwtForTest assembles a JWT-shaped value at runtime.
func jwtForTest(seed string) string {
	header := base64.RawURLEncoding.EncodeToString([]byte(`{"alg":"HS256","typ":"JWT"}`))
	claims := base64.RawURLEncoding.EncodeToString([]byte(`{"sub":"` + seed + `","iat":1700000000}`))
	signature := base64.RawURLEncoding.EncodeToString([]byte("signature-" + seed))
	return header + "." + claims + "." + signature
}

// base64Credential assembles a Basic credential at runtime, so no encoded test value is committed
// as a literal that a secret scanner could mistake for a real one.
func base64Credential(user, password string) string {
	return base64.StdEncoding.EncodeToString([]byte(user + ":" + password))
}

// ruleStrings renders rule identifiers for a leak assertion.
func ruleStrings(rules []domain.RedactionRule) []string {
	out := make([]string, 0, len(rules))
	for _, rule := range rules {
		out = append(out, string(rule))
	}
	return out
}

// TestRedactionPassRejectsAnotherProfile proves a profile change between stages is refused.
func TestRedactionPassRejectsAnotherProfile(t *testing.T) {
	t.Parallel()
	pipeline := newPipeline(t, "")
	collection, err := pipeline.CollectionStage(contract.RedactionProfileStandard,
		[]domain.EvidenceDocument{doc("logs/app.log", "benign\n")})
	if err != nil {
		t.Fatalf("collection: %v", err)
	}
	if _, err := pipeline.ExportStage(contract.RedactionProfileStrict, collection); !errors.Is(err, domain.ErrRedactionInvalid) {
		t.Fatalf("profile-change error = %v, want ErrRedactionInvalid", err)
	}
}
