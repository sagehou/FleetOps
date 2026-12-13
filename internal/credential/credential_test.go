package credential_test

import (
	"strings"
	"testing"

	"github.com/sagehou/FleetOps/internal/credential"
)

func TestGenerateProducesPrefixedHighEntropyValues(t *testing.T) {
	first, err := credential.Generate(credential.PrefixStaticToken)
	if err != nil {
		t.Fatalf("generate: %v", err)
	}
	second, err := credential.Generate(credential.PrefixStaticToken)
	if err != nil {
		t.Fatalf("generate: %v", err)
	}
	if !strings.HasPrefix(first, credential.PrefixStaticToken) || len(first) < 40 {
		t.Fatalf("generated value = %q", first)
	}
	if first == second {
		t.Fatal("two generated credentials are identical")
	}
	if _, err := credential.Generate(""); err == nil {
		t.Fatal("an empty prefix was accepted")
	}
}

func TestHashAndFingerprint(t *testing.T) {
	value := "fms_test-value"
	hash := credential.Hash(value)
	if len(hash) != 64 || strings.ToLower(hash) != hash {
		t.Fatalf("hash = %q, want lowercase SHA-256 hex", hash)
	}
	if credential.Hash(value) != hash {
		t.Fatal("the hash is not deterministic")
	}
	if credential.Fingerprint(hash) != hash[:16] || strings.Contains(credential.Fingerprint(hash), value) {
		t.Fatalf("fingerprint = %q", credential.Fingerprint(hash))
	}
	if !credential.LooksLikeStaticToken(value) || credential.LooksLikeAccessToken(value) {
		t.Fatal("prefix diagnosis is wrong")
	}
}
