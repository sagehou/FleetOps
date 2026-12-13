package identity_test

import (
	"testing"

	"github.com/sagehou/FleetOps/internal/identity"
)

func TestPurposeSignatureIsDomainSeparated(t *testing.T) {
	t.Parallel()
	key, err := (identity.MLDSA65Provider{}).Generate()
	if err != nil {
		t.Fatalf("generate key: %v", err)
	}
	message := []byte("audit checkpoint payload")
	signature, err := key.SignPurpose(message, identity.SigningContextAuditCheckpoint)
	if err != nil {
		t.Fatalf("sign checkpoint purpose: %v", err)
	}
	if err := identity.VerifyPurpose(key.PublicKey, message, signature, identity.SigningContextAuditCheckpoint); err != nil {
		t.Fatalf("verify checkpoint purpose: %v", err)
	}
	if err := identity.VerifyPurpose(key.PublicKey, message, signature, identity.SigningContextAuthorization); err == nil {
		t.Fatal("a checkpoint signature verified under the authorization purpose")
	}
	if _, err := key.SignPurpose(message, ""); err == nil {
		t.Fatal("an empty signing purpose was accepted")
	}
}
