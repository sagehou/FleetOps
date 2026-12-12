package identity_test

import (
	"os"
	"path/filepath"
	"testing"
	"time"

	"github.com/sagehou/FleetOps/internal/identity"
)

func TestMLDSA65SignVerifyAndFingerprint(t *testing.T) {
	t.Parallel()
	provider := identity.MLDSA65Provider{}
	pair, err := provider.Generate()
	if err != nil {
		t.Fatalf("generate: %v", err)
	}
	if len(pair.PublicKey) != 1952 {
		t.Fatalf("public key length = %d, want 1952", len(pair.PublicKey))
	}
	if pair.Fingerprint == "" {
		t.Fatal("fingerprint is empty")
	}
	message := []byte("authorization bytes")
	signature, err := pair.Sign(message)
	if err != nil {
		t.Fatalf("sign: %v", err)
	}
	if err := identity.Verify(pair.PublicKey, message, signature); err != nil {
		t.Fatalf("verify: %v", err)
	}
	tampered := append([]byte(nil), message...)
	tampered[0] ^= 0xff
	if err := identity.Verify(pair.PublicKey, tampered, signature); err == nil {
		t.Fatal("verification accepted a tampered message")
	}
}

func TestParsePublicKeyRejectsArbitraryBytes(t *testing.T) {
	t.Parallel()
	if _, _, err := identity.ParsePublicKeyBase64(identity.AlgorithmMLDSA65, "AAAA"); err == nil {
		t.Fatal("parse accepted a short public key")
	}
}

func TestSignedAuthorizationBindsEveryField(t *testing.T) {
	t.Parallel()
	provider := identity.MLDSA65Provider{}
	pair, err := provider.Generate()
	if err != nil {
		t.Fatalf("generate: %v", err)
	}
	authorization, err := identity.NewSignedAuthorization(
		"agent-1", "node-1", "resource-1", "systemd.restart", "params-hash", "plan-hash", time.Now().UTC())
	if err != nil {
		t.Fatalf("new authorization: %v", err)
	}
	signer := identity.Signer{Key: pair}
	signature, err := signer.SignAuthorization(authorization)
	if err != nil {
		t.Fatalf("sign authorization: %v", err)
	}
	verifier := identity.MLDSA65Verifier{}
	if err := verifier.VerifyAuthorization(authorization, signature, pair.PublicKey); err != nil {
		t.Fatalf("verify authorization: %v", err)
	}
	changed := authorization
	changed.Target = "resource-2"
	if err := verifier.VerifyAuthorization(changed, signature, pair.PublicKey); err == nil {
		t.Fatal("verification accepted a changed target")
	}
}

func TestFileStoreIsExclusiveAndModeRestricted(t *testing.T) {
	t.Parallel()
	directory := t.TempDir()
	store := identity.NewFileStore(directory)
	first, created, err := store.LoadOrCreate()
	if err != nil {
		t.Fatalf("create key: %v", err)
	}
	if !created {
		t.Fatal("first call did not create a key")
	}
	info, err := os.Stat(filepath.Join(directory, identity.KeyFileName))
	if err != nil {
		t.Fatalf("stat key: %v", err)
	}
	if info.Mode().Perm() != 0o600 {
		t.Errorf("key mode = %o, want 600", info.Mode().Perm())
	}
	second, created, err := store.LoadOrCreate()
	if err != nil {
		t.Fatalf("reload key: %v", err)
	}
	if created {
		t.Fatal("second call replaced the key")
	}
	if string(first.Seed()) != string(second.Seed()) {
		t.Fatal("reloaded key differs from the original")
	}
	if err := os.Chmod(filepath.Join(directory, identity.KeyFileName), 0o644); err != nil {
		t.Fatalf("chmod: %v", err)
	}
	if _, err := store.Load(); err == nil {
		t.Fatal("a group-readable key was accepted")
	}
}
