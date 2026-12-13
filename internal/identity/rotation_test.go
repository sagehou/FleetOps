package identity_test

import (
	"bytes"
	"crypto/tls"
	"crypto/x509"
	"encoding/json"
	"fmt"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"testing"
	"time"

	"github.com/sagehou/FleetOps/internal/identity"
)

func TestKeyRotationKeepsOldKeyOnlyInsideOverlap(t *testing.T) {
	t.Parallel()
	directory := t.TempDir()
	store := identity.NewFileStore(directory)
	oldKey, created, err := store.LoadOrCreate()
	if err != nil || !created {
		t.Fatalf("create initial key: %v created=%v", err, created)
	}
	now := time.Now().UTC()
	rotation, err := store.BeginRotation(now, 5*time.Minute)
	if err != nil {
		t.Fatalf("begin rotation: %v", err)
	}
	if rotation.Old.Fingerprint != oldKey.Fingerprint {
		t.Fatalf("old fingerprint = %q, want %q", rotation.Old.Fingerprint, oldKey.Fingerprint)
	}
	if rotation.New.Fingerprint == oldKey.Fingerprint {
		t.Fatal("rotation generated the same key")
	}

	ring, err := store.LoadRing()
	if err != nil {
		t.Fatalf("load ring: %v", err)
	}
	if ring.Active.Key.Fingerprint != oldKey.Fingerprint {
		t.Fatal("the pending rotation activated the new key before the server accepted it")
	}
	if ring.Pending == nil || ring.Pending.Key.Fingerprint != rotation.New.Fingerprint {
		t.Fatal("the pending key was not persisted")
	}

	// A new process must see the same pending rotation instead of generating another key.
	reopened := identity.NewFileStore(directory)
	pending, ok, err := reopened.PendingRotation()
	if err != nil || !ok {
		t.Fatalf("reload pending rotation: %v ok=%v", err, ok)
	}
	if pending.New.Fingerprint != rotation.New.Fingerprint || pending.IdempotencyKey != rotation.IdempotencyKey {
		t.Fatal("a restarted process did not resume the same rotation")
	}

	serverOverlap := now.Add(4 * time.Minute)
	if err := store.CommitRotation(rotation, serverOverlap, now.Add(time.Second)); err != nil {
		t.Fatalf("commit rotation: %v", err)
	}
	ring, err = store.LoadRing()
	if err != nil {
		t.Fatalf("load committed ring: %v", err)
	}
	if ring.Active.Key.Fingerprint != rotation.New.Fingerprint {
		t.Fatalf("active key = %q, want the rotated key", ring.Active.Key.Fingerprint)
	}
	if len(ring.Previous) != 1 || ring.Previous[0].Key.Fingerprint != oldKey.Fingerprint {
		t.Fatalf("previous keys = %+v, want exactly the superseded key", ring.Previous)
	}
	if ring.Previous[0].OverlapUntil == nil || !ring.Previous[0].OverlapUntil.Equal(serverOverlap) {
		t.Fatalf("overlap deadline = %v, want %v", ring.Previous[0].OverlapUntil, serverOverlap)
	}
	info, err := os.Stat(filepath.Join(directory, identity.KeyFileName))
	if err != nil {
		t.Fatalf("stat key file: %v", err)
	}
	if info.Mode().Perm() != 0o600 {
		t.Fatalf("key file mode = %o, want 600", info.Mode().Perm())
	}
}

func TestPrivateKeyMaterialIsNotSerializable(t *testing.T) {
	t.Parallel()
	pair, err := (identity.MLDSA65Provider{}).Generate()
	if err != nil {
		t.Fatalf("generate key: %v", err)
	}
	seed := pair.Seed()
	if len(seed) == 0 {
		t.Fatal("seed is empty")
	}
	encoded, err := json.Marshal(pair)
	if err != nil {
		t.Fatalf("marshal key: %v", err)
	}
	if bytes.Contains(encoded, seed) {
		t.Fatal("JSON encoding contained the private seed")
	}
	text := fmt.Sprintf("%+v", pair)
	if bytes.Contains([]byte(text), seed) {
		t.Fatal("formatted key contained the private seed")
	}
}

func TestSignedAuthorizationRejectsExpiryAndChangedBindings(t *testing.T) {
	t.Parallel()
	pair, err := (identity.MLDSA65Provider{}).Generate()
	if err != nil {
		t.Fatalf("generate key: %v", err)
	}
	now := time.Now().UTC()
	parameters := map[string]any{"unit": "nginx.service", "action": "restart"}
	parametersHash, err := identity.ParametersFingerprint(parameters)
	if err != nil {
		t.Fatalf("parameters fingerprint: %v", err)
	}
	authorization, err := identity.NewSignedAuthorization(
		"agent-1", "node-1", "resource-1", "systemd.restart", parametersHash, "plan-hash", now)
	if err != nil {
		t.Fatalf("new authorization: %v", err)
	}
	authorization.KeyFingerprint = pair.Fingerprint
	verifier := identity.MLDSA65Verifier{}
	signature, err := (identity.Signer{Key: pair}).SignAuthorization(authorization)
	if err != nil {
		t.Fatalf("sign authorization: %v", err)
	}
	if err := verifier.VerifyAuthorizationAt(authorization, signature, pair.PublicKey, now.Add(time.Minute)); err != nil {
		t.Fatalf("verify within window: %v", err)
	}
	if err := verifier.VerifyAuthorizationAt(authorization, signature, pair.PublicKey, now.Add(identity.MaxAuthorizationValidity+identity.MaxClockSkew+time.Second)); err == nil {
		t.Fatal("an expired authorization verified")
	}
	expected := identity.AuthorizationExpectation{
		Target: "resource-1", Operation: "systemd.restart",
		ParametersHash: parametersHash, PlanFingerprint: "plan-hash", NodeID: "node-1",
	}
	if err := authorization.VerifyBindings(expected); err != nil {
		t.Fatalf("expected bindings: %v", err)
	}
	changedTarget := expected
	changedTarget.Target = "resource-2"
	if err := authorization.VerifyBindings(changedTarget); err == nil {
		t.Fatal("a changed target verified")
	}
	changedParameters := expected
	changedParameters.ParametersHash = "sha256:changed"
	if err := authorization.VerifyBindings(changedParameters); err == nil {
		t.Fatal("changed parameters verified")
	}
	changedNode := expected
	changedNode.NodeID = "node-2"
	if err := authorization.VerifyBindings(changedNode); err == nil {
		t.Fatal("a changed node verified")
	}
}

func TestRotationProofBindsNewKeyAndRejectsTampering(t *testing.T) {
	t.Parallel()
	current, err := (identity.MLDSA65Provider{}).Generate()
	if err != nil {
		t.Fatalf("generate current key: %v", err)
	}
	next, err := (identity.MLDSA65Provider{}).Generate()
	if err != nil {
		t.Fatalf("generate next key: %v", err)
	}
	now := time.Now().UTC()
	proof := identity.NewRotationProof("agent-1", "node-1", current.Fingerprint,
		next.PublicKeyBase64(), identity.AlgorithmMLDSA65, "idem-key-1", now)
	signature, err := identity.SignRotation(proof, current, now)
	if err != nil {
		t.Fatalf("sign rotation: %v", err)
	}
	if err := identity.VerifyRotation(current.PublicKey, proof, signature, now); err != nil {
		t.Fatalf("verify rotation: %v", err)
	}
	canonical, err := proof.Canonical()
	if err != nil {
		t.Fatalf("canonical proof: %v", err)
	}
	if err := identity.Verify(current.PublicKey, canonical, signature); err == nil {
		t.Fatal("a rotation proof verified in the operation-authorization context")
	}
	tampered := proof
	tampered.NewPublicKey = current.PublicKeyBase64()
	if err := identity.VerifyRotation(current.PublicKey, tampered, signature, now); err == nil {
		t.Fatal("a tampered new key verified")
	}
	if err := identity.VerifyRotation(current.PublicKey, proof, signature, now.Add(identity.RotationProofMaxAge+time.Second)); err == nil {
		t.Fatal("an expired rotation proof verified")
	}
}

func TestTLSStrictRequiresHybridAndFallbackReportsClassical(t *testing.T) {
	t.Parallel()
	hybridAddress, hybridPool := startTLSTestServer(t, []tls.CurveID{tls.X25519MLKEM768})
	strict := identity.TLSPolicy{Mode: identity.TLSModeStrict, RootCAs: hybridPool}
	strictConfig, err := strict.ClientConfig()
	if err != nil {
		t.Fatalf("strict config: %v", err)
	}
	if strictConfig.InsecureSkipVerify {
		t.Fatal("strict TLS policy disabled certificate verification")
	}
	connection, err := tls.Dial("tcp", hybridAddress, strictConfig)
	if err != nil {
		t.Fatalf("strict hybrid handshake: %v", err)
	}
	negotiated, err := strict.Negotiation(connection.ConnectionState())
	_ = connection.Close()
	if err != nil {
		t.Fatalf("strict negotiation: %v", err)
	}
	if !negotiated.Hybrid || negotiated.CurveID != tls.X25519MLKEM768 {
		t.Fatalf("strict negotiated curve = %s hybrid=%v", negotiated.CurveID, negotiated.Hybrid)
	}

	classicalAddress, classicalPool := startTLSTestServer(t, []tls.CurveID{tls.X25519})
	if _, err := tls.Dial("tcp", classicalAddress, mustTLSConfig(t, identity.TLSPolicy{
		Mode: identity.TLSModeStrict, RootCAs: classicalPool,
	})); err == nil {
		t.Fatal("strict mode accepted a classical-only TLS peer")
	}
	fallback := identity.TLSPolicy{Mode: identity.TLSModeFallback, RootCAs: classicalPool}
	connection, err = tls.Dial("tcp", classicalAddress, mustTLSConfig(t, fallback))
	if err != nil {
		t.Fatalf("fallback classical handshake: %v", err)
	}
	negotiated, err = fallback.Negotiation(connection.ConnectionState())
	_ = connection.Close()
	if err != nil {
		t.Fatalf("fallback negotiation: %v", err)
	}
	if negotiated.Hybrid {
		t.Fatal("fallback reported a hybrid handshake for a classical-only peer")
	}
}

func TestTLSFallbackAcceptsTLS12ButStrictDoesNot(t *testing.T) {
	t.Parallel()
	address, pool := startTLSVersionTestServer(t, tls.VersionTLS12, tls.VersionTLS12, []tls.CurveID{tls.X25519})
	if _, err := tls.Dial("tcp", address, mustTLSConfig(t, identity.TLSPolicy{
		Mode: identity.TLSModeStrict, RootCAs: pool,
	})); err == nil {
		t.Fatal("strict mode accepted a TLS 1.2 peer")
	}
	fallback := identity.TLSPolicy{Mode: identity.TLSModeFallback, RootCAs: pool}
	connection, err := tls.Dial("tcp", address, mustTLSConfig(t, fallback))
	if err != nil {
		t.Fatalf("fallback TLS 1.2 handshake: %v", err)
	}
	negotiated, err := fallback.Negotiation(connection.ConnectionState())
	_ = connection.Close()
	if err != nil {
		t.Fatalf("fallback TLS 1.2 negotiation: %v", err)
	}
	if negotiated.Version != tls.VersionTLS12 || negotiated.Hybrid {
		t.Fatalf("fallback negotiated version=%x hybrid=%v, want TLS 1.2 classical", negotiated.Version, negotiated.Hybrid)
	}
}

func TestTLSVerificationCannotBeDisabled(t *testing.T) {
	t.Parallel()
	address, _ := startTLSTestServer(t, []tls.CurveID{tls.X25519MLKEM768})
	policy := identity.TLSPolicy{Mode: identity.TLSModeFallback}
	config, err := policy.ClientConfig()
	if err != nil {
		t.Fatalf("client config: %v", err)
	}
	if config.InsecureSkipVerify {
		t.Fatal("TLS configuration disabled certificate verification")
	}
	if _, err := tls.Dial("tcp", address, config); err == nil {
		t.Fatal("a fallback handshake with an untrusted certificate succeeded")
	}
	strict := identity.TLSPolicy{Mode: identity.TLSModeStrict}
	if _, err := tls.Dial("tcp", address, mustTLSConfig(t, strict)); err == nil {
		t.Fatal("a strict handshake with an untrusted certificate succeeded")
	}
}

func mustTLSConfig(t *testing.T, policy identity.TLSPolicy) *tls.Config {
	t.Helper()
	config, err := policy.ClientConfig()
	if err != nil {
		t.Fatalf("TLS config: %v", err)
	}
	return config
}

func startTLSTestServer(t *testing.T, curves []tls.CurveID) (string, *x509.CertPool) {
	t.Helper()
	return startTLSVersionTestServer(t, tls.VersionTLS13, 0, curves)
}

func startTLSVersionTestServer(t *testing.T, minVersion, maxVersion uint16, curves []tls.CurveID) (string, *x509.CertPool) {
	t.Helper()
	server := httptest.NewUnstartedServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		w.WriteHeader(http.StatusNoContent)
	}))
	server.TLS = &tls.Config{
		MinVersion:       minVersion,
		MaxVersion:       maxVersion,
		CurvePreferences: curves,
	}
	server.StartTLS()
	t.Cleanup(server.Close)
	pool := x509.NewCertPool()
	pool.AddCert(server.Certificate())
	return server.Listener.Addr().String(), pool
}
