package identity

import (
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"errors"
	"fmt"
	"net/http"
	"strings"
	"time"
)

// Agent request authentication headers.
//
// The concrete header names are part of the integration transport introduced by Issue #16.
// The frozen OpenAPI `agentSignature` scheme fixes the semantics (method, path, body digest,
// timestamp, nonce) but not the wire names; #30 may rename them together with its rotation and
// attestation work without changing the signed document below.
const (
	HeaderAgentID   = "X-FleetOps-Agent-Id"
	HeaderTimestamp = "X-FleetOps-Agent-Timestamp"
	HeaderNonce     = "X-FleetOps-Agent-Nonce"
	HeaderSignature = "X-FleetOps-Agent-Signature"
)

// MaxRequestSkew bounds how far an Agent request timestamp may differ from the verifier's
// clock. It is deliberately wider than the 30-second authorisation window: a telemetry
// retry may sit in a durable outbox across a short outage, while the nonce still makes a
// captured request useless after the verifier has seen it.
const MaxRequestSkew = 5 * time.Minute

// ErrInvalidRequestSignature reports an Agent request whose signature, timestamp or nonce
// is not acceptable. The error never contains the signature or the body.
var ErrInvalidRequestSignature = errors.New("agent request signature is not valid")

// SignRequest authenticates one Agent request with the device key.
//
// The signature covers the uppercase method, the request URI (path and query), the SHA-256
// of the exact body bytes that will be sent, the timestamp and the nonce. Signing the body
// digest means a captured request cannot be replayed against another payload; the timestamp
// and nonce make a replayed request expire and be refused.
func SignRequest(key KeyPair, request *http.Request, body []byte, now time.Time) error {
	if request == nil {
		return errors.New("agent request is required")
	}
	if len(key.PublicKey) == 0 {
		return errors.New("agent identity key is required")
	}
	timestamp := now.UTC().Format(time.RFC3339Nano)
	nonce, err := randomNonce()
	if err != nil {
		return err
	}
	canonical := CanonicalRequest(request.Method, request.URL.RequestURI(), body, timestamp, nonce)
	signature, err := key.Sign(canonical)
	if err != nil {
		return fmt.Errorf("sign agent request: %w", err)
	}
	request.Header.Set(HeaderTimestamp, timestamp)
	request.Header.Set(HeaderNonce, nonce)
	request.Header.Set(HeaderSignature, base64.RawURLEncoding.EncodeToString(signature))
	return nil
}

// VerifyRequest checks one Agent request signature against the registered public key.
//
// The caller is responsible for loading the public key from the identity named by
// HeaderAgentID and checking that the identity is still active. This function only proves
// possession of the key and the freshness of the request.
func VerifyRequest(publicKey []byte, request *http.Request, body []byte, now time.Time) error {
	if request == nil {
		return ErrInvalidRequestSignature
	}
	timestamp := strings.TrimSpace(request.Header.Get(HeaderTimestamp))
	nonce := strings.TrimSpace(request.Header.Get(HeaderNonce))
	encoded := strings.TrimSpace(request.Header.Get(HeaderSignature))
	if timestamp == "" || nonce == "" || encoded == "" {
		return fmt.Errorf("%w: missing authentication header", ErrInvalidRequestSignature)
	}
	if len(nonce) > 128 {
		return fmt.Errorf("%w: nonce is too long", ErrInvalidRequestSignature)
	}
	issuedAt, err := time.Parse(time.RFC3339Nano, timestamp)
	if err != nil {
		return fmt.Errorf("%w: timestamp is not RFC 3339", ErrInvalidRequestSignature)
	}
	skew := now.Sub(issuedAt)
	if skew < 0 {
		skew = -skew
	}
	if skew > MaxRequestSkew {
		return fmt.Errorf("%w: request timestamp is outside the accepted window", ErrInvalidRequestSignature)
	}
	signature, err := base64.RawURLEncoding.DecodeString(encoded)
	if err != nil {
		return fmt.Errorf("%w: signature is not base64url", ErrInvalidRequestSignature)
	}
	canonical := CanonicalRequest(request.Method, request.URL.RequestURI(), body, timestamp, nonce)
	if err := Verify(publicKey, canonical, signature); err != nil {
		return fmt.Errorf("%w: %w", ErrInvalidRequestSignature, err)
	}
	return nil
}

// CanonicalRequest returns the deterministic bytes covered by a request signature.
//
// A newline separates the fields because every field is either a fixed-width digest or a
// header value that cannot contain a raw newline after HTTP parsing. The request URI keeps
// the query string in the signed material, so adding a parameter changes the signature.
func CanonicalRequest(method, requestURI string, body []byte, timestamp, nonce string) []byte {
	digest := sha256.Sum256(body)
	return []byte(strings.Join([]string{
		strings.ToUpper(method),
		requestURI,
		hex.EncodeToString(digest[:]),
		timestamp,
		nonce,
	}, "\n"))
}
