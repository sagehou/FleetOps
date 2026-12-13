package identity

import (
	"crypto/tls"
	"crypto/x509"
	"errors"
	"fmt"
	"strings"
)

// TLSMode is the Agent's approved TLS policy.
//
// The Control Plane is expected to sit behind a reverse proxy that terminates public TLS. The
// Agent is the client that decides whether a post-quantum hybrid handshake is mandatory or
// merely preferred. Neither mode ever disables certificate verification.
type TLSMode string

// Declared TLS policy modes.
const (
	// TLSModeStrict requires TLS 1.3 and the X25519MLKEM768 hybrid key exchange. A proxy or
	// load balancer that cannot negotiate that group is a hard failure; there is no silent
	// classical fallback.
	TLSModeStrict TLSMode = "strict"
	// TLSModeFallback prefers X25519MLKEM768 but accepts a classical TLS 1.3 or TLS 1.2
	// handshake. It exists for an explicitly configured legacy proxy, and the negotiated group
	// is reported so a downgrade is observable rather than silent.
	TLSModeFallback TLSMode = "fallback"
)

// TLSModeValues lists every declared mode once.
var TLSModeValues = []TLSMode{TLSModeStrict, TLSModeFallback}

// DefaultTLSMode is the compatibility default documented in docs/IDENTITY.md.
//
// A deployment that requires post-quantum key exchange must select strict explicitly; the
// default cannot claim a guarantee the surrounding proxy may not support.
const DefaultTLSMode = TLSModeFallback

// ParseTLSMode validates an operator-supplied mode. An empty value selects the documented
// default rather than guessing.
func ParseTLSMode(raw string) (TLSMode, error) {
	value := TLSMode(strings.ToLower(strings.TrimSpace(raw)))
	if value == "" {
		return DefaultTLSMode, nil
	}
	for _, candidate := range TLSModeValues {
		if value == candidate {
			return value, nil
		}
	}
	return "", fmt.Errorf("unsupported TLS mode %q: use strict or fallback", raw)
}

// TLSPolicy builds a client TLS configuration and verifies the negotiated result.
type TLSPolicy struct {
	// Mode is required.
	Mode TLSMode
	// RootCAs optionally replaces the system trust store. A nil value uses the system store.
	RootCAs *x509.CertPool
	// ServerName is the expected certificate name. Empty lets crypto/tls derive it from the
	// dial address.
	ServerName string
}

// ClientConfig returns a client configuration for the policy.
//
// InsecureSkipVerify is never set. A caller cannot construct a policy that disables certificate
// verification through this API, and VerifyConnection re-checks that the chain was verified
// even if a future edit adds a custom dialer.
func (p TLSPolicy) ClientConfig() (*tls.Config, error) {
	if !isKnownTLSMode(p.Mode) {
		return nil, fmt.Errorf("unsupported TLS mode %q", p.Mode)
	}
	config := &tls.Config{
		MinVersion: tls.VersionTLS13,
		RootCAs:    p.RootCAs,
		ServerName: p.ServerName,
	}
	switch p.Mode {
	case TLSModeStrict:
		// Offering only the hybrid group makes a non-PQ peer fail the handshake instead of
		// silently landing on a classical curve.
		config.CurvePreferences = []tls.CurveID{tls.X25519MLKEM768}
	case TLSModeFallback:
		config.MinVersion = tls.VersionTLS12
		config.CurvePreferences = []tls.CurveID{
			tls.X25519MLKEM768,
			tls.X25519,
			tls.CurveP256,
		}
	}
	config.VerifyConnection = func(state tls.ConnectionState) error {
		return p.VerifyConnectionState(&state)
	}
	return config, nil
}

// TLSNegotiation is the observable result of a completed handshake.
type TLSNegotiation struct {
	Version     uint16
	CurveID     tls.CurveID
	Hybrid      bool
	CipherSuite uint16
}

// VerifyConnectionState enforces the mode's post-handshake requirements.
func (p TLSPolicy) VerifyConnectionState(state *tls.ConnectionState) error {
	if state == nil {
		return errors.New("TLS connection state is missing")
	}
	if len(state.VerifiedChains) == 0 {
		return errors.New("TLS certificate chain was not verified")
	}
	if state.Version < tls.VersionTLS12 {
		return errors.New("TLS version is older than 1.2")
	}
	switch p.Mode {
	case TLSModeStrict:
		if state.Version != tls.VersionTLS13 {
			return errors.New("strict TLS mode requires TLS 1.3")
		}
		if state.CurveID != tls.X25519MLKEM768 {
			return fmt.Errorf("strict TLS mode requires X25519MLKEM768, negotiated %s", curveName(state.CurveID))
		}
	case TLSModeFallback:
		if state.Version == tls.VersionTLS13 && !isAllowedTLS13Curve(state.CurveID) {
			return fmt.Errorf("TLS 1.3 negotiated an unapproved key exchange %s", curveName(state.CurveID))
		}
	default:
		return fmt.Errorf("unsupported TLS mode %q", p.Mode)
	}
	return nil
}

// Negotiation reports whether the completed handshake used a hybrid post-quantum group.
func (p TLSPolicy) Negotiation(state tls.ConnectionState) (TLSNegotiation, error) {
	if err := p.VerifyConnectionState(&state); err != nil {
		return TLSNegotiation{}, err
	}
	return TLSNegotiation{
		Version:     state.Version,
		CurveID:     state.CurveID,
		Hybrid:      isHybridCurve(state.CurveID),
		CipherSuite: state.CipherSuite,
	}, nil
}

func isKnownTLSMode(mode TLSMode) bool {
	for _, candidate := range TLSModeValues {
		if mode == candidate {
			return true
		}
	}
	return false
}

// isHybridCurve reports whether a negotiated group combines a classical key exchange with
// ML-KEM. X25519MLKEM768 is the mode this project selects; the other names are reported as
// hybrid so an operator can distinguish them from X25519.
func isHybridCurve(curve tls.CurveID) bool {
	switch curve {
	case tls.X25519MLKEM768, tls.SecP256r1MLKEM768, tls.SecP384r1MLKEM1024:
		return true
	default:
		return false
	}
}

func isAllowedTLS13Curve(curve tls.CurveID) bool {
	switch curve {
	case tls.X25519MLKEM768, tls.SecP256r1MLKEM768, tls.SecP384r1MLKEM1024,
		tls.X25519, tls.CurveP256, tls.CurveP384:
		return true
	default:
		return false
	}
}

func curveName(curve tls.CurveID) string {
	switch curve {
	case tls.X25519MLKEM768:
		return "X25519MLKEM768"
	case tls.SecP256r1MLKEM768:
		return "SecP256r1MLKEM768"
	case tls.SecP384r1MLKEM1024:
		return "SecP384r1MLKEM1024"
	case tls.X25519:
		return "X25519"
	case tls.CurveP256:
		return "P-256"
	case tls.CurveP384:
		return "P-384"
	default:
		return fmt.Sprintf("curve-%d", curve)
	}
}
