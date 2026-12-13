// Package enroll implements the Agent-side one-time Bootstrap.
//
// The token is read from stdin or a 0600 file, never from a command-line argument, and
// is used only in an HTTPS request body and Authorization header. It is never placed in
// a URL, a log line or an error. The private identity key is generated locally with
// ML-DSA-65 and kept in a 0600 file; the Control Plane receives only the public key.
package enroll

import (
	"context"
	"crypto/x509"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"net"
	"net/http"
	"net/url"
	"os"
	"strings"
	"time"

	"github.com/sagehou/FleetOps/internal/agent/state"
	"github.com/sagehou/FleetOps/internal/api/generated"
	"github.com/sagehou/FleetOps/internal/buildinfo"
	"github.com/sagehou/FleetOps/internal/identity"
)

// DefaultTimeout bounds one enrollment attempt.
const DefaultTimeout = 30 * time.Second

// MaxClockSkew is how far the host clock may differ from the server's Date header.
const MaxClockSkew = 5 * time.Minute

// Options configure one enrollment.
type Options struct {
	// ServerURL is the Control Plane origin, for example https://fleetops.example.com.
	ServerURL string
	// Token is the one-time bootstrap token. It is never logged or serialized.
	Token string
	// DataDir is the Agent state directory.
	DataDir string
	// CACertFile optionally adds a private CA to the system trust store. TLS
	// verification is always on; there is no insecure-skip-verify option.
	CACertFile string
	// TLSMode selects strict (hybrid post-quantum required) or fallback (hybrid preferred)
	// TLS policy. Empty uses the documented default. Certificate verification is never
	// configurable.
	TLSMode string
	// Timeout bounds the preflight and enrollment requests.
	Timeout time.Duration
	// Now is injectable for tests.
	Now func() time.Time
	// Logger receives safe operational lines. A nil logger discards them.
	Logger *slog.Logger
}

// Result is the safe outcome printed after enrollment.
type Result struct {
	AgentID              string `json:"agent_id"`
	NodeID               string `json:"node_id"`
	KeyAlgorithm         string `json:"key_algorithm"`
	PublicKeyFingerprint string `json:"public_key_fingerprint"`
	Hostname             string `json:"hostname"`
	AlreadyEnrolled      bool   `json:"already_enrolled"`
}

// Preflight is the environment report from the checks that run before any token use.
type Preflight struct {
	Hostname      string `json:"hostname"`
	OS            string `json:"os"`
	Architecture  string `json:"architecture"`
	Kernel        string `json:"kernel"`
	Root          bool   `json:"root"`
	Systemd       bool   `json:"systemd"`
	DataDirectory string `json:"data_directory"`
	Server        string `json:"server"`
	MachineIDHash string `json:"-"`
}

// Run performs the preflight and enrollment.
//
// An existing identity is never replaced. Re-running enroll after a successful
// enrollment returns AlreadyEnrolled without consuming another token or generating a
// new key; that is what makes the install path safe to repeat.
func Run(ctx context.Context, options Options) (Result, error) {
	if options.Now == nil {
		options.Now = time.Now
	}
	if options.Timeout <= 0 {
		options.Timeout = DefaultTimeout
	}
	if options.Logger == nil {
		options.Logger = slog.New(slog.DiscardHandler)
	}
	server, err := normalizeServerURL(options.ServerURL)
	if err != nil {
		return Result{}, err
	}
	if strings.TrimSpace(options.DataDir) == "" {
		return Result{}, errors.New("an Agent data directory is required")
	}
	preflight, err := preflightHost(options.DataDir)
	if err != nil {
		return Result{}, err
	}
	client, err := newHTTPClient(options)
	if err != nil {
		return Result{}, err
	}
	if err := checkServerClock(ctx, client, server, options.Now()); err != nil {
		return Result{}, err
	}

	db, err := state.Open(ctx, options.DataDir)
	if err != nil {
		return Result{}, fmt.Errorf("open Agent state: %w", err)
	}
	defer func() { _ = db.Close() }()
	identities := state.NewIdentityStore(db)
	existing, loadErr := identities.Load(ctx)
	if loadErr != nil && !errors.Is(loadErr, state.ErrNoIdentity) {
		return Result{}, fmt.Errorf("load existing Agent identity: %w", loadErr)
	}
	if loadErr == nil {
		if existing.ServerURL != "" && existing.ServerURL != server.String() {
			return Result{}, fmt.Errorf("this Agent is already enrolled with %s; refusing to point it at %s", existing.ServerURL, server.String())
		}
		if _, keyErr := identity.NewFileStore(options.DataDir).Load(); keyErr != nil {
			return Result{}, fmt.Errorf("the enrolled identity has no usable local key: %w", keyErr)
		}
		return Result{
			AgentID:              existing.AgentIdentityID,
			NodeID:               existing.NodeID,
			KeyAlgorithm:         string(existing.KeyAlgorithm),
			PublicKeyFingerprint: existing.PublicKeyFingerprint,
			Hostname:             preflight.Hostname,
			AlreadyEnrolled:      true,
		}, nil
	}

	store := identity.NewFileStore(options.DataDir)
	key, created, err := store.LoadOrCreate()
	if err != nil {
		return Result{}, fmt.Errorf("prepare Agent identity key: %w", err)
	}
	_ = created
	if !preflight.Root {
		options.Logger.Warn("enrollment is running without root; the install directory must already be writable")
	}
	options.Logger.Info("preflight complete",
		slog.String("hostname", preflight.Hostname),
		slog.String("architecture", preflight.Architecture),
		slog.Bool("root", preflight.Root),
		slog.Bool("systemd", preflight.Systemd),
		slog.String("server", server.String()))

	result, err := submit(ctx, client, server, options.Token, key, preflight)
	if err != nil {
		return Result{}, err
	}
	enrolled := state.AgentIdentity{
		AgentIdentityID:      string(result.Agent.ID),
		NodeID:               string(result.Node.ID),
		KeyAlgorithm:         generated.AgentKeyAlgorithm(key.Algorithm),
		ServerURL:            server.String(),
		PublicKeyFingerprint: key.Fingerprint,
		MachineIDHash:        preflight.MachineIDHash,
		EnrolledAt:           options.Now().UTC().Format(state.TimeLayout),
		UpdatedAt:            options.Now().UTC().Format(state.TimeLayout),
	}
	if err := identities.Save(ctx, enrolled); err != nil {
		return Result{}, fmt.Errorf("save Agent identity: %w", err)
	}
	return Result{
		AgentID:              string(result.Agent.ID),
		NodeID:               string(result.Node.ID),
		KeyAlgorithm:         string(key.Algorithm),
		PublicKeyFingerprint: key.Fingerprint,
		Hostname:             preflight.Hostname,
	}, nil
}

// PreflightOnly runs the environment checks without reading a token or creating a key.
func PreflightOnly(ctx context.Context, options Options) (Preflight, error) {
	if options.Now == nil {
		options.Now = time.Now
	}
	if options.Timeout <= 0 {
		options.Timeout = DefaultTimeout
	}
	server, err := normalizeServerURL(options.ServerURL)
	if err != nil {
		return Preflight{}, err
	}
	if strings.TrimSpace(options.DataDir) == "" {
		return Preflight{}, errors.New("an Agent data directory is required")
	}
	host, err := preflightHost(options.DataDir)
	if err != nil {
		return Preflight{}, err
	}
	client, err := newHTTPClient(options)
	if err != nil {
		return Preflight{}, err
	}
	if err := checkServerClock(ctx, client, server, options.Now()); err != nil {
		return Preflight{}, err
	}
	return Preflight{
		Hostname:      host.Hostname,
		OS:            host.OS,
		Architecture:  host.Architecture,
		Kernel:        host.Kernel,
		Root:          host.Root,
		Systemd:       host.Systemd,
		DataDirectory: options.DataDir,
		Server:        server.String(),
		MachineIDHash: host.MachineIDHash,
	}, nil
}

func submit(ctx context.Context, client *http.Client, server *url.URL, token string, key identity.KeyPair, host hostInfo) (generated.EnrollmentResult, error) {
	token = strings.TrimSpace(token)
	if err := validateToken(token); err != nil {
		return generated.EnrollmentResult{}, err
	}
	requestBody := generated.EnrollmentRequest{
		BootstrapToken: token,
		PublicKey:      key.PublicKeyBase64(),
		KeyAlgorithm:   generated.AgentKeyAlgorithm(key.Algorithm),
		AgentVersion:   buildinfo.Current().Version,
	}
	hostname := host.Hostname
	requestBody.ReportedHostname = &hostname
	requestBody.ReportedPlatform = &generated.PlatformInfo{
		OS:            pointer(host.OS),
		OSVersion:     pointer(host.OSVersion),
		Kernel:        pointer(host.Kernel),
		Architecture:  pointer(host.Architecture),
		MachineIDHash: pointer(host.MachineIDHash),
	}
	raw, err := json.Marshal(requestBody)
	if err != nil {
		return generated.EnrollmentResult{}, fmt.Errorf("encode enrollment request: %w", err)
	}
	request, err := http.NewRequestWithContext(ctx, http.MethodPost, server.String()+"/api/v1/agent/enroll", strings.NewReader(string(raw)))
	if err != nil {
		return generated.EnrollmentResult{}, fmt.Errorf("build enrollment request: %w", err)
	}
	request.Header.Set("Content-Type", "application/json")
	request.Header.Set("Accept", "application/json")
	request.Header.Set("User-Agent", "fleetops-agent/"+buildinfo.Current().Version)
	// The header is the primary credential. The contract also carries the token in the
	// body; both are the same value, and neither is ever added to the URL.
	request.Header.Set("Authorization", "Bearer "+token)
	response, err := client.Do(request)
	if err != nil {
		return generated.EnrollmentResult{}, fmt.Errorf("enrollment request failed: %w", err)
	}
	defer func() { _ = response.Body.Close() }()
	if response.StatusCode != http.StatusCreated {
		return generated.EnrollmentResult{}, responseError(response)
	}
	var result generated.EnrollmentResult
	if err := json.NewDecoder(io.LimitReader(response.Body, 256*1024)).Decode(&result); err != nil {
		return generated.EnrollmentResult{}, fmt.Errorf("decode enrollment response: %w", err)
	}
	if result.Agent.ID == "" || result.Node.ID == "" {
		return generated.EnrollmentResult{}, errors.New("enrollment response is missing the Agent or node identity")
	}
	return result, nil
}

func responseError(response *http.Response) error {
	var problem generated.Problem
	_ = json.NewDecoder(io.LimitReader(response.Body, 64*1024)).Decode(&problem)
	switch response.StatusCode {
	case http.StatusConflict:
		return errors.New("the bootstrap token is expired, consumed or revoked")
	case http.StatusUnauthorized:
		return errors.New("the bootstrap token is not valid")
	case http.StatusUnprocessableEntity, http.StatusBadRequest:
		if problem.Code != "" {
			return fmt.Errorf("enrollment rejected (%s)", problem.Code)
		}
		return errors.New("the enrollment request was rejected")
	case http.StatusTooManyRequests:
		return errors.New("the Control Plane rate limited the enrollment; wait and retry")
	default:
		return fmt.Errorf("enrollment failed with HTTP %d", response.StatusCode)
	}
}

func newHTTPClient(options Options) (*http.Client, error) {
	mode, err := identity.ParseTLSMode(options.TLSMode)
	if err != nil {
		return nil, err
	}
	policy := identity.TLSPolicy{Mode: mode}
	if options.CACertFile != "" {
		pem, err := os.ReadFile(options.CACertFile)
		if err != nil {
			return nil, fmt.Errorf("read CA certificate: %w", err)
		}
		pool, err := x509.SystemCertPool()
		if err != nil {
			pool = x509.NewCertPool()
		}
		if !pool.AppendCertsFromPEM(pem) {
			return nil, errors.New("the CA file does not contain a PEM certificate")
		}
		policy.RootCAs = pool
	}
	tlsConfig, err := policy.ClientConfig()
	if err != nil {
		return nil, fmt.Errorf("build TLS policy: %w", err)
	}
	timeout := options.Timeout
	if timeout <= 0 {
		timeout = DefaultTimeout
	}
	transport := &http.Transport{
		Proxy:                 http.ProxyFromEnvironment,
		TLSClientConfig:       tlsConfig,
		TLSHandshakeTimeout:   10 * time.Second,
		ResponseHeaderTimeout: 15 * time.Second,
	}
	return &http.Client{
		Transport: transport,
		Timeout:   timeout,
		// A redirect could forward the Authorization header to another origin. The
		// enrollment endpoint does not redirect, so a redirect is a failure.
		CheckRedirect: func(*http.Request, []*http.Request) error {
			return http.ErrUseLastResponse
		},
	}, nil
}

func normalizeServerURL(raw string) (*url.URL, error) {
	raw = strings.TrimSpace(raw)
	if raw == "" {
		return nil, errors.New("a Control Plane URL is required")
	}
	parsed, err := url.Parse(raw)
	if err != nil {
		return nil, errors.New("the Control Plane URL is not valid")
	}
	if parsed.Scheme != "https" && parsed.Scheme != "http" {
		return nil, errors.New("the Control Plane URL must use https")
	}
	if parsed.Host == "" || parsed.User != nil || parsed.RawQuery != "" || parsed.Fragment != "" {
		return nil, errors.New("the Control Plane URL must be a bare origin")
	}
	parsed.Path = strings.TrimSuffix(parsed.Path, "/")
	if parsed.Path != "" {
		return nil, errors.New("the Control Plane URL must not contain a path")
	}
	if parsed.Scheme == "http" {
		host := parsed.Hostname()
		if !isLoopback(host) {
			return nil, errors.New("plain HTTP is only accepted for a loopback address; use https")
		}
	}
	parsed.Path = ""
	return parsed, nil
}

func isLoopback(host string) bool {
	if strings.EqualFold(host, "localhost") {
		return true
	}
	ip := net.ParseIP(host)
	return ip != nil && ip.IsLoopback()
}

func checkServerClock(ctx context.Context, client *http.Client, server *url.URL, now time.Time) error {
	request, err := http.NewRequestWithContext(ctx, http.MethodGet, server.String()+"/api/v1/health/live", nil)
	if err != nil {
		return fmt.Errorf("build clock check: %w", err)
	}
	request.Header.Set("User-Agent", "fleetops-agent/"+buildinfo.Current().Version)
	response, err := client.Do(request)
	if err != nil {
		return fmt.Errorf("control plane is unreachable: %w", err)
	}
	defer func() { _ = response.Body.Close() }()
	date := response.Header.Get("Date")
	if date == "" {
		// The Date header is optional HTTP metadata, not a precondition for enrollment.
		// TLS verification has already happened at this point.
		return nil
	}
	serverTime, err := http.ParseTime(date)
	if err != nil {
		return nil
	}
	skew := now.Sub(serverTime)
	if skew < 0 {
		skew = -skew
	}
	if skew > MaxClockSkew {
		return fmt.Errorf("host clock differs from the Control Plane by %s; fix NTP before enrolling (bootstrap tokens expire)", skew.Round(time.Second))
	}
	return nil
}

// ReadTokenFile reads a bootstrap token from a file.
//
// The file must be 0600: a token readable by another local account is not a secret.
func ReadTokenFile(path string) (string, error) {
	info, err := os.Stat(path)
	if err != nil {
		return "", fmt.Errorf("read bootstrap token file: %w", err)
	}
	if !info.Mode().IsRegular() {
		return "", errors.New("the bootstrap token file is not a regular file")
	}
	if info.Mode().Perm()&0o077 != 0 {
		return "", errors.New("the bootstrap token file must be mode 0600")
	}
	raw, err := os.ReadFile(path)
	if err != nil {
		return "", fmt.Errorf("read bootstrap token file: %w", err)
	}
	if len(raw) > 4096 {
		return "", errors.New("the bootstrap token file is unexpectedly large")
	}
	token := strings.TrimSpace(string(raw))
	if err := validateToken(token); err != nil {
		return "", err
	}
	return token, nil
}

func validateToken(token string) error {
	if len(token) < 32 || len(token) > 256 {
		return errors.New("the bootstrap token has an invalid length")
	}
	for _, char := range token {
		switch {
		case char >= 'a' && char <= 'z':
		case char >= 'A' && char <= 'Z':
		case char >= '0' && char <= '9':
		case char == '-', char == '_':
		default:
			return errors.New("the bootstrap token contains an invalid character")
		}
	}
	return nil
}

func pointer(value string) *string {
	if value == "" {
		return nil
	}
	return &value
}
