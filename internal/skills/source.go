package skills

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/url"
	"strings"
	"time"

	"github.com/sagehou/FleetOps/internal/domain"
)

// DefaultGitHubBaseURL is the fixed raw-content host used by the configured GitHub source.
const DefaultGitHubBaseURL = "https://raw.githubusercontent.com"

// DefaultSourceMaxBytes bounds one fetched declaration.
const DefaultSourceMaxBytes int64 = 256 << 10

// GitHubTrustedSource is one configured immutable GitHub source.
type GitHubTrustedSource struct {
	Repository string
	Ref        string
}

// GitHubConfig configures the configured GitHub distribution source.
//
// BaseURL is the fixed host and path prefix. The request supplies owner/repository, ref and path,
// but it can never supply a URL: the resolver joins validated segments onto BaseURL. A source is
// trusted only when the exact repository and ref pair appears in Trusted.
type GitHubConfig struct {
	BaseURL           string
	Trusted           []GitHubTrustedSource
	HTTPClient        *http.Client
	MaxBytes          int64
	AllowLoopbackHTTP bool
}

// SourceResolver fetches one declaration from the configured GitHub source.
type SourceResolver struct {
	baseURL  *url.URL
	trusted  []GitHubTrustedSource
	client   *http.Client
	maxBytes int64
}

// FetchedBundle is one verified raw declaration.
type FetchedBundle struct {
	Body   []byte
	SHA256 string
	Source domain.SkillSource
}

// NewSourceResolver validates the configured source.
func NewSourceResolver(config GitHubConfig) (*SourceResolver, error) {
	rawBase := strings.TrimSpace(config.BaseURL)
	if rawBase == "" {
		rawBase = DefaultGitHubBaseURL
	}
	parsed, err := url.Parse(rawBase)
	if err != nil {
		return nil, fmt.Errorf("skill source base URL is invalid: %w", err)
	}
	if parsed.User != nil || parsed.RawQuery != "" || parsed.Fragment != "" {
		return nil, errors.New("skill source base URL must not carry user information, a query or a fragment")
	}
	if parsed.Scheme != "https" && (!config.AllowLoopbackHTTP || parsed.Scheme != "http") {
		return nil, errors.New("skill source base URL must use https")
	}
	if parsed.Scheme == "http" && !isLoopbackHost(parsed.Hostname()) {
		return nil, errors.New("skill source plain HTTP is only allowed for a loopback test source")
	}
	if parsed.Path != "" && parsed.Path != "/" {
		return nil, errors.New("skill source base URL must not carry a path prefix")
	}
	maxBytes := config.MaxBytes
	if maxBytes <= 0 {
		maxBytes = DefaultSourceMaxBytes
	}
	if maxBytes > domain.SkillMaxBundleBytes {
		maxBytes = domain.SkillMaxBundleBytes
	}
	client := &http.Client{Timeout: 15 * time.Second}
	if config.HTTPClient != nil {
		copied := *config.HTTPClient
		client = &copied
	}
	client.CheckRedirect = func(request *http.Request, via []*http.Request) error {
		if len(via) == 0 {
			return nil
		}
		first := via[0]
		if request.URL.Scheme != first.URL.Scheme || !strings.EqualFold(request.URL.Host, first.URL.Host) {
			return errors.New("skill source redirect changed origin")
		}
		if len(via) >= 3 {
			return errors.New("skill source redirect limit exceeded")
		}
		return nil
	}
	trusted := make([]GitHubTrustedSource, 0, len(config.Trusted))
	for _, source := range config.Trusted {
		if err := domain.ValidateSkillRepository(source.Repository); err != nil {
			return nil, err
		}
		reference := domain.SkillSource{
			Kind: domain.SkillSourceGitHub, Repository: source.Repository, Ref: source.Ref,
			Path: "skill.json",
		}
		if err := reference.Validate(); err != nil {
			return nil, err
		}
		trusted = append(trusted, source)
	}
	return &SourceResolver{
		baseURL: parsed, trusted: trusted, client: client, maxBytes: maxBytes,
	}, nil
}

// ParseGitHubTrustedSources parses the `owner/repository@ref` comma-separated flag value.
func ParseGitHubTrustedSources(spec string) ([]GitHubTrustedSource, error) {
	spec = strings.TrimSpace(spec)
	if spec == "" {
		return nil, nil
	}
	entries := strings.Split(spec, ",")
	sources := make([]GitHubTrustedSource, 0, len(entries))
	for _, entry := range entries {
		entry = strings.TrimSpace(entry)
		if entry == "" {
			return nil, errors.New("a trusted skill source entry must not be empty")
		}
		repository, ref, ok := strings.Cut(entry, "@")
		if !ok || strings.TrimSpace(repository) == "" || strings.TrimSpace(ref) == "" {
			return nil, fmt.Errorf("trusted skill source %q must be owner/repository@ref", entry)
		}
		repository = strings.TrimSpace(repository)
		ref = strings.TrimSpace(ref)
		if err := domain.ValidateSkillRepository(repository); err != nil {
			return nil, err
		}
		reference := domain.SkillSource{
			Kind: domain.SkillSourceGitHub, Repository: repository, Ref: ref, Path: "skill.json",
		}
		if err := reference.Validate(); err != nil {
			return nil, err
		}
		sources = append(sources, GitHubTrustedSource{Repository: repository, Ref: ref})
	}
	return sources, nil
}

// Fetch retrieves the declaration for one GitHub source. It distinguishes an untrusted source (no
// network access), an unavailable source and a valid response; the caller compares the returned
// digest with the expected one and refuses a mismatch.
func (r *SourceResolver) Fetch(ctx context.Context, source domain.SkillSource) (FetchedBundle, error) {
	if source.Kind != domain.SkillSourceGitHub {
		return FetchedBundle{}, fmt.Errorf("%w: a source resolver only fetches GitHub sources", domain.ErrSkillDeclaration)
	}
	if err := source.Validate(); err != nil {
		return FetchedBundle{}, err
	}
	if !r.trustedSource(source) {
		return FetchedBundle{}, fmt.Errorf("%w: %s@%s", domain.ErrSkillSourceUntrusted, source.Repository, source.Ref)
	}
	endpoint, err := r.bundleURL(source)
	if err != nil {
		return FetchedBundle{}, err
	}
	request, err := http.NewRequestWithContext(ctx, http.MethodGet, endpoint, nil)
	if err != nil {
		return FetchedBundle{}, fmt.Errorf("%w: build request: %w", domain.ErrSkillSourceUnavailable, err)
	}
	request.Header.Set("Accept", "application/json")
	request.Header.Set("User-Agent", "fleetops-skill-source/1")
	response, err := r.client.Do(request)
	if err != nil {
		return FetchedBundle{}, fmt.Errorf("%w: %w", domain.ErrSkillSourceUnavailable, err)
	}
	defer func() { _ = response.Body.Close() }()
	if response.StatusCode != http.StatusOK {
		return FetchedBundle{}, fmt.Errorf("%w: upstream returned HTTP %d", domain.ErrSkillSourceUnavailable, response.StatusCode)
	}
	body, err := io.ReadAll(io.LimitReader(response.Body, r.maxBytes+1))
	if err != nil {
		return FetchedBundle{}, fmt.Errorf("%w: read body: %w", domain.ErrSkillSourceUnavailable, err)
	}
	if int64(len(body)) > r.maxBytes {
		return FetchedBundle{}, fmt.Errorf("%w: the fetched declaration exceeds %d bytes", domain.ErrSkillDeclaration, r.maxBytes)
	}
	digest := SHA256Hex(body)
	return FetchedBundle{Body: body, SHA256: digest, Source: source}, nil
}

func (r *SourceResolver) trustedSource(source domain.SkillSource) bool {
	for _, trusted := range r.trusted {
		if strings.EqualFold(trusted.Repository, source.Repository) && trusted.Ref == source.Ref {
			return true
		}
	}
	return false
}

func (r *SourceResolver) bundleURL(source domain.SkillSource) (string, error) {
	owner, repository, ok := strings.Cut(source.Repository, "/")
	if !ok {
		return "", fmt.Errorf("%w: a GitHub repository must be owner/repository", domain.ErrSkillDeclaration)
	}
	base := strings.TrimRight(r.baseURL.String(), "/")
	segments := []string{
		base,
		url.PathEscape(owner),
		url.PathEscape(repository),
		escapeSkillSegments(source.Ref),
		escapeSkillSegments(source.Path),
	}
	return strings.Join(segments, "/"), nil
}

func escapeSkillSegments(value string) string {
	parts := strings.Split(value, "/")
	escaped := make([]string, 0, len(parts))
	for _, part := range parts {
		escaped = append(escaped, url.PathEscape(part))
	}
	return strings.Join(escaped, "/")
}

// VerifySkillSHA256 compares fetched bytes with a required digest.
func VerifySkillSHA256(data []byte, expected string) (string, error) {
	if err := domain.ValidateSkillSHA256(expected); err != nil {
		return "", err
	}
	digest := SHA256Hex(data)
	if digest != expected {
		return digest, fmt.Errorf("%w: expected %s, got %s", domain.ErrSkillHashMismatch, expected, digest)
	}
	return digest, nil
}

// SHA256Hex returns the lowercase SHA-256 digest of data.
func SHA256Hex(data []byte) string {
	sum := sha256.Sum256(data)
	return hex.EncodeToString(sum[:])
}

func isLoopbackHost(host string) bool {
	if strings.EqualFold(host, "localhost") {
		return true
	}
	address, err := net.ResolveIPAddr("ip", host)
	if err != nil {
		return false
	}
	return address.IP.IsLoopback()
}
