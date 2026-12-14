package restic

import (
	"errors"
	"fmt"
	"net"
	"net/url"
	"path"
	"path/filepath"
	"regexp"
	"strings"
)

// BackendKind is the closed set of repository backends this adapter can reach.
//
// A missing kind is an error, never an implicit local directory. Silent fallback to local would
// turn a typo in an off-host configuration into an on-host backup that looks successful.
type BackendKind string

const (
	// BackendLocal is a repository directory on the Control Plane host.
	BackendLocal BackendKind = "local"
	// BackendS3 is an S3-compatible object store.
	BackendS3 BackendKind = "s3"
	// BackendSSH is an SFTP repository reached with the system ssh client.
	BackendSSH BackendKind = "ssh"
)

// BackendConfig is the operator-supplied repository configuration.
//
// It contains paths and non-secret identifiers only. The repository password and the S3
// credentials are read from Secret files by Engine.New; they are never fields of this struct.
type BackendConfig struct {
	Kind  BackendKind
	Local LocalConfig
	S3    S3Config
	SSH   SSHConfig
}

// LocalConfig configures a repository on a local filesystem path.
type LocalConfig struct {
	// Path is the absolute repository directory. It does not have to exist before `init`.
	Path string
}

// S3Config configures an S3-compatible repository.
type S3Config struct {
	Endpoint string
	Bucket   string
	Prefix   string
	Region   string
	// CredentialsFile is an AWS shared-credentials file. The adapter sets its path in the child
	// environment and never copies the access key or secret into argv, environment values or logs.
	CredentialsFile string
	// Profile selects the section in CredentialsFile. Empty uses "default".
	Profile string
	// AllowInsecureHTTP permits an http:// endpoint only when it is a loopback address (integration
	// harnesses). A non-loopback endpoint must be https.
	AllowInsecureHTTP bool
}

// SSHConfig configures an SFTP repository reached with the system ssh client.
type SSHConfig struct {
	User string
	Host string
	Path string
	// Port is optional. Zero leaves the port to the SSH configuration.
	Port int
}

// Backend is a validated repository target. Its fields are safe to log: they contain no secret.
type Backend struct {
	kind        BackendKind
	repository  string
	options     []string
	environment []string
	description string
}

var (
	regionPattern = regexp.MustCompile(`^[A-Za-z0-9-]+$`)
	userPattern   = regexp.MustCompile(`^[A-Za-z0-9._-]+$`)
	hostPattern   = regexp.MustCompile(`^[A-Za-z0-9._-]+$`)
)

// NewBackend validates exactly one backend configuration and returns its restic repository form.
func NewBackend(config BackendConfig) (Backend, error) {
	kind := BackendKind(strings.ToLower(strings.TrimSpace(string(config.Kind))))
	switch kind {
	case BackendLocal:
		return newLocalBackend(config)
	case BackendS3:
		return newS3Backend(config)
	case BackendSSH:
		return newSSHBackend(config)
	case "":
		return Backend{}, errors.New("restic backend is required (local, s3 or ssh); it is never inferred")
	default:
		return Backend{}, fmt.Errorf("unsupported restic backend %q (want local, s3 or ssh)", config.Kind)
	}
}

func newLocalBackend(config BackendConfig) (Backend, error) {
	if !isZeroS3(config.S3) || !isZeroSSH(config.SSH) {
		return Backend{}, errors.New("s3 or ssh options are set for a local restic backend")
	}
	repository, err := cleanAbsolutePath(config.Local.Path, "local repository path")
	if err != nil {
		return Backend{}, err
	}
	if repository == string(filepath.Separator) {
		return Backend{}, errors.New("local repository path must not be a filesystem root")
	}
	return Backend{
		kind:        BackendLocal,
		repository:  repository,
		description: "local:" + repository,
	}, nil
}

func newS3Backend(config BackendConfig) (Backend, error) {
	if strings.TrimSpace(config.Local.Path) != "" || !isZeroSSH(config.SSH) {
		return Backend{}, errors.New("local or ssh options are set for an s3 restic backend")
	}
	endpoint := strings.TrimRight(strings.TrimSpace(config.S3.Endpoint), "/")
	if endpoint == "" {
		return Backend{}, errors.New("s3 endpoint is required")
	}
	parsed, err := url.Parse(endpoint)
	if err != nil {
		return Backend{}, fmt.Errorf("s3 endpoint is not a URL: %w", err)
	}
	if parsed.Scheme != "https" && parsed.Scheme != "http" {
		return Backend{}, fmt.Errorf("s3 endpoint scheme %q is not http or https", parsed.Scheme)
	}
	if parsed.Host == "" || parsed.Hostname() == "" {
		return Backend{}, errors.New("s3 endpoint needs a host")
	}
	if parsed.User != nil {
		return Backend{}, errors.New("s3 endpoint must not contain credentials")
	}
	if parsed.RawQuery != "" || parsed.Fragment != "" || (parsed.Path != "" && parsed.Path != "/") {
		return Backend{}, errors.New("s3 endpoint must be a scheme and host only")
	}
	if parsed.Scheme == "http" {
		if !config.S3.AllowInsecureHTTP {
			return Backend{}, errors.New("s3 endpoint uses http; use https or explicitly allow insecure http for a loopback harness")
		}
		if !isLoopbackHost(parsed.Hostname()) {
			return Backend{}, errors.New("insecure http is only allowed for a loopback s3 endpoint")
		}
	}
	bucket := strings.TrimSpace(config.S3.Bucket)
	if err := validateS3Segment(bucket, "s3 bucket"); err != nil {
		return Backend{}, err
	}
	prefix := strings.Trim(strings.TrimSpace(config.S3.Prefix), "/")
	if prefix != "" {
		if err := validateS3Prefix(prefix); err != nil {
			return Backend{}, err
		}
	}
	region := strings.TrimSpace(config.S3.Region)
	if region == "" {
		return Backend{}, errors.New("s3 region is required")
	}
	if !regionPattern.MatchString(region) {
		return Backend{}, fmt.Errorf("s3 region %q contains unsupported characters", region)
	}
	credentialsFile := strings.TrimSpace(config.S3.CredentialsFile)
	if credentialsFile == "" {
		return Backend{}, errors.New("s3 credentials file is required")
	}
	credentialsFile, err = filepath.Abs(credentialsFile)
	if err != nil {
		return Backend{}, fmt.Errorf("resolve s3 credentials file: %w", err)
	}
	profile := strings.TrimSpace(config.S3.Profile)
	if profile == "" {
		profile = "default"
	}
	if strings.ContainsAny(profile, "\x00\r\n\t ") {
		return Backend{}, errors.New("s3 profile must not contain whitespace or control characters")
	}
	endpoint = parsed.Scheme + "://" + parsed.Host
	repository := "s3:" + endpoint + "/" + bucket
	if prefix != "" {
		repository += "/" + prefix
	}
	return Backend{
		kind:       BackendS3,
		repository: repository,
		options:    []string{"s3.region=" + region},
		environment: []string{
			"AWS_SHARED_CREDENTIALS_FILE=" + credentialsFile,
			"AWS_PROFILE=" + profile,
			"AWS_SDK_LOAD_CONFIG=1",
			"AWS_EC2_METADATA_DISABLED=true",
		},
		description: repository,
	}, nil
}

func newSSHBackend(config BackendConfig) (Backend, error) {
	if strings.TrimSpace(config.Local.Path) != "" || !isZeroS3(config.S3) {
		return Backend{}, errors.New("local or s3 options are set for an ssh restic backend")
	}
	user := strings.TrimSpace(config.SSH.User)
	if user == "" {
		return Backend{}, errors.New("ssh user is required")
	}
	if !userPattern.MatchString(user) || strings.HasPrefix(user, "-") {
		return Backend{}, fmt.Errorf("ssh user %q contains unsupported characters", user)
	}
	host := strings.TrimSpace(config.SSH.Host)
	if host == "" {
		return Backend{}, errors.New("ssh host is required")
	}
	if !hostPattern.MatchString(host) || strings.HasPrefix(host, "-") {
		return Backend{}, fmt.Errorf("ssh host %q contains unsupported characters", host)
	}
	repositoryPath := strings.TrimSpace(config.SSH.Path)
	if repositoryPath == "" {
		return Backend{}, errors.New("ssh repository path is required")
	}
	if strings.ContainsAny(repositoryPath, "\x00\r\n") {
		return Backend{}, errors.New("ssh repository path contains control characters")
	}
	if !strings.HasPrefix(repositoryPath, "/") {
		return Backend{}, errors.New("ssh repository path must be absolute")
	}
	repositoryPath = path.Clean(repositoryPath)
	if repositoryPath == "/" {
		return Backend{}, errors.New("ssh repository path must not be a filesystem root")
	}
	if config.SSH.Port < 0 || config.SSH.Port > 65535 {
		return Backend{}, fmt.Errorf("ssh port %d is outside [0, 65535] (0 uses the SSH configuration)", config.SSH.Port)
	}
	options := make([]string, 0, 1)
	if config.SSH.Port > 0 {
		options = append(options, fmt.Sprintf("sftp.port=%d", config.SSH.Port))
	}
	repository := "sftp:" + user + "@" + host + ":" + repositoryPath
	return Backend{
		kind:        BackendSSH,
		repository:  repository,
		options:     options,
		description: repository,
	}, nil
}

// Kind reports the configured backend kind.
func (b Backend) Kind() BackendKind { return b.kind }

// Repository is the restic --repo value. It contains no secret.
func (b Backend) Repository() string { return b.repository }

// Options are fixed restic backend options, without the leading -o. They are assembled from
// validated fields, not from arbitrary operator text.
func (b Backend) Options() []string {
	return append([]string(nil), b.options...)
}

// Environment contains only paths and non-secret flags. Secret values are never placed here.
func (b Backend) Environment() []string {
	return append([]string(nil), b.environment...)
}

// Describe is the loggable repository identity. It is intentionally the same value as the
// repository URL for s3/sftp and a prefixed path for local repositories.
func (b Backend) Describe() string { return b.description }

func cleanAbsolutePath(raw, label string) (string, error) {
	value := strings.TrimSpace(raw)
	if value == "" {
		return "", fmt.Errorf("%s is required", label)
	}
	if strings.ContainsAny(value, "\x00\r\n") {
		return "", fmt.Errorf("%s contains control characters", label)
	}
	absolute, err := filepath.Abs(value)
	if err != nil {
		return "", fmt.Errorf("resolve %s: %w", label, err)
	}
	return filepath.Clean(absolute), nil
}

func validateS3Segment(value, label string) error {
	if value == "" {
		return fmt.Errorf("%s is required", label)
	}
	if len(value) > 255 {
		return fmt.Errorf("%s is longer than 255 bytes", label)
	}
	if value == "." || value == ".." || strings.ContainsAny(value, "/\\\x00\r\n\t ") {
		return fmt.Errorf("%s %q contains unsupported characters", label, value)
	}
	return nil
}

func validateS3Prefix(prefix string) error {
	if len(prefix) > 1024 {
		return errors.New("s3 prefix is longer than 1024 bytes")
	}
	if strings.ContainsAny(prefix, "\\\x00\r\n") {
		return errors.New("s3 prefix contains unsupported characters")
	}
	for _, segment := range strings.Split(prefix, "/") {
		if segment == "." || segment == ".." {
			return errors.New("s3 prefix must not contain . or .. path segments")
		}
	}
	return nil
}

func isLoopbackHost(host string) bool {
	if strings.EqualFold(host, "localhost") {
		return true
	}
	ip := net.ParseIP(host)
	return ip != nil && ip.IsLoopback()
}

func isZeroS3(config S3Config) bool {
	profile := strings.TrimSpace(config.Profile)
	// The default profile name is not an S3 selection by itself. A local/ssh backend receives the
	// flag default and must not be rejected for carrying it.
	profileSet := profile != "" && profile != "default"
	return strings.TrimSpace(config.Endpoint) == "" &&
		strings.TrimSpace(config.Bucket) == "" &&
		strings.TrimSpace(config.Prefix) == "" &&
		strings.TrimSpace(config.Region) == "" &&
		strings.TrimSpace(config.CredentialsFile) == "" &&
		!profileSet &&
		!config.AllowInsecureHTTP
}

func isZeroSSH(config SSHConfig) bool {
	return strings.TrimSpace(config.User) == "" &&
		strings.TrimSpace(config.Host) == "" &&
		strings.TrimSpace(config.Path) == "" &&
		config.Port == 0
}
