package command

import (
	"context"
	"errors"
	"flag"
	"io"
	"os"
	"strings"
	"time"

	"github.com/sagehou/FleetOps/internal/cli/apiclient"
	"github.com/sagehou/FleetOps/internal/cli/config"
	"github.com/sagehou/FleetOps/internal/cli/creds"
	"github.com/sagehou/FleetOps/internal/cli/messages"
	"github.com/sagehou/FleetOps/internal/cli/output"
)

// runLogin implements `fleetopsctl login`.
//
// The command stores a credential; it does not implement authentication. Issue #8 owns how a
// token is obtained (interactive login, device flow, token exchange); this command accepts
// whatever that flow produces and keeps it opaque:
//
//   - the token is read from the FLEETOPS_TOKEN environment variable or stdin, never from a
//     command-line flag, because an argument is visible to every user in `ps` and is written
//     to shell history;
//   - it is verified with an authenticated read before being stored, so a broken token fails at
//     login instead of on the next command;
//   - it is written with 0600 permissions and never echoed.
func (a *App) runLogin(ctx context.Context, global, args []string) int {
	// The flag exists so a mistaken `--token` is rejected with a clear explanation instead of
	// "unknown flag": the value must never travel through argv.
	var tokenFlag string
	flags, positional, err := a.parseFlags("login", global, args, func(fs *flag.FlagSet) {
		fs.StringVar(&tokenFlag, "token", "", "rejected: pass the credential on stdin or in FLEETOPS_TOKEN")
	})
	if err != nil {
		return a.usageFailure(flags, err)
	}
	if done, code := a.preflight(flags); done {
		return code
	}
	if len(positional) > 0 {
		return a.usageFailure(flags, errUnexpectedArguments("login", positional))
	}
	if tokenFlag != "" {
		return a.failWithFlags(flags, tokenFlagRejectedError())
	}

	session, err := a.resolveSession(flags)
	if err != nil {
		return a.failWithFlags(flags, err)
	}
	if session.settings.Server == "" {
		return a.fail(session, &output.ConfigError{
			Message: "no server configured",
			Key:     string(messages.MsgErrorMissingServer),
			Args:    map[string]string{"env": config.EnvServer},
		})
	}

	token, source, err := a.readLoginToken(a.env.Env)
	if err != nil {
		return a.fail(session, err)
	}

	client, err := apiclient.New(
		session.settings.Server,
		apiclient.WithTimeout(time.Duration(session.settings.TimeoutSecs)*time.Second),
		apiclient.WithLanguage(session.language),
		apiclient.WithAuthorizer(staticAuthorizer{token: token}),
	)
	if err != nil {
		return a.fail(session, &output.ConfigError{
			Message: err.Error(),
			Key:     string(messages.MsgErrorConfig),
			Cause:   err,
		})
	}

	// Verify before storing: a credential that fails here would otherwise fail on every later
	// command with a confusing error.
	profile, err := client.Profile(ctx)
	if err != nil {
		return a.fail(session, err)
	}

	stored := source != sourceEnvironment
	if stored {
		credential := creds.Credential{
			Method:    creds.MethodBearer,
			Server:    client.BaseURL(),
			Token:     token,
			CreatedAt: a.env.Now().UTC(),
		}
		if saveErr := a.env.CredentialStore.Save(credential); saveErr != nil {
			return a.fail(session, &output.ConfigError{
				Message: saveErr.Error(),
				Key:     string(messages.MsgErrorConfig),
				Cause:   saveErr,
			})
		}
	}

	result := loginResult{
		Server:       client.BaseURL(),
		Username:     profile.Username,
		UserID:       string(profile.UserID),
		Stored:       stored,
		TokenSource:  string(source),
		CredentialAt: a.env.CredentialStore.Path(),
	}

	return a.writeDocument(session, result, func() {
		if stored {
			a.line(session.catalog.Tf(messages.MsgLoginStored, map[string]string{"server": result.Server}))
		} else {
			a.line(session.catalog.Tf(messages.MsgLoginTokenEnv, map[string]string{"env": config.EnvToken}))
		}
		a.line(session.catalog.Tf(messages.MsgLoginVerifiedAs, map[string]string{"username": result.Username}))
	})
}

// loginResult is the JSON document for a successful login.
//
// It never contains the credential, and the field set is stable so a provisioning script can
// read it.
type loginResult struct {
	Server       string `json:"server"`
	Username     string `json:"username"`
	UserID       string `json:"user_id"`
	Stored       bool   `json:"stored"`
	TokenSource  string `json:"token_source"`
	CredentialAt string `json:"credential_path"`
}

// tokenSource names where the credential came from.
type tokenSource string

// Credential sources.
const (
	sourceEnvironment tokenSource = "environment"
	sourceStdin       tokenSource = "stdin"
)

// readLoginToken reads the credential from the environment or stdin.
//
// stdin is accepted so an operator can pipe a token from a secret manager without it ever
// appearing in a process table, a shell history or a terminal scrollback. An interactive
// terminal is not read: a half-implemented prompt would be worse than an explicit error, and
// the interactive flow belongs to Issue #8.
func (a *App) readLoginToken(env []string) (creds.Secret, tokenSource, error) {
	if value := strings.TrimSpace(config.LookupEnv(env, config.EnvToken)); value != "" {
		return creds.Secret(value), sourceEnvironment, nil
	}

	if a.stdinIsTerminal() {
		return "", "", missingStdinError()
	}

	data, err := a.readAllStdin()
	if err != nil {
		return "", "", &output.ConfigError{
			Message: "read credential from stdin: " + err.Error(),
			Key:     string(messages.MsgErrorConfig),
			Cause:   err,
		}
	}
	trimmed := strings.TrimSpace(string(data))
	if trimmed == "" {
		return "", "", missingStdinError()
	}

	return creds.Secret(trimmed), sourceStdin, nil
}

// tokenFlagRejectedError explains why `--token` is refused.
//
// It must not reuse the "supply a credential" sentence: that one would tell the reader to use the
// very flag this call just rejected. The message names the two supported channels instead.
func tokenFlagRejectedError() error {
	return &output.ConfigError{
		Message: "the credential must not be passed as a flag",
		Key:     string(messages.MsgLoginTokenRejected),
		Args:    map[string]string{"env": config.EnvToken},
	}
}

// missingStdinError explains that no credential arrived on stdin.
//
// There is no `--stdin` flag, so this message never mentions one: it describes the pipe the
// caller was supposed to provide.
func missingStdinError() error {
	return &output.ConfigError{
		Message: "no credential supplied",
		Key:     string(messages.MsgLoginNeedStdin),
		Args:    map[string]string{"env": config.EnvToken},
	}
}

// credentialStream is where a piped credential comes from.
func (a *App) credentialStream() io.Reader {
	if a.env.CredentialStream != nil {
		return a.env.CredentialStream
	}

	return os.Stdin
}

// stdinIsTerminal reports whether the credential stream is an interactive terminal.
//
// A non-file reader is a pipe by definition, which is what a test supplies.
func (a *App) stdinIsTerminal() bool {
	file, ok := a.credentialStream().(*os.File)
	if !ok {
		return false
	}
	info, err := file.Stat()
	if err != nil {
		return false
	}

	return info.Mode()&os.ModeCharDevice != 0
}

// readAllStdin reads the piped credential.
//
// The read is bounded: a token is small, and accepting an unbounded stream would let a mistaken
// `cat /dev/urandom | fleetopsctl login` exhaust memory.
func (a *App) readAllStdin() ([]byte, error) {
	const limit = 64 << 10
	data, err := io.ReadAll(io.LimitReader(a.credentialStream(), limit+1))
	if err != nil {
		return nil, err
	}
	if len(data) > limit {
		return nil, errors.New("credential on stdin is too large")
	}

	return data, nil
}

// runLogout implements `fleetopsctl logout`.
func (a *App) runLogout(global, args []string) int {
	flags, positional, err := a.parseFlags("logout", global, args, nil)
	if err != nil {
		return a.usageFailure(flags, err)
	}
	if done, code := a.preflight(flags); done {
		return code
	}
	if len(positional) > 0 {
		return a.usageFailure(flags, errUnexpectedArguments("logout", positional))
	}

	session, err := a.resolveSession(flags)
	if err != nil {
		return a.failWithFlags(flags, err)
	}

	if deleteErr := a.env.CredentialStore.Delete(); deleteErr != nil {
		return a.fail(session, &output.ConfigError{
			Message: deleteErr.Error(),
			Key:     string(messages.MsgErrorConfig),
			Cause:   deleteErr,
		})
	}

	result := logoutResult{Removed: true, CredentialPath: a.env.CredentialStore.Path()}

	return a.writeDocument(session, result, func() {
		a.line(session.catalog.T(messages.MsgLoginLoggedOut))
	})
}

// logoutResult is the JSON document for a successful logout.
type logoutResult struct {
	Removed        bool   `json:"removed"`
	CredentialPath string `json:"credential_path"`
}

// runStatus implements `fleetopsctl status`.
//
// It reports the resolved connection settings and whether a credential is present, without
// contacting the server and without printing the credential. It is the first command to run on
// an unfamiliar host when a script misbehaves.
func (a *App) runStatus(global, args []string) int {
	flags, positional, err := a.parseFlags("status", global, args, nil)
	if err != nil {
		return a.usageFailure(flags, err)
	}
	if done, code := a.preflight(flags); done {
		return code
	}
	if len(positional) > 0 {
		return a.usageFailure(flags, errUnexpectedArguments("status", positional))
	}

	session, err := a.resolveSession(flags)
	if err != nil {
		return a.failWithFlags(flags, err)
	}

	// A stored credential only counts for the server it was issued for: reporting it as present
	// while requests are sent without it would describe a login that does not apply here.
	credentialMethod := ""
	credentialServer := ""
	credentialElsewhere := false
	switch {
	case session.settings.Token != "":
		credentialMethod = string(creds.MethodBearer)
	default:
		if credential, loadErr := a.env.CredentialStore.Load(); loadErr == nil {
			credentialServer = credential.Server
			if sameServer(credential.Server, session.settings.Server) {
				credentialMethod = string(credential.Method)
			} else {
				credentialElsewhere = true
			}
		}
	}

	result := statusResult{
		Server:            session.settings.Server,
		ConfigPath:        a.env.ConfigPath,
		CredentialPath:    a.env.CredentialStore.Path(),
		CredentialPresent: credentialMethod != "",
		CredentialMethod:  credentialMethod,
		CredentialServer:  credentialServer,
		Language:          session.catalog.Locale(),
		Output:            string(session.format),
		ClientVersion:     Version,
		APIVersion:        apiclient.Version,
	}

	return a.writeDocument(session, result, func() {
		catalog := session.catalog
		a.line(catalog.T(messages.MsgStatusTitle))
		a.line("  " + catalog.T(messages.MsgStatusServer) + ": " + a.orNone(catalog, result.Server))
		a.line("  " + catalog.T(messages.MsgStatusCredential) + ": " + result.CredentialPath)
		if result.CredentialPresent {
			a.line("  " + catalog.T(messages.MsgStatusTokenSource) + ": " + result.CredentialMethod)
		} else {
			a.line("  " + catalog.T(messages.MsgStatusLoggedOut))
			if credentialElsewhere {
				// Naming the other server is what turns a silent no-op into a fixable state.
				a.line(catalog.Tf(messages.MsgStatusCredentialElsewhere, map[string]string{"server": credentialServer}))
			}
			a.line(catalog.Tf(messages.MsgStatusAuthenticate, map[string]string{"env": config.EnvToken}))
		}
	})
}

// statusResult is the JSON document for `status`.
type statusResult struct {
	Server            string `json:"server"`
	ConfigPath        string `json:"config_path"`
	CredentialPath    string `json:"credential_path"`
	CredentialPresent bool   `json:"credential_present"`
	CredentialMethod  string `json:"credential_method,omitempty"`
	CredentialServer  string `json:"credential_server,omitempty"`
	Language          string `json:"language"`
	Output            string `json:"output"`
	ClientVersion     string `json:"client_version"`
	APIVersion        string `json:"api_version"`
}

// line writes one human line and ignores the write error.
//
// A closed stdout (`fleetopsctl status | head -1`) is not a command failure: the caller already
// got what it asked for, and reporting a broken pipe as an error would make the exit code lie.
func (a *App) line(text string) {
	_, _ = io.WriteString(a.env.Stdout, text+"\n")
}

// orNone renders an empty value as the localized "none".
func (a *App) orNone(catalog *messages.Catalog, value string) string {
	if value == "" {
		return catalog.T(messages.MsgValueNone)
	}

	return value
}
