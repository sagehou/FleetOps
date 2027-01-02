// Package command implements the fleetopsctl command tree.
//
// The tree is explicit and small on purpose. Every command maps to exactly one operation the
// Issue #3 contract already publishes; there is no generic "call any path" escape hatch,
// because a CLI that could replay arbitrary requests would be impossible to review and
// impossible to keep stable.
package command

import (
	"context"
	"errors"
	"flag"
	"fmt"
	"io"
	"net/http"
	"strings"
	"time"

	"github.com/sagehou/FleetOps/internal/cli/apiclient"
	"github.com/sagehou/FleetOps/internal/cli/config"
	"github.com/sagehou/FleetOps/internal/cli/creds"
	"github.com/sagehou/FleetOps/internal/cli/messages"
	"github.com/sagehou/FleetOps/internal/cli/output"
	"github.com/sagehou/FleetOps/internal/cli/render"
	"github.com/sagehou/FleetOps/internal/domain"
	"github.com/sagehou/FleetOps/internal/i18n"
)

// programName is the program name used in usage text.
const programName = "fleetopsctl"

// Environment is everything a command needs from the outside world.
//
// Passing it in rather than reading globals keeps a command a function of its inputs, which is
// what makes the mock-server tests deterministic.
type Environment struct {
	// Stdout receives normal output, including the JSON document.
	Stdout io.Writer
	// Stderr receives diagnostics and human error text.
	Stderr io.Writer
	// Env is the process environment as KEY=VALUE entries.
	Env []string
	// Now supplies the clock so stored timestamps are testable.
	Now func() time.Time
	// CredentialStore reads and writes the local credential file.
	CredentialStore creds.Store
	// ConfigPath is the resolved settings file path.
	ConfigPath string
	// HomeDir is the home directory used for local MCP client paths. Empty asks the process.
	HomeDir string
	// GOOS selects the platform-specific default paths. Empty means linux.
	GOOS string
	// CredentialStream is where `login` reads a piped credential; nil means os.Stdin.
	//
	// It is an explicit field rather than a package variable so a test can supply a pipe without
	// depending on the terminal the test binary happened to inherit, and so no global state is
	// mutated while parallel tests run.
	CredentialStream io.Reader
}

// App is the root command tree.
type App struct {
	env Environment
}

// New builds the root command tree.
func New(env Environment) *App {
	if env.Now == nil {
		env.Now = time.Now
	}
	if env.Stdout == nil {
		env.Stdout = io.Discard
	}
	if env.Stderr == nil {
		env.Stderr = io.Discard
	}

	return &App{env: env}
}

// globalFlags are the options accepted by every command.
type globalFlags struct {
	server   string
	output   string
	language string
	timeout  int
	help     bool
	version  bool
}

// session is the fully resolved state one command runs with.
type session struct {
	settings config.Resolved
	catalog  *messages.Catalog
	format   output.Format
	language string
	client   *apiclient.Client
	renderer *render.Renderer
}

// Run dispatches one invocation and returns the process exit code.
//
// Run never panics on bad input and never prints a credential: every path returns either a
// document on stdout, or a localized error plus a stable exit code.
func (a *App) Run(ctx context.Context, args []string) int {
	if len(args) == 0 {
		return a.runHelp()
	}

	// Global flags are extracted from anywhere on the command line before dispatch, so
	// `fleetopsctl --server URL nodes list` and `fleetopsctl nodes list --server URL` are the
	// same request. They are then re-supplied at the front of each command's argument list,
	// because the flag package stops at the first positional argument and a trailing flag
	// would otherwise be silently treated as an extra positional.
	global, rest, splitErr := splitGlobalFlags(args)
	if splitErr != nil {
		return a.usageFailureFromGlobal(global, splitErr)
	}
	if len(rest) == 0 {
		flags, _, parseErr := a.parseFlags(programName, nil, global, nil)
		if parseErr != nil {
			return a.usageFailure(flags, parseErr)
		}
		if flags.version {
			return a.runVersion(flags.language)
		}

		return a.runHelp(global...)
	}

	command, commandArgs := rest[0], rest[1:]
	// A flag that survived extraction is unknown, and a command name never starts with `-`.
	if strings.HasPrefix(command, "-") {
		return a.usageFailureFromGlobal(global, fmt.Errorf("unknown flag %q", command))
	}

	switch command {
	case "help":
		return a.runHelp(global...)
	case "version":
		language, _ := helpOptions(global)

		return a.runVersion(language)
	case "login":
		return a.runLogin(ctx, global, commandArgs)
	case "logout":
		return a.runLogout(global, commandArgs)
	case "status":
		return a.runStatus(global, commandArgs)
	case "health":
		return a.runHealth(ctx, global, commandArgs)
	case "nodes":
		return a.runNodes(ctx, global, commandArgs)
	case "tasks":
		return a.runTasks(ctx, global, commandArgs)
	case "node":
		return a.runNode(ctx, global, commandArgs)
	case "collection-policy":
		return a.runCollectionPolicy(ctx, global, commandArgs)
	case "mcp":
		return a.runMCP(ctx, global, commandArgs)
	}

	return a.unknownCommand(global, command)
}

// globalFlagNames lists the flags that are valid on every command.
//
// A flag that takes a value is listed separately from a boolean one so the scanner never
// mistakes a value for the command name (`--server health` vs `--help health`).
var (
	globalValueFlags = map[string]struct{}{
		"--server": {}, "-server": {},
		"--output": {}, "-output": {},
		"--language": {}, "-language": {},
		"--timeout": {}, "-timeout": {},
	}
	globalBoolFlags = map[string]struct{}{
		"--help": {}, "-h": {}, "-help": {},
		"--version": {}, "-version": {},
	}
)

// splitGlobalFlags removes every global flag from the command line, wherever it appears.
//
// Returns the global flags as a standalone argument list plus the remaining tokens in their
// original order. Removing them before dispatch is what makes flag position irrelevant without
// a hand-written parser: what remains is a plain command, verb and local flag list.
func splitGlobalFlags(args []string) (global, rest []string, err error) {
	for index := 0; index < len(args); index++ {
		arg := args[index]
		if arg == "-" || !strings.HasPrefix(arg, "-") {
			rest = append(rest, arg)

			continue
		}

		// `--flag=value` carries its value inline; `-flag` and `--flag` take the next token.
		name, hasValue := arg, false
		if equals := strings.Index(arg, "="); equals >= 0 {
			name, hasValue = arg[:equals], true
		}

		if _, ok := globalValueFlags[name]; ok {
			global = append(global, arg)
			if !hasValue {
				if index+1 >= len(args) {
					// The flags collected so far are still returned: a caller that asked for JSON
					// must receive JSON even when the command line itself is malformed.
					return global, rest, fmt.Errorf("flag %s requires a value", name)
				}
				global = append(global, args[index+1])
				index++
			}

			continue
		}
		if _, ok := globalBoolFlags[name]; ok {
			global = append(global, arg)

			continue
		}

		// Not a global flag: a command's own flag, or an error the command reports.
		rest = append(rest, arg)
	}

	return global, rest, nil
}

// preflight handles the flags that must work on every command.
//
// It returns done=true when the command must stop, so `fleetopsctl health --help` prints help
// instead of contacting a server.
func (a *App) preflight(flags globalFlags) (bool, int) {
	if flags.version {
		return true, a.runVersion(flags.language)
	}
	if flags.help {
		// Help honours the language and output format the caller asked for.
		return true, a.runHelp("--language", flags.language, "--output", flags.output)
	}

	return false, 0
}

// parseFlags parses a command line, returning the shared flags and the positional arguments.
//
// The returned flags are populated as far as parsing got, so a failure is still rendered in the
// language and format the caller asked for.
func (a *App) parseFlags(name string, global []string, args []string, setup func(*flag.FlagSet)) (globalFlags, []string, error) {
	flags := globalFlags{}
	fs := flag.NewFlagSet(name, flag.ContinueOnError)
	// The flag package prints its own English usage; the CLI renders a localized message, so a
	// second raw line would only duplicate it.
	fs.SetOutput(io.Discard)
	registerGlobalFlags(fs, &flags)
	if setup != nil {
		setup(fs)
	}
	// Global flags are re-supplied first, so a command may still accept `--server` after its
	// verb even though the flag package stops parsing at the first positional argument.
	if err := fs.Parse(append(append([]string{}, global...), args...)); err != nil {
		return flags, nil, err
	}

	return flags, fs.Args(), nil
}

// registerGlobalFlags declares the shared flags on one flag set.
func registerGlobalFlags(fs *flag.FlagSet, flags *globalFlags) {
	fs.StringVar(&flags.server, "server", "", "Control Plane base URL (default: FLEETOPS_SERVER or the config file)")
	fs.StringVar(&flags.output, "output", "", "output format: human or json (default: human)")
	fs.StringVar(&flags.language, "language", "", "language for human output: en-US or zh-CN (default: LANG)")
	fs.IntVar(&flags.timeout, "timeout", 0, "per-request timeout in seconds (default: 30)")
	fs.BoolVar(&flags.help, "help", false, "show this help")
	fs.BoolVar(&flags.version, "version", false, "print client build information as JSON")
}

// unknownCommand reports an unrecognized command or subcommand.
//
// The locale and the output format come from the global flags parsed before dispatch rather than
// from a command flag set: no command flag set exists on this path, and a script that asked for
// JSON must still receive a JSON document when it misspells a command. A typo is the most common
// script failure, so it is the worst place to answer in prose.
func (a *App) unknownCommand(global []string, name string) int {
	language, formatValue := helpOptions(global)
	catalog := a.messagesFor(language)
	usage := &output.UsageError{
		Message: fmt.Sprintf("unknown command %q", name),
		Key:     string(messages.MsgErrorUnknownCommand),
		Args:    map[string]string{"command": name},
	}

	return a.reportError(catalog, mustFormat(formatValue), render.New(catalog), usage)
}

// usageFailureFromGlobal reports a rejected command line using the format the caller asked for.
//
// Dispatch failed before any command flag set existed, so the output format and language are read
// from the global flags directly; `--output json` must not degrade to prose just because the
// command line it was part of was rejected.
func (a *App) usageFailureFromGlobal(global []string, err error) int {
	language, formatValue := helpOptions(global)
	catalog := a.messagesFor(language)
	usage := &output.UsageError{Message: err.Error(), Cause: err}

	return a.reportError(catalog, mustFormat(formatValue), render.New(catalog), usage)
}

// messagesFor resolves the catalog for a language option.
//
// A resolution failure cannot itself be rendered through a catalog, so it falls back to the
// fallback locale; the command that needed the locale still reports the failure.
func (a *App) messagesFor(explicit string) *messages.Catalog {
	locale, err := a.resolveLocale(explicit)
	if err != nil {
		locale = domain.FallbackLocale
	}
	catalog, buildErr := messages.For(locale)
	if buildErr != nil {
		// The bundled catalog is validated by tests; this branch is a build defect, and the
		// fallback keeps the CLI usable instead of crashing.
		catalog, _ = messages.For(domain.FallbackLocale)
	}

	return catalog
}

// mustFormat parses an output value, defaulting to human for an invalid one so an error is
// still rendered instead of lost.
func mustFormat(value string) output.Format {
	format, parseErr := output.ParseFormat(value)
	if parseErr != nil {
		return output.FormatHuman
	}

	return format
}

// resolveSession resolves settings, locale and output format without building a client.
//
// `login`, `logout` and `status` must work before a server is configured, so they resolve only
// what they need.
func (a *App) resolveSession(flags globalFlags) (*session, error) {
	if _, formatErr := output.ParseFormat(flags.output); formatErr != nil {
		return nil, &output.UsageError{Message: formatErr.Error(), Cause: formatErr}
	}

	settings, err := config.Load(a.env.ConfigPath)
	if err != nil {
		return nil, &output.ConfigError{
			Message: err.Error(),
			Key:     string(messages.MsgErrorConfig),
			Cause:   err,
		}
	}
	resolved := config.Resolve(settings, config.Overrides{
		Server:   flags.server,
		Output:   flags.output,
		Language: flags.language,
	}, a.env.Env)
	if flags.timeout > 0 {
		resolved.TimeoutSecs = flags.timeout
	}

	format, formatErr := output.ParseFormat(resolved.Output)
	if formatErr != nil {
		return nil, &output.ConfigError{
			Message: formatErr.Error(),
			Key:     string(messages.MsgErrorConfig),
			Cause:   formatErr,
		}
	}

	// The language may come from the config file, so it is resolved from the merged settings
	// rather than from the flag alone. An explicit value (flag, FLEETOPS_LANGUAGE or the config
	// file) must resolve or fail: printing English to somebody who asked for Chinese would hide a
	// missing catalog. With no explicit value the process locale decides, and an unsupported
	// system locale falls back instead of failing.
	language, localeErr := a.resolveLocale(resolved.Language)
	if localeErr != nil {
		return nil, &output.ConfigError{
			Message: localeErr.Error(),
			Key:     string(messages.MsgErrorConfig),
			Cause:   localeErr,
		}
	}

	catalog, messagesErr := messages.For(language)
	if messagesErr != nil {
		return nil, &output.ConfigError{
			Message: messagesErr.Error(),
			Key:     string(messages.MsgErrorConfig),
			Cause:   messagesErr,
		}
	}

	return &session{
		settings: resolved,
		catalog:  catalog,
		format:   format,
		language: language,
		renderer: render.New(catalog),
	}, nil
}

// resolveLocale applies the locale contract from Issue #57 to this invocation.
//
// `i18n.ResolveLocale` owns the rule set — explicit choice, then LC_ALL, then LANG, then the
// fallback — and validates the explicit value against the domain's supported set. The CLI passes
// the environment through as a lookup function so the rule stays testable and no second
// mechanism grows here.
func (a *App) resolveLocale(explicit string) (string, error) {
	return i18n.ResolveLocale(explicit, func(name string) string {
		return config.LookupEnv(a.env.Env, name)
	}, domain.StaticLocaleCatalog{})
}

// prepare resolves a session and builds the API client.
//
// A missing server is a configuration error, not a transport error: the CLI never guesses an
// endpoint, because guessing would send a credential to an unintended host.
func (a *App) prepare(flags globalFlags) (*session, error) {
	s, err := a.resolveSession(flags)
	if err != nil {
		return nil, err
	}
	if s.settings.Server == "" {
		return nil, &output.ConfigError{
			Message: "no server configured",
			Key:     string(messages.MsgErrorMissingServer),
			Args:    map[string]string{"env": config.EnvServer},
		}
	}

	// A credential file other local users can read is refused before any request is built: using it
	// would leak the token to whoever shares the machine, and it is a local configuration problem,
	// not an authentication failure.
	if err := a.checkCredentialPermissions(); err != nil {
		return nil, err
	}

	// A stored credential for a different Control Plane is not sent, and the operator is told so
	// once, before the request that will come back unauthenticated. A silent omission would look
	// like a server-side permission problem.
	if s.settings.Token == "" {
		if credential, loadErr := a.env.CredentialStore.Load(); loadErr == nil &&
			!sameServer(credential.Server, s.settings.Server) {
			fmt.Fprintf(a.env.Stderr, "%s\n", s.catalog.Tf(messages.MsgStatusCredentialElsewhere, map[string]string{
				"server": credential.Server,
			}))
		}
	}

	options := []apiclient.Option{
		apiclient.WithTimeout(time.Duration(s.settings.TimeoutSecs) * time.Second),
		apiclient.WithLanguage(s.language),
	}
	if authorizer := a.authorizerFor(s.settings); authorizer != nil {
		options = append(options, apiclient.WithAuthorizer(authorizer))
	}
	client, err := apiclient.New(s.settings.Server, options...)
	if err != nil {
		return nil, &output.ConfigError{
			Message: err.Error(),
			Key:     string(messages.MsgErrorConfig),
			Cause:   err,
		}
	}
	s.client = client
	s.settings.Server = client.BaseURL()

	return s, nil
}

// checkCredentialPermissions refuses a credential file that group or others can read.
//
// A missing file is not an error here: the request will fail as unauthenticated with a hint to log
// in, which is the honest answer. An unreadable file is refused as a configuration error.
func (a *App) checkCredentialPermissions() error {
	if config.LookupEnv(a.env.Env, config.EnvSession) != "" {
		// An environment credential never touches the disk, so file permissions are irrelevant.
		return nil
	}

	_, err := a.env.CredentialStore.Load()
	if err == nil || errors.Is(err, creds.ErrNotFound) {
		return nil
	}

	return &output.ConfigError{
		Message: err.Error(),
		Key:     string(messages.MsgErrorConfig),
		Cause:   err,
	}
}

// sameServer reports whether two server strings name the same endpoint.
//
// Comparison happens after normalization, so `https://host` and `https://host/` match while two
// different ports, hosts or base paths do not. A string that cannot be parsed only matches itself,
// which fails closed: an unparseable stored value is never treated as this server's credential.
func sameServer(stored, current string) bool {
	storedEndpoint, err := apiclient.ParseEndpoint(stored)
	if err != nil {
		return stored == current
	}
	currentEndpoint, err := apiclient.ParseEndpoint(current)
	if err != nil {
		return false
	}

	return storedEndpoint.Scheme == currentEndpoint.Scheme &&
		storedEndpoint.Host == currentEndpoint.Host &&
		storedEndpoint.EscapedPath() == currentEndpoint.EscapedPath()
}

// authorizerFor prefers the environment credential over the stored file.
//
// The environment wins so CI and one-off scripts never need to write a credential to disk; the
// stored file is the fallback for interactive use.
func (a *App) authorizerFor(resolved config.Resolved) apiclient.Authorizer {
	if resolved.Token != "" {
		return sessionAuthorizer{cookie: creds.Secret(resolved.Token)}
	}

	// A stored credential is read once here, after prepare() has already validated its
	// permissions, so a request never fails because of a file the command already accepted.
	credential, err := a.env.CredentialStore.Load()
	if err == nil {
		// The credential is bound to the server it was issued for. Sending it to a different
		// server would hand one deployment's session cookie to another, so a mismatched
		// credential is treated as "not signed in" for this server instead.
		if sameServer(credential.Server, resolved.Server) && credential.Method == creds.MethodSession {
			return sessionAuthorizer{cookie: credential.Token, csrf: credential.CSRFToken}
		}

		return nil
	}

	// No credential at all: send no cookie and let the server answer. Health and readiness are
	// public operations in the contract, so requiring a credential would break the one command
	// an operator runs while the Control Plane is degraded. For every other operation the
	// server's 401 is the answer, and it maps to the same exit code.
	return nil
}

// sessionAuthorizer presents the imported browser session cookie and its CSRF token.
//
// It never sends Authorization: ADR-0012 confines human REST to the session cookie and the
// Agent/MCP bearer credentials cannot stand in for a human identity.
type sessionAuthorizer struct {
	cookie creds.Secret
	csrf   creds.Secret
}

// Authorize implements apiclient.Authorizer.
func (s sessionAuthorizer) Authorize(_ context.Context, req *http.Request) error {
	if s.cookie == "" {
		return apiclient.ErrNoCredential
	}
	req.AddCookie(&http.Cookie{Name: "fleetops_session", Value: s.cookie.Reveal()})
	if s.csrf != "" {
		req.Header.Set("X-CSRF-Token", s.csrf.Reveal())
	}

	return nil
}

// Run is the entry point the binary calls.
func Run(ctx context.Context, env Environment, args []string) int {
	return New(env).Run(ctx, args)
}
