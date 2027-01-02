package command

import (
	"fmt"
	"io"
	"sort"
	"strings"

	"github.com/sagehou/FleetOps/internal/buildinfo"
	"github.com/sagehou/FleetOps/internal/cli/config"
	"github.com/sagehou/FleetOps/internal/cli/messages"
	"github.com/sagehou/FleetOps/internal/cli/output"
	"github.com/sagehou/FleetOps/internal/domain"
	"github.com/sagehou/FleetOps/internal/i18n"
)

// Version is the client version reported by `--version`.
//
// The binary sets it from internal/buildinfo at start-up; the default keeps a bare `go test`
// build working.
var Version = "dev"

// commandEntry is one command in the help output.
//
// Usage is the literal command line and is never localized: it is what the user must type.
type commandEntry struct {
	// Usage is the command line, without the program name.
	Usage string
	// Key, when set, localizes the description through the catalog.
	Key i18n.MessageID
	// Description is used when Key is empty, or when the catalog has no entry for Key.
	Description string
}

// commandTable is the command tree as data.
//
// The help text and the dispatcher cannot drift silently: TestDocumentedCommandsAreDispatchable
// runs every usage line and fails if a documented command is rejected as unknown.
var commandTable = []commandEntry{
	{Usage: "health [live|ready]", Description: "report Control Plane health (default: ready)"},
	{Usage: "nodes list [--limit N] [--status S] [--search Q]", Description: "list nodes visible to this account"},
	{Usage: "node get <nodeId>", Description: "read one node"},
	{Usage: "node metrics <nodeId>", Description: "read one page of stored metric rollups for one node"},
	{Usage: "collection-policy get <nodeId>", Description: "read the effective collection policy of one node"},
	{Usage: "tasks reconciliations <taskId>", Description: "read the append-only reconciliation history for one task"},
	{Usage: "tasks reconcile --outcome O --evidence ID --note TEXT --step-up-method M --idempotency-key K <taskId>", Description: "submit one manual evidence-backed decision for an Unknown task"},
	{Usage: "mcp config generate --profile P --alias A --endpoint URL --contract-version V", Description: "print a paste-ready MCP client entry without writing anything"},
	{Usage: "mcp config install --profile P --alias A --endpoint URL --contract-version V", Description: "install the entry, preserving other MCP servers and backing up first"},
	{Usage: "mcp config list", Description: "list the MCP client configurations installed on this machine"},
	{Usage: "mcp config status --endpoint URL --contract-version V", Description: "report MCP client configurations that a contract change made stale"},
	{Usage: "mcp config show <alias>", Description: "print the generated entry of one installation"},
	{Usage: "mcp config update <alias> --endpoint URL --contract-version V", Description: "regenerate one entry against the current contract"},
	{Usage: "mcp config rollback <alias>", Description: "restore the newest backup of one client configuration"},
	{Usage: "mcp config rotate <alias> --secret-stdin", Description: "replace the stored credential without rewriting the configuration"},
	{Usage: "mcp config remove <alias>", Description: "remove the FleetOps entry and its stored credential"},
	{Usage: "login [--server URL]", Description: "verify and store the imported browser session cookie (stdin or FLEETOPS_SESSION)"},
	{Usage: "logout", Description: "remove the stored credential"},
	{Usage: "status", Description: "show resolved server, credential and locale settings"},
}

// globalFlagHelp is the flag list shown by help.
var globalFlagHelp = []struct {
	flag string
	help string
}{
	{"--server URL", "Control Plane base URL (flag > env > config file)"},
	{"--output human|json", "human output is localized; JSON is stable and language-neutral"},
	{"--language TAG", "en-US or zh-CN; default from LC_ALL, LANG, then en-US"},
	{"--timeout SECONDS", "per-request timeout (default 30)"},
	{"--version", "print client build information as JSON"},
	{"--help", "show this help"},
}

// environmentHelp lists the environment variables the CLI reads.
//
// The token variable is documented here because it is the supported way to pass a credential
// non-interactively; no flag exists for it on purpose.
var environmentHelp = []struct {
	name string
	help string
}{
	{config.EnvServer, "Control Plane base URL"},
	{config.EnvSession, "credential; never written to disk when set"},
	{config.EnvOutput, "default --output value"},
	{config.EnvLanguage, "default --language value"},
	{config.EnvConfig, "config file path"},
	{config.EnvCredentials, "credential file path"},
	{"LC_ALL, LANG", "language for human output"},
}

// runHelp prints the localized help, or the machine-readable help with `--output json`.
//
// The machine form exists so tooling can enumerate commands, locales and exit codes without
// parsing English prose; it contains no localized text at all.
func (a *App) runHelp(args ...string) int {
	language, formatValue := helpOptions(args)
	if mustFormat(formatValue) == output.FormatJSON {
		if err := i18n.WriteJSON(a.env.Stdout, machineHelp()); err != nil {
			return output.ExitFailure
		}

		return output.ExitOK
	}

	catalog := a.messagesFor(language)
	c := &console{writer: a.env.Stdout}

	c.printf("%s %s\n\n", programName, Version)
	c.printf("%s\n%s\n\n", catalog.T(messages.MsgAppShort), catalog.T(messages.MsgAppDescription))

	c.printf("%s:\n  %s [global flags] <command>\n\n", catalog.T(messages.MsgHelpUsage), programName)
	c.printf("%s:\n", catalog.T(messages.MsgHelpCommands))
	for _, entry := range commandTable {
		description := entry.Description
		if entry.Key != "" {
			description = catalog.T(entry.Key)
		}
		c.printf("  %-48s %s\n", entry.Usage, description)
	}
	c.printf("\n")

	c.printf("%s:\n", catalog.T(messages.MsgHelpGlobalFlags))
	for _, item := range globalFlagHelp {
		c.printf("  %-22s %s\n", item.flag, item.help)
	}
	c.printf("\n")

	c.printf("%s:\n", catalog.T(messages.MsgHelpExamples))
	for _, example := range []string{
		"printf '%s' \"$TOKEN\" | fleetopsctl login --server https://fleetops.example.com",
		"fleetopsctl health",
		"fleetopsctl nodes list --status active --limit 20",
		"fleetopsctl node get 5f1c0c4e-... --output json",
		"fleetopsctl collection-policy get 5f1c0c4e-... --language zh-CN",
		"fleetopsctl mcp config install --profile codex --alias prod --endpoint https://fleetops.example.com/mcp --contract-version 2026-07-28",
		"fleetopsctl mcp config status --endpoint https://fleetops.example.com/mcp --contract-version 2026-07-28",
	} {
		c.printf("  %s\n", example)
	}
	c.printf("\n")

	c.printf("%s:\n", catalog.T(messages.MsgHelpEnvironment))
	for _, item := range environmentHelp {
		c.printf("  %-22s %s\n", item.name, item.help)
	}
	c.printf("\nJSON output is stable and language-neutral; docs/CLI.md documents the exit codes.\n")

	return output.ExitOK
}

// helpOptions extracts the language and output values from the arguments that follow help.
//
// A dedicated scanner is used instead of a flag set because `help` must not reject the flags it
// simply does not need: `fleetopsctl help --server x` is harmless.
func helpOptions(args []string) (language, format string) {
	for index := 0; index < len(args); index++ {
		arg := args[index]
		name, value, hasValue := strings.Cut(arg, "=")
		switch name {
		case "--language", "-language":
			if hasValue {
				language = value

				continue
			}
			if index+1 < len(args) {
				language = args[index+1]
				index++
			}
		case "--output", "-output":
			if hasValue {
				format = value

				continue
			}
			if index+1 < len(args) {
				format = args[index+1]
				index++
			}
		}
	}

	return language, format
}

// runVersion prints build information as JSON.
//
// The document goes through `i18n.WriteJSON`, the same writer the other FleetOps binaries use, so
// the bytes are identical across them. `encoding/json` alone would HTML-escape `<`, `>` and `&`,
// which would make this binary the odd one out the day a version or build string contains one.
func (a *App) runVersion(language string) int {
	if err := i18n.WriteJSON(a.env.Stdout, buildinfo.Current()); err != nil {
		fmt.Fprintf(a.env.Stderr, "%s: %v\n", a.messagesFor(language).T(messages.MsgErrorTitle), err)

		return output.ExitFailure
	}

	return output.ExitOK
}

// helpDocument is the machine-readable help, produced by `--help --output json`.
//
// It exists so tooling can enumerate commands without parsing English prose. The type is
// exported to nothing but the CLI's own tests.
type helpDocument struct {
	Version    string        `json:"version"`
	APIVersion string        `json:"api_version"`
	Locales    []string      `json:"locales"`
	Commands   []helpCommand `json:"commands"`
	ExitCodes  []exitCodeDoc `json:"exit_codes"`
}

// helpCommand is one command in the machine-readable help.
type helpCommand struct {
	Usage string `json:"usage"`
	Name  string `json:"name"`
}

// exitCodeDoc documents one exit code.
type exitCodeDoc struct {
	Code int    `json:"code"`
	Name string `json:"name"`
}

// machineHelp builds the machine-readable help document.
func machineHelp() helpDocument {
	commands := make([]helpCommand, 0, len(commandTable))
	for _, entry := range commandTable {
		name, _, _ := strings.Cut(entry.Usage, " ")
		commands = append(commands, helpCommand{Usage: entry.Usage, Name: name})
	}

	return helpDocument{
		Version:    Version,
		APIVersion: "v1",
		Locales:    localeNames(),
		Commands:   commands,
		ExitCodes:  exitCodeTable(),
	}
}

// localeNames lists the supported locales in a stable order.
func localeNames() []string {
	names := make([]string, 0, len(domain.SupportedLocales))
	names = append(names, domain.SupportedLocales...)
	sort.Strings(names)

	return names
}

// exitCodeTable documents the stable exit codes.
func exitCodeTable() []exitCodeDoc {
	return []exitCodeDoc{
		{output.ExitOK, "ok"},
		{output.ExitFailure, "internal_failure"},
		{output.ExitUsage, "usage"},
		{output.ExitConfig, "config"},
		{output.ExitUnauthenticated, "unauthenticated"},
		{output.ExitPermissionDenied, "permission_denied"},
		{output.ExitNotFound, "not_found"},
		{output.ExitRateLimited, "rate_limited"},
		{output.ExitVersionUnsupported, "version_unsupported"},
		{output.ExitRequestRejected, "request_rejected"},
		{output.ExitUnavailable, "unavailable"},
	}
}

// console writes help lines without treating a closed pipe as a failure.
type console struct {
	writer io.Writer
}

// printf writes a formatted line.
func (c *console) printf(format string, args ...any) {
	_, _ = fmt.Fprintf(c.writer, format, args...)
}
