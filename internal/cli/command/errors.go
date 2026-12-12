package command

import (
	"errors"
	"fmt"

	"github.com/sagehou/FleetOps/internal/api/generated"
	"github.com/sagehou/FleetOps/internal/cli/messages"
	"github.com/sagehou/FleetOps/internal/cli/output"
	"github.com/sagehou/FleetOps/internal/cli/render"
	"github.com/sagehou/FleetOps/internal/i18n"
)

// reportError writes one failure and returns its exit code.
//
// The JSON form goes to stdout so a script parses it from the same stream as a successful
// document; the human form goes to stderr so it never mixes with data. The choice follows the
// requested output format rather than the terminal state, so a redirected `--output json` run
// still produces a parseable error.
func (a *App) reportError(catalog *messages.Catalog, format output.Format, renderer *render.Renderer, err error) int {
	code := output.ExitCode(err)

	if format == output.FormatJSON {
		document := output.JSONError{Error: output.ProblemFor(err), ExitCode: code}
		if writeErr := i18n.WriteJSON(a.env.Stdout, document); writeErr != nil {
			fmt.Fprintf(a.env.Stderr, "%s: %v\n", catalog.T(messages.MsgErrorTitle), writeErr)
		}

		return code
	}

	// A local usage or configuration failure is not an API problem: it is explained from the
	// catalog so the reader gets a sentence rather than an empty problem block.
	if text, ok := localExplanation(catalog, err); ok {
		fmt.Fprintf(a.env.Stderr, "%s: %s\n", catalog.T(messages.MsgErrorTitle), text)

		return code
	}

	renderer.Error(a.env.Stderr, err)

	return code
}

// fail reports an error from a prepared session.
func (a *App) fail(session *session, err error) int {
	return a.reportError(session.catalog, session.format, session.renderer, err)
}

// failWithFlags reports an error raised before a session exists.
func (a *App) failWithFlags(flags globalFlags, err error) int {
	catalog := a.messagesFor(flags.language)

	return a.reportError(catalog, mustFormat(flags.output), render.New(catalog), err)
}

// localExplanation renders a usage or configuration failure in the resolved locale.
//
// The machine-safe English message is appended in parentheses because it names the exact flag
// or file at fault, and translating an identifier would make it unsearchable.
func localExplanation(catalog *messages.Catalog, err error) (string, bool) {
	usage := &output.UsageError{}
	configuration := &output.ConfigError{}

	switch {
	case errors.As(err, &usage):
		return explain(catalog, usage.Key, usage.Args, usage.Message), true
	case errors.As(err, &configuration):
		return explain(catalog, configuration.Key, configuration.Args, configuration.Message), true
	default:
		return "", false
	}
}

// explain renders a catalog key with arguments, adding the English detail when the key is a
// generic heading rather than the specific reason.
func explain(catalog *messages.Catalog, key string, args map[string]string, detail string) string {
	if key == "" {
		return detail
	}
	text := catalog.Tf(i18n.MessageID(key), args)
	if text == "" || text == key {
		return detail
	}
	if detail == "" {
		return text
	}

	return fmt.Sprintf("%s (%s)", text, detail)
}

// usageFailure reports a rejected command line.
func (a *App) usageFailure(flags globalFlags, err error) int {
	catalog := a.messagesFor(flags.language)
	usage := &output.UsageError{Message: err.Error(), Cause: err}

	return a.reportError(catalog, mustFormat(flags.output), render.New(catalog), usage)
}

// missingArgument reports a required positional argument.
func (a *App) missingArgument(flags globalFlags, name, argument string) int {
	catalog := a.messagesFor(flags.language)
	usage := &output.UsageError{
		Message: fmt.Sprintf("%s requires %s", name, argument),
		Key:     string(messages.MsgErrorUsage),
		Args:    map[string]string{"command": name, "argument": argument},
	}

	return a.reportError(catalog, mustFormat(flags.output), render.New(catalog), usage)
}

// exitCodeForHealth maps a reported health state to an exit code.
//
// A readiness probe answers 503 with a report when the instance is alive but cannot serve, so
// the exit code follows the reported state instead of the HTTP status. `degraded` still serves
// traffic, so it exits successfully and the reader sees the state word.
func exitCodeForHealth(state generated.HealthState) int {
	if state == generated.HealthStateUnavailable {
		return output.ExitUnavailable
	}

	return output.ExitOK
}

// writeDocument emits the JSON document, or renders human output through human.
//
// Every command ends here, so the "JSON is the DTO, human is localized" rule is enforced in one
// function rather than repeated per command.
func (a *App) writeDocument(session *session, document any, human func()) int {
	if session.format == output.FormatJSON {
		if err := i18n.WriteJSON(a.env.Stdout, document); err != nil {
			return a.fail(session, err)
		}

		return output.ExitOK
	}
	human()

	return output.ExitOK
}
