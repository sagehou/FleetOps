package command

import (
	"context"

	"github.com/sagehou/FleetOps/internal/cli/apiclient"
)

// runHealth implements `fleetopsctl health [live|ready]`.
//
// The default is `ready` because that is the question an operator actually asks: can this
// instance serve? `live` is available for a process-level check.
func (a *App) runHealth(ctx context.Context, global, args []string) int {
	probe := apiclient.ProbeReady
	rest := args
	if len(rest) > 0 && rest[0] != "" && rest[0][0] != '-' {
		switch rest[0] {
		case "live":
			probe = apiclient.ProbeLive
		case "ready":
			probe = apiclient.ProbeReady
		default:
			return a.unknownCommand(global, "health "+rest[0])
		}
		rest = rest[1:]
	}

	flags, positional, err := a.parseFlags("health", global, rest, nil)
	if err != nil {
		return a.usageFailure(flags, err)
	}
	if done, code := a.preflight(flags); done {
		return code
	}
	if len(positional) > 0 {
		return a.usageFailure(flags, errUnexpectedArguments("health", positional))
	}

	session, err := a.prepare(flags)
	if err != nil {
		return a.failWithFlags(flags, err)
	}

	report, err := session.client.Health(ctx, probe)
	if err != nil {
		return a.fail(session, err)
	}

	code := a.writeDocument(session, report, func() {
		session.renderer.Health(a.env.Stdout, report)
	})
	if code != 0 {
		return code
	}

	// The exit code follows the reported state, so a readiness check is usable from a script
	// without parsing output.
	return exitCodeForHealth(report.State)
}
