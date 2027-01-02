package command

import (
	"context"
	"flag"
	"fmt"
	"strings"

	"github.com/sagehou/FleetOps/internal/api/generated"
	"github.com/sagehou/FleetOps/internal/cli/creds"
	"github.com/sagehou/FleetOps/internal/cli/messages"
	"github.com/sagehou/FleetOps/internal/cli/output"
)

// runTasks implements `fleetopsctl tasks <reconciliations|reconcile>`.
func (a *App) runTasks(ctx context.Context, global, args []string) int {
	if len(args) == 0 || strings.HasPrefix(args[0], "-") {
		flags, positional, err := a.parseFlags("tasks", global, args, nil)
		if err != nil {
			return a.usageFailure(flags, err)
		}
		if done, code := a.preflight(flags); done {
			return code
		}
		if len(positional) > 0 {
			return a.unknownCommand(global, "tasks "+positional[0])
		}
		return a.usageFailure(flags, fmt.Errorf("tasks requires a subcommand: reconciliations or reconcile"))
	}
	switch args[0] {
	case "reconciliations", "history":
		return a.runTaskReconciliations(ctx, global, args[1:])
	case "reconcile":
		return a.runTaskReconcile(ctx, global, args[1:])
	default:
		return a.unknownCommand(global, "tasks "+args[0])
	}
}

// runTaskReconciliations implements `fleetopsctl tasks reconciliations <taskId>`.
func (a *App) runTaskReconciliations(ctx context.Context, global, args []string) int {
	flags, positional, err := a.parseFlags("tasks reconciliations", global, args, nil)
	if err != nil {
		return a.usageFailure(flags, err)
	}
	if done, code := a.preflight(flags); done {
		return code
	}
	if len(positional) != 1 {
		return a.missingArgument(flags, "tasks reconciliations", "<taskId>")
	}
	session, err := a.prepare(flags)
	if err != nil {
		return a.failWithFlags(flags, err)
	}
	list, err := session.client.ListReconciliations(ctx, positional[0])
	if err != nil {
		return a.fail(session, err)
	}
	return a.writeDocument(session, list, func() {
		session.renderer.ReconciliationHistory(a.env.Stdout, positional[0], list)
	})
}

// runTaskReconcile implements `fleetopsctl tasks reconcile <taskId>`.
func (a *App) runTaskReconcile(ctx context.Context, global, args []string) int {
	var outcome, evidence, note, stepUpMethod, idempotencyKey string
	flags, positional, err := a.parseFlags("tasks reconcile", global, args, func(fs *flag.FlagSet) {
		fs.StringVar(&outcome, "outcome", "", "confirmed outcome: succeeded, failed, partially_succeeded, cancelled or unknown")
		fs.StringVar(&evidence, "evidence", "", "frozen evidence snapshot id")
		fs.StringVar(&note, "note", "", "operator reason (1..512 characters)")
		fs.StringVar(&stepUpMethod, "step-up-method", "", "verified MFA factor: totp or recovery_code")
		fs.StringVar(&idempotencyKey, "idempotency-key", "", "caller retry key (8..128 characters)")
	})
	if err != nil {
		return a.usageFailure(flags, err)
	}
	if done, code := a.preflight(flags); done {
		return code
	}
	if len(positional) != 1 {
		return a.missingArgument(flags, "tasks reconcile", "<taskId>")
	}
	if strings.TrimSpace(outcome) == "" || strings.TrimSpace(evidence) == "" ||
		strings.TrimSpace(note) == "" || strings.TrimSpace(stepUpMethod) == "" ||
		strings.TrimSpace(idempotencyKey) == "" {
		return a.usageFailure(flags, fmt.Errorf("--outcome, --evidence, --note, --step-up-method and --idempotency-key are required"))
	}
	session, err := a.prepare(flags)
	if err != nil {
		return a.failWithFlags(flags, err)
	}
	if session.settings.Token != "" {
		return a.fail(session, &output.ConfigError{
			Message: "mutating commands require a stored browser session with a CSRF token",
			Key:     string(messages.MsgErrorMutationSession),
		})
	}
	credential, loadErr := a.env.CredentialStore.Load()
	if loadErr != nil || credential.Method != creds.MethodSession || credential.CSRFToken == "" ||
		!sameServer(credential.Server, session.settings.Server) {
		return a.fail(session, &output.ConfigError{
			Message: "mutating commands require a stored browser session with a CSRF token",
			Key:     string(messages.MsgErrorMutationSession),
		})
	}
	request := generated.ReconciliationRequest{
		Outcome:            generated.ReconciliationOutcome(outcome),
		EvidenceSnapshotID: evidence,
		Note:               note,
		StepUpMethod:       generated.StepUpMethod(stepUpMethod),
	}
	task, err := session.client.ReconcileTask(ctx, positional[0], request, idempotencyKey)
	if err != nil {
		return a.fail(session, err)
	}
	return a.writeDocument(session, task, func() {
		session.renderer.ReconciliationTask(a.env.Stdout, task)
	})
}
