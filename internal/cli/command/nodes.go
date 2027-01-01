package command

import (
	"context"
	"flag"
	"fmt"
	"strings"

	"github.com/sagehou/FleetOps/internal/cli/apiclient"
)

// runNodes implements `fleetopsctl nodes <list|get>`.
//
// `nodes list` and `nodes get` are the canonical spellings; `node` accepts the same verbs so a
// reader who types the singular form is not punished for it.
func (a *App) runNodes(ctx context.Context, global, args []string) int {
	// A group command takes its verb first; a leading flag means the caller wants help or made a
	// mistake, and either way there is no verb to run.
	if len(args) == 0 || strings.HasPrefix(args[0], "-") {
		return a.groupHelp(global, "nodes", args)
	}

	switch args[0] {
	case "list", "ls":
		return a.runNodesList(ctx, global, args[1:])
	case "get", "show":
		return a.runNodeGet(ctx, global, args[1:])
	default:
		return a.unknownCommand(global, "nodes "+args[0])
	}
}

// runNode implements `fleetopsctl node <get|list|metrics|collection-policy>`.
func (a *App) runNode(ctx context.Context, global, args []string) int {
	if len(args) == 0 || strings.HasPrefix(args[0], "-") {
		return a.groupHelp(global, "node", args)
	}

	switch args[0] {
	case "get", "show":
		return a.runNodeGet(ctx, global, args[1:])
	case "list", "ls":
		return a.runNodesList(ctx, global, args[1:])
	case "metrics":
		return a.runNodeMetrics(ctx, global, args[1:])
	case "collection-policy":
		return a.runCollectionPolicy(ctx, global, args[1:])
	default:
		return a.unknownCommand(global, "node "+args[0])
	}
}

// runNodesList implements `fleetopsctl nodes list`.
func (a *App) runNodesList(ctx context.Context, global, args []string) int {
	limit := 0
	cursor := ""
	order := ""
	group := ""
	search := ""
	statuses := &stringList{}

	flags, positional, err := a.parseFlags("nodes list", global, args, func(fs *flag.FlagSet) {
		fs.IntVar(&limit, "limit", 0, "page size, 1..200 (default 50)")
		fs.StringVar(&cursor, "cursor", "", "opaque cursor from a previous page")
		fs.StringVar(&order, "order", "", "sort order: asc or desc")
		fs.StringVar(&group, "node-group", "", "filter by node group UUID")
		fs.StringVar(&search, "search", "", "case-insensitive substring match on name and hostname")
		fs.Var(statuses, "status", "repeatable lifecycle filter, for example --status active")
	})
	if err != nil {
		return a.usageFailure(flags, err)
	}
	if done, code := a.preflight(flags); done {
		return code
	}
	if len(positional) > 0 {
		return a.usageFailure(flags, errUnexpectedArguments("nodes list", positional))
	}

	session, err := a.prepare(flags)
	if err != nil {
		return a.failWithFlags(flags, err)
	}

	list, err := session.client.ListNodes(ctx, apiclient.NodeListQuery{
		Limit:       limit,
		Cursor:      cursor,
		Order:       order,
		Statuses:    *statuses,
		NodeGroupID: group,
		Search:      search,
	})
	if err != nil {
		return a.fail(session, err)
	}

	return a.writeDocument(session, list, func() {
		session.renderer.NodeList(a.env.Stdout, list)
	})
}

// runNodeGet implements `fleetopsctl node get <nodeId>`.
func (a *App) runNodeGet(ctx context.Context, global, args []string) int {
	flags, positional, err := a.parseFlags("node get", global, args, nil)
	if err != nil {
		return a.usageFailure(flags, err)
	}
	if done, code := a.preflight(flags); done {
		return code
	}
	if len(positional) != 1 {
		return a.missingArgument(flags, "node get", "<nodeId>")
	}

	session, err := a.prepare(flags)
	if err != nil {
		return a.failWithFlags(flags, err)
	}

	node, err := session.client.GetNode(ctx, positional[0])
	if err != nil {
		return a.fail(session, err)
	}

	return a.writeDocument(session, node, func() {
		session.renderer.Node(a.env.Stdout, node)
	})
}

// runNodeMetrics implements `fleetopsctl node metrics <nodeId>`.
//
// The command exists in the tree, but API v1 publishes no metric read endpoint: the only
// metrics path in the contract is the Agent-side upload at `/api/v1/agent/metrics/batches`.
// Rather than inventing a path, the command reports the contract gap through the client's
// MetricsReader seam, which returns the contract's own `not_found` code — exactly what a
// request to an unpublished endpoint returns. The seam is the only place to change when #3
// publishes the read endpoint; docs/CLI.md records the proposed shape and the owning Issues.
func (a *App) runNodeMetrics(ctx context.Context, global, args []string) int {
	flags, positional, err := a.parseFlags("node metrics", global, args, nil)
	if err != nil {
		return a.usageFailure(flags, err)
	}
	if done, code := a.preflight(flags); done {
		return code
	}
	if len(positional) != 1 {
		return a.missingArgument(flags, "node metrics", "<nodeId>")
	}

	session, err := a.prepare(flags)
	if err != nil {
		return a.failWithFlags(flags, err)
	}

	// The reader takes no path or method, so it cannot become a generic HTTP forwarder that
	// bypasses the published contract.
	entries, err := session.client.Metrics().NodeMetrics(ctx, positional[0], apiclient.MetricWindow{})
	if err != nil {
		return a.fail(session, err)
	}

	return a.writeDocument(session, entries, func() {
		session.renderer.Metrics(a.env.Stdout, positional[0], entries)
	})
}

// runCollectionPolicy implements `fleetopsctl collection-policy get <nodeId>` and the
// `node collection-policy <nodeId>` synonym.
func (a *App) runCollectionPolicy(ctx context.Context, global, args []string) int {
	// `get` is the only verb, so it is optional: `node collection-policy <nodeId>` and
	// `collection-policy get <nodeId>` are both accepted and mean the same request.
	if len(args) > 0 && args[0] == "get" {
		args = args[1:]
	}

	flags, positional, err := a.parseFlags("collection-policy get", global, args, nil)
	if err != nil {
		return a.usageFailure(flags, err)
	}
	if done, code := a.preflight(flags); done {
		return code
	}
	if len(positional) != 1 {
		return a.missingArgument(flags, "collection-policy get", "<nodeId>")
	}

	session, err := a.prepare(flags)
	if err != nil {
		return a.failWithFlags(flags, err)
	}

	policy, err := session.client.EffectiveCollectionPolicy(ctx, positional[0])
	if err != nil {
		return a.fail(session, err)
	}

	return a.writeDocument(session, policy, func() {
		session.renderer.CollectionPolicy(a.env.Stdout, policy)
	})
}

// groupHelp handles a group command invoked without a verb.
//
// `--help` prints the command list; anything else is a usage error that names the missing verb,
// which is more useful than silently printing help for a typo.
func (a *App) groupHelp(global []string, name string, args []string) int {
	flags, positional, err := a.parseFlags(name, global, args, nil)
	if err != nil {
		return a.usageFailure(flags, err)
	}
	if done, code := a.preflight(flags); done {
		return code
	}
	if len(positional) > 0 {
		return a.unknownCommand(global, name+" "+positional[0])
	}

	return a.usageFailure(flags, fmt.Errorf("%s requires a subcommand: list, get, metrics or collection-policy", name))
}

// stringList collects a repeatable flag value.
type stringList []string

// String implements flag.Value.
func (l *stringList) String() string { return strings.Join(*l, ",") }

// Set implements flag.Value.
func (l *stringList) Set(value string) error {
	if strings.TrimSpace(value) == "" {
		return fmt.Errorf("value must not be empty")
	}
	*l = append(*l, value)

	return nil
}

// errUnexpectedArguments reports positional arguments a command does not accept.
func errUnexpectedArguments(name string, args []string) error {
	return fmt.Errorf("%s does not accept positional arguments: %v", name, args)
}
