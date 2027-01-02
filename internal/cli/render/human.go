// Package render produces the localized human-readable view of CLI results.
//
// Everything here is for a person reading a terminal. Machine consumers use `--output json`,
// which never passes through this package. Two rules follow from that:
//
//   - Machine values are printed verbatim. A node status, an error code or a metric category is
//     the contract's value, never a translated one, so a reader can copy it into a ticket or a
//     script. Only the surrounding label is localized.
//   - Timestamps stay RFC 3339 in UTC. Reformatting them per locale would need time zone and
//     calendar data the CLI does not carry, and a local-looking timestamp in a log is worse than
//     an unambiguous one.
//
// Layout is a label/value block per object rather than a table: a table needs display-width math
// for CJK text, and a misaligned column is a worse failure than a few extra lines.
package render

import (
	"fmt"
	"io"
	"sort"
	"strconv"
	"strings"
	"time"
	"unicode/utf8"

	"github.com/sagehou/FleetOps/internal/api/generated"
	"github.com/sagehou/FleetOps/internal/cli/messages"
	"github.com/sagehou/FleetOps/internal/cli/output"
)

// Renderer writes localized human output for one locale.
type Renderer struct {
	catalog *messages.Catalog
}

// New builds a renderer for a locale.
func New(catalog *messages.Catalog) *Renderer { return &Renderer{catalog: catalog} }

// Catalog exposes the message catalog, so callers render the few strings that live outside this
// package (help, status) without a second catalog instance.
func (r *Renderer) Catalog() *messages.Catalog { return r.catalog }

// block buffers label/value pairs so the label column can be aligned in one pass.
//
// Alignment is computed after every pair is known: printing as pairs arrive would align each line
// against a width that only grows, which produces ragged output.
type block struct {
	entries []blockEntry
}

// blockEntry is one buffered line. label is empty for a plain paragraph.
type blockEntry struct {
	label string
	value string
}

// newBlock creates an empty block.
func newBlock() *block { return &block{} }

// add buffers one label/value pair.
func (b *block) add(label, value string) {
	b.entries = append(b.entries, blockEntry{label: label, value: value})
}

// width reports the widest label in runes, which is the unit fmt pads with.
//
// Runes are used rather than bytes because a CJK label such as 名称 is three runes but six
// bytes: counting bytes over-pads every label and pushes the value column right. Glyph width is
// not available in the standard library, so a double-width CJK label still occupies one column
// here and the value column looks shifted in that locale; the alternative is a hand-maintained
// width table, which is exactly the kind of localization logic Issue #57 owns.
func (b *block) width() int {
	width := 0
	for _, entry := range b.entries {
		if entry.label == "" {
			continue
		}
		// +1 accounts for the colon appended when the line is written.
		if label := utf8.RuneCountInString(entry.label) + 1; label > width {
			width = label
		}
	}

	return width
}

// flush writes the buffered lines to w.
func (b *block) flush(w io.Writer) {
	width := b.width()
	for _, entry := range b.entries {
		if entry.label == "" {
			fmt.Fprintf(w, "  %s\n", entry.value)

			continue
		}
		fmt.Fprintf(w, "  %-*s  %s\n", width, entry.label+":", entry.value)
	}
}

// heading writes a section heading.
func heading(w io.Writer, text string) {
	fmt.Fprintf(w, "%s\n", text)
}

// Health renders a health report.
//
// The state word is localized and the machine state is shown next to it, so the reader can still
// see exactly what the server said.
func (r *Renderer) Health(w io.Writer, report generated.HealthReport) {
	heading(w, r.catalog.T(messages.MsgHealthState))
	b := newBlock()
	b.add(r.catalog.T(messages.MsgHealthState), fmt.Sprintf("%s (%s)", r.healthState(report.State), report.State))
	b.add(r.catalog.T(messages.MsgHealthCheckedAt), formatTime(report.CheckedAt))
	b.add(r.catalog.T(messages.MsgHealthVersion), report.Version)
	if report.APIVersion != nil {
		b.add(r.catalog.T(messages.MsgHealthAPIVersion), *report.APIVersion)
	}
	b.flush(w)

	components := []struct {
		name   string
		health *generated.ComponentHealth
	}{
		{"database", report.Database},
		{"task_engine", report.TaskEngine},
		{"audit_chain", report.AuditChain},
		{"mcp", report.MCP},
	}
	printed := false
	componentBlock := newBlock()
	for _, component := range components {
		if component.health == nil {
			continue
		}
		if !printed {
			fmt.Fprintln(w)
			heading(w, r.catalog.T(messages.MsgHealthComponents))
			printed = true
		}
		value := fmt.Sprintf("%s (%s)", r.healthState(component.health.State), component.health.State)
		if component.health.LastErrorCode != nil && *component.health.LastErrorCode != "" {
			value += fmt.Sprintf(", %s: %s", r.catalog.T(messages.MsgHealthErrorCode), *component.health.LastErrorCode)
		}
		// The component name is a machine identifier, so it is printed unchanged.
		componentBlock.add(component.name, value)
	}
	componentBlock.flush(w)
}

// healthState localizes a health state and falls back to the machine value for an unknown state,
// so a newer server never renders as an empty string.
func (r *Renderer) healthState(state generated.HealthState) string {
	switch state {
	case generated.HealthStateOk:
		return r.catalog.T(messages.MsgHealthStateOK)
	case generated.HealthStateDegraded:
		return r.catalog.T(messages.MsgHealthStateDegrad)
	case generated.HealthStateUnavailable:
		return r.catalog.T(messages.MsgHealthStateUnavai)
	default:
		return string(state)
	}
}

// NodeStatus localizes a node lifecycle status.
func (r *Renderer) NodeStatus(status generated.NodeStatus) string {
	switch status {
	case generated.NodeStatusPending:
		return r.catalog.T(messages.MsgStatusPending)
	case generated.NodeStatusActive:
		return r.catalog.T(messages.MsgStatusActive)
	case generated.NodeStatusDegraded:
		return r.catalog.T(messages.MsgStatusDegraded)
	case generated.NodeStatusUnreachable:
		return r.catalog.T(messages.MsgStatusUnreachable)
	case generated.NodeStatusDisabled:
		return r.catalog.T(messages.MsgStatusDisabled)
	case generated.NodeStatusRetired:
		return r.catalog.T(messages.MsgStatusRetired)
	default:
		return string(status)
	}
}

// NodeList renders one page of nodes.
func (r *Renderer) NodeList(w io.Writer, list generated.NodeList) {
	if len(list.Items) == 0 {
		fmt.Fprintln(w, r.catalog.T(messages.MsgNodesEmpty))
	}

	for index, node := range list.Items {
		if index > 0 {
			fmt.Fprintln(w)
		}
		r.Node(w, node)
	}

	fmt.Fprintln(w)
	summary := newBlock()
	summary.add("", r.catalog.Tf(messages.MsgNodesCount, map[string]string{
		"count": strconv.Itoa(len(list.Items)),
	}))
	summary.add(r.catalog.T(messages.MsgLabelPage), r.pageDescription(list.PageInfo))
	summary.flush(w)
}

// Node renders one node as a label/value block.
func (r *Renderer) Node(w io.Writer, node generated.Node) {
	b := newBlock()
	b.add(r.catalog.T(messages.MsgLabelID), string(node.ID))
	b.add(r.catalog.T(messages.MsgLabelName), node.DisplayName)
	b.add(r.catalog.T(messages.MsgLabelStatus), fmt.Sprintf("%s (%s)", r.NodeStatus(node.Status), node.Status))
	if node.Hostname != nil && *node.Hostname != "" {
		b.add(r.catalog.T(messages.MsgLabelHostname), *node.Hostname)
	}
	if node.NodeGroupID != nil && *node.NodeGroupID != "" {
		b.add(r.catalog.T(messages.MsgLabelGroup), string(*node.NodeGroupID))
	}
	b.add(r.catalog.T(messages.MsgLabelAgent), r.yesNo(node.AgentRegistered))
	if node.Platform != nil {
		if summary := platformSummary(node.Platform); summary != "" {
			b.add(r.catalog.T(messages.MsgLabelPlatform), summary)
		}
	}
	if len(node.Tags) > 0 {
		b.add(r.catalog.T(messages.MsgLabelTags), strings.Join(node.Tags, ", "))
	}
	if node.LastHeartbeatAt != nil {
		b.add(r.catalog.T(messages.MsgLabelHeartbeat), formatTime(*node.LastHeartbeatAt))
	}
	b.add(r.catalog.T(messages.MsgLabelCreated), formatTime(node.CreatedAt))
	b.add(r.catalog.T(messages.MsgLabelUpdated), formatTime(node.UpdatedAt))
	b.flush(w)
}

// platformSummary renders the reported platform without inventing values.
func platformSummary(platform *generated.PlatformInfo) string {
	parts := make([]string, 0, 3)
	for _, value := range []*string{platform.OS, platform.Architecture, platform.Kernel} {
		if value != nil && *value != "" {
			parts = append(parts, *value)
		}
	}

	return strings.Join(parts, " ")
}

// CollectionPolicy renders the effective policy for one node.
//
// Every value is the server's resolved value: the CLI never merges policy itself, so what a reader
// sees is exactly what the Agent applies.
func (r *Renderer) CollectionPolicy(w io.Writer, policy generated.EffectiveCollectionPolicy) {
	b := newBlock()
	// The scope is a contract enum, printed unchanged so it can be compared with the API.
	b.add(r.catalog.T(messages.MsgPolicyResolvedFrom), string(policy.ResolvedFrom))
	if policy.PolicyID != nil && *policy.PolicyID != "" {
		b.add(r.catalog.T(messages.MsgLabelPolicy), *policy.PolicyID)
	}
	b.add(r.catalog.T(messages.MsgLabelRevision), strconv.FormatInt(policy.Revision, 10))
	b.add(r.catalog.T(messages.MsgPolicyCategories), categories(policy.Categories))
	// The label is passed once, as the row label: the body is a value fragment, so the rendered
	// line reads `Sampling: normal 60s, ...` rather than repeating the label.
	b.add(r.catalog.T(messages.MsgPolicySampling), r.catalog.Tf(messages.MsgPolicySecondsBody, map[string]string{
		"normal":  strconv.FormatInt(policy.Sampling.NormalSeconds, 10),
		"anomaly": strconv.FormatInt(policy.Sampling.AnomalySeconds, 10),
		"severe":  strconv.FormatInt(policy.Sampling.SevereAnomalySeconds, 10),
	}))
	b.add(r.catalog.T(messages.MsgPolicyUpload), r.catalog.Tf(messages.MsgPolicySecondsBody, map[string]string{
		"normal":  strconv.FormatInt(policy.Upload.NormalSeconds, 10),
		"anomaly": strconv.FormatInt(policy.Upload.AnomalySeconds, 10),
		"severe":  strconv.FormatInt(policy.Upload.SevereAnomalyInitialSeconds, 10),
	}))
	if policy.CurrentTier != nil {
		b.add(r.catalog.T(messages.MsgPolicyTier), string(*policy.CurrentTier))
	}
	if policy.Upload.CriticalEventsImmediate != nil && *policy.Upload.CriticalEventsImmediate {
		b.add("", r.catalog.T(messages.MsgPolicyCriticalImm))
	}
	b.flush(w)
}

// Metrics renders metric rollups for one node.
//
// The rows are the contract's `MetricBatchItem` fields, so a reader sees exactly the shape the API
// returns. Series keys, units and state labels are machine identifiers and are printed unchanged.
func (r *Renderer) Metrics(w io.Writer, nodeID string, entries []generated.MetricBatchItem, page generated.PageInfo) {
	header := newBlock()
	header.add(r.catalog.T(messages.MsgLabelID), nodeID)
	header.add("", r.catalog.Tf(messages.MsgNodesCount, map[string]string{
		"count": strconv.Itoa(len(entries)),
	}))
	header.flush(w)
	fmt.Fprintln(w)

	if len(entries) == 0 {
		fmt.Fprintln(w, r.catalog.T(messages.MsgValueNone))
		writeMetricPageInfo(w, page)

		return
	}

	// Column headings are field names from the contract, so they are stable across locales.
	// Labels are shown because two dimensions of one series would otherwise look like
	// duplicate rows.
	fmt.Fprintf(w, "%-34s %-28s %-20s %-10s %10s %10s %10s %10s\n",
		"series_key", "labels", "window_start", "unit", "count", "min", "max", "avg")
	for _, entry := range entries {
		fmt.Fprintf(w, "%-34s %-28s %-20s %-10s %10d %10s %10s %10s\n",
			entry.SeriesKey,
			formatLabels(entry.Labels),
			formatTime(entry.WindowStart),
			string(entry.Unit),
			entry.SampleCount,
			formatFloat(entry.Min),
			formatFloat(entry.Max),
			formatFloat(entry.Avg),
		)
	}
	writeMetricPageInfo(w, page)
}

// writeMetricPageInfo preserves continuation metadata without inventing translated field names.
func writeMetricPageInfo(w io.Writer, page generated.PageInfo) {
	cursor := "-"
	if page.NextCursor != nil && *page.NextCursor != "" {
		cursor = string(*page.NextCursor)
	}
	fmt.Fprintf(w, "page_info: has_more=%t limit=%d next_cursor=%s\n", page.HasMore, page.Limit, cursor)
}

// formatLabels renders labels deterministically as key=value pairs, or a dash when absent.
func formatLabels(labels map[string]string) string {
	if len(labels) == 0 {
		return "-"
	}
	names := make([]string, 0, len(labels))
	for name := range labels {
		names = append(names, name)
	}
	sort.Strings(names)
	parts := make([]string, 0, len(names))
	for _, name := range names {
		parts = append(parts, name+"="+labels[name])
	}
	return strings.Join(parts, ",")
}

// formatFloat renders an optional aggregate without inventing a zero.
func formatFloat(value *float64) string {
	if value == nil {
		return "-"
	}

	return strconv.FormatFloat(*value, 'g', -1, 64)
}

// categories renders metric categories unchanged: they are contract enum values, not prose.
func categories(values []generated.MetricCategory) string {
	if len(values) == 0 {
		return ""
	}
	parts := make([]string, 0, len(values))
	for _, value := range values {
		parts = append(parts, string(value))
	}

	return strings.Join(parts, ", ")
}

// pageDescription renders pagination state without exposing the cursor as the only clue.
func (r *Renderer) pageDescription(page generated.PageInfo) string {
	if !page.HasMore {
		return r.catalog.T(messages.MsgValueLastPage)
	}
	cursor := ""
	if page.NextCursor != nil {
		cursor = string(*page.NextCursor)
	}

	return r.catalog.Tf(messages.MsgValueMorePages, map[string]string{"cursor": cursor})
}

// yesNo localizes a boolean.
func (r *Renderer) yesNo(value bool) string {
	if value {
		return r.catalog.T(messages.MsgValueYes)
	}

	return r.catalog.T(messages.MsgValueNo)
}

// Error renders a failure for a human reader.
//
// The stable code is printed verbatim and a localized sentence is added when the catalog has one
// for that code, so an operator gets both the machine answer and a readable explanation. The detail
// the server sent is printed unchanged: it is the server's safe English message, and translating it
// would invent wording the API never promised.
func (r *Renderer) Error(w io.Writer, err error) {
	problem := output.ProblemFor(err)
	heading(w, r.catalog.T(messages.MsgErrorTitle))
	b := newBlock()
	b.add(r.catalog.T(messages.MsgErrorCode), string(problem.Code))
	if problem.Detail != "" {
		b.add(r.catalog.T(messages.MsgErrorDetail), problem.Detail)
	}
	if problem.RequestID != "" {
		b.add(r.catalog.T(messages.MsgErrorRequestID), problem.RequestID)
	}
	if problem.Recovery != "" {
		b.add(r.catalog.T(messages.MsgErrorRecovery), problem.Recovery)
	}
	if problem.RetryAfterSeconds > 0 {
		b.add("", r.catalog.Tf(messages.MsgErrorRetryAfter, map[string]string{
			"seconds": strconv.FormatInt(problem.RetryAfterSeconds, 10),
		}))
	}
	for _, param := range problem.InvalidParams {
		b.add("", r.catalog.Tf(messages.MsgErrorInvalidParam, map[string]string{
			"field": param.Name,
			"code":  param.Code,
		}))
	}
	if explanation := r.explanation(problem.Code, problem.Transport); explanation != "" {
		b.add("", explanation)
	}
	b.flush(w)
}

// explanation returns the localized sentence for a stable code, or empty when the catalog has no
// entry for it. A missing entry must never turn into a fabricated explanation.
func (r *Renderer) explanation(code generated.ErrorCode, transport bool) string {
	if transport {
		return r.catalog.T(messages.MsgErrorTransport)
	}

	switch code {
	case generated.ErrorCodeUnauthenticated:
		return r.catalog.T(messages.MsgErrorUnauthenticated)
	case generated.ErrorCodePermissionDenied:
		return r.catalog.T(messages.MsgErrorPermission)
	case generated.ErrorCodeNotFound:
		return r.catalog.T(messages.MsgErrorNotFound)
	default:
		return ""
	}
}

// formatTime renders a contract timestamp.
//
// The value is always UTC RFC 3339, which is what the API stores. It is not reformatted per locale:
// a timestamp that silently shifts with a language setting would mislead an operator reading an
// incident timeline.
func formatTime(ts time.Time) string {
	if ts.IsZero() {
		return ""
	}

	return ts.UTC().Format(time.RFC3339)
}

// ReconciliationHistory renders the append-only reconciliation ledger for one task.
func (r *Renderer) ReconciliationHistory(w io.Writer, taskID string, list generated.ReconciliationList) {
	heading(w, r.catalog.T(messages.MsgReconciliationsTitle))
	summary := newBlock()
	summary.add(r.catalog.T(messages.MsgLabelTaskID), taskID)
	summary.add("", r.catalog.Tf(messages.MsgReconciliationsCount, map[string]string{
		"count": strconv.Itoa(len(list.Items)),
	}))
	summary.flush(w)
	if len(list.Items) == 0 {
		fmt.Fprintln(w, r.catalog.T(messages.MsgReconciliationsEmpty))
		return
	}
	for _, record := range list.Items {
		fmt.Fprintln(w)
		b := newBlock()
		b.add(r.catalog.T(messages.MsgLabelSequence), strconv.FormatInt(record.Sequence, 10))
		b.add(r.catalog.T(messages.MsgLabelKind), record.Kind)
		b.add(r.catalog.T(messages.MsgLabelDecision), string(record.Decision))
		b.add(r.catalog.T(messages.MsgLabelFrom), string(record.FromStatus))
		b.add(r.catalog.T(messages.MsgLabelTo), string(record.ToStatus))
		b.add(r.catalog.T(messages.MsgLabelAttempt), strconv.FormatInt(record.Attempt, 10))
		b.add(r.catalog.T(messages.MsgLabelEvidence), record.EvidenceSnapshotID)
		b.add(r.catalog.T(messages.MsgLabelReason), record.Reason)
		b.add(r.catalog.T(messages.MsgLabelActor), string(record.ActorKind)+":"+record.ActorID)
		if record.ActorRole != nil && *record.ActorRole != "" {
			b.add(r.catalog.T(messages.MsgLabelRole), *record.ActorRole)
		}
		if record.StepUpMethod != nil {
			b.add(r.catalog.T(messages.MsgLabelStepUpMethod), string(*record.StepUpMethod))
		}
		if record.StepUpAt != nil {
			b.add(r.catalog.T(messages.MsgLabelStepUpAt), formatTime(*record.StepUpAt))
		}
		b.add(r.catalog.T(messages.MsgLabelCorrection), r.yesNo(record.Correction))
		if record.Supersedes != nil && *record.Supersedes != "" {
			b.add(r.catalog.T(messages.MsgLabelSupersedes), *record.Supersedes)
		}
		b.add(r.catalog.T(messages.MsgLabelCreated), formatTime(record.CreatedAt))
		b.flush(w)
	}
}

// ReconciliationTask renders the task returned after a manual reconciliation decision.
func (r *Renderer) ReconciliationTask(w io.Writer, task generated.Task) {
	b := newBlock()
	b.add(r.catalog.T(messages.MsgLabelTaskID), string(task.ID))
	b.add(r.catalog.T(messages.MsgLabelType), task.Type)
	b.add(r.catalog.T(messages.MsgLabelStatus), string(task.Status))
	b.add(r.catalog.T(messages.MsgLabelRisk), string(task.Risk))
	b.add(r.catalog.T(messages.MsgLabelUpdated), formatTime(task.UpdatedAt))
	b.flush(w)
}
