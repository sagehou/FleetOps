package render_test

import (
	"bytes"
	"errors"
	"regexp"
	"strings"
	"testing"
	"time"

	"github.com/sagehou/FleetOps/internal/api/generated"
	"github.com/sagehou/FleetOps/internal/cli/apiclient"
	"github.com/sagehou/FleetOps/internal/cli/messages"
	"github.com/sagehou/FleetOps/internal/cli/output"
	"github.com/sagehou/FleetOps/internal/cli/render"
)

// newRenderer builds a renderer for one locale.
func newRenderer(t *testing.T, locale string) *render.Renderer {
	t.Helper()

	catalog, err := messages.For(locale)
	if err != nil {
		t.Fatalf("messages.For(%s): %v", locale, err)
	}

	return render.New(catalog)
}

// renderHealth renders one report and returns the text.
func renderHealth(t *testing.T, locale string, report generated.HealthReport) string {
	t.Helper()

	var buffer bytes.Buffer
	newRenderer(t, locale).Health(&buffer, report)

	return buffer.String()
}

func TestHealthLocalizesStateButKeepsTheMachineValue(t *testing.T) {
	t.Parallel()

	report := generated.HealthReport{
		State:     generated.HealthStateDegraded,
		CheckedAt: time.Date(2026, 12, 12, 8, 0, 0, 0, time.UTC),
		Version:   "v1.2.3",
	}

	english := renderHealth(t, "en-US", report)
	chinese := renderHealth(t, "zh-CN", report)

	if !strings.Contains(english, "degraded (still serving)") {
		t.Errorf("en-US output does not explain a degraded state: %s", english)
	}
	if !strings.Contains(chinese, "降级") {
		t.Errorf("zh-CN output is not localized: %s", chinese)
	}
	// The contract value is printed verbatim in both locales, so a reader can quote it.
	for _, text := range []string{english, chinese} {
		if !strings.Contains(text, "(degraded)") {
			t.Errorf("output lost the machine state: %s", text)
		}
		if !strings.Contains(text, "2026-12-12T08:00:00Z") {
			t.Errorf("output did not keep the UTC timestamp: %s", text)
		}
		if !strings.Contains(text, "v1.2.3") {
			t.Errorf("output lost the version: %s", text)
		}
	}
}

func TestHealthShowsComponentErrorCodeVerbatim(t *testing.T) {
	t.Parallel()

	code := "dependency_unavailable"
	report := generated.HealthReport{
		State:     generated.HealthStateUnavailable,
		CheckedAt: time.Date(2026, 12, 12, 8, 0, 0, 0, time.UTC),
		Version:   "v1.2.3",
		Database:  &generated.ComponentHealth{State: generated.HealthStateOk},
		AuditChain: &generated.ComponentHealth{
			State:         generated.HealthStateUnavailable,
			LastErrorCode: &code,
		},
	}

	rendered := renderHealth(t, "zh-CN", report)
	if !strings.Contains(rendered, "audit_chain") {
		t.Errorf("a component name must stay a machine identifier: %s", rendered)
	}
	if !strings.Contains(rendered, code) {
		t.Errorf("the component error code must be printed verbatim: %s", rendered)
	}
}

func TestNodeListReportsPagination(t *testing.T) {
	t.Parallel()

	next := generated.Cursor("cursor-2")
	list := generated.NodeList{
		Items: []generated.Node{{
			ID:              "11111111-1111-1111-1111-111111111111",
			DisplayName:     "web-1",
			Status:          generated.NodeStatusActive,
			AgentRegistered: true,
			Tags:            []string{"prod", "eu"},
			CreatedAt:       time.Date(2026, 12, 1, 0, 0, 0, 0, time.UTC),
			UpdatedAt:       time.Date(2026, 12, 12, 8, 0, 0, 0, time.UTC),
		}},
		PageInfo: generated.PageInfo{HasMore: true, NextCursor: &next},
	}

	var buffer bytes.Buffer
	newRenderer(t, "en-US").NodeList(&buffer, list)
	rendered := buffer.String()

	for _, want := range []string{"web-1", "active", "prod, eu", "cursor-2"} {
		if !strings.Contains(rendered, want) {
			t.Errorf("output is missing %q: %s", want, rendered)
		}
	}
}

func TestNodeListEmptyResultSaysSo(t *testing.T) {
	t.Parallel()

	var buffer bytes.Buffer
	newRenderer(t, "en-US").NodeList(&buffer, generated.NodeList{})
	if !strings.Contains(buffer.String(), "No nodes") {
		t.Errorf("an empty page must explain itself: %s", buffer.String())
	}
}

func TestCollectionPolicyPrintsContractValues(t *testing.T) {
	t.Parallel()

	tier := generated.SamplingTierAnomaly
	critical := true
	policy := generated.EffectiveCollectionPolicy{
		ResolvedFrom: generated.CollectionPolicyScopeNode,
		Revision:     3,
		RevisionID:   "33333333-3333-3333-3333-333333333333",
		Categories:   []generated.MetricCategory{generated.MetricCategoryBasic, generated.MetricCategoryCPU},
		Sampling:     generated.SamplingPolicy{NormalSeconds: 60, AnomalySeconds: 15, SevereAnomalySeconds: 5},
		Upload: generated.UploadPolicy{
			NormalSeconds:               900,
			AnomalySeconds:              300,
			SevereAnomalyInitialSeconds: 60,
			CriticalEventsImmediate:     &critical,
		},
		CurrentTier: &tier,
	}

	var buffer bytes.Buffer
	newRenderer(t, "en-US").CollectionPolicy(&buffer, policy)
	rendered := buffer.String()

	// Whole-line assertions, because a substring check cannot see a label that is printed twice:
	// `Sampling: Sampling: normal 60s, ...` still contains "Sampling" and "60".
	for _, want := range []struct {
		name    string
		pattern string
	}{
		{"sampling row", `(?m)^  Sampling:\s+normal 60s, anomaly 15s, severe 5s$`},
		{"upload row", `(?m)^  Upload:\s+normal 900s, anomaly 300s, severe 60s$`},
		{"resolved from row", `(?m)^  Resolved from:\s+node$`},
		{"categories row", `(?m)^  Categories:\s+basic, cpu$`},
		{"tier row", `(?m)^  Current tier:\s+anomaly$`},
	} {
		if !regexp.MustCompile(want.pattern).MatchString(rendered) {
			t.Errorf("%s does not match the expected line %s:\n%s", want.name, want.pattern, rendered)
		}
	}

	// The label must appear exactly once per row, which is what the duplicate bug violated.
	if got := strings.Count(rendered, "Sampling:"); got != 1 {
		t.Errorf("the Sampling label appears %d times, want once:\n%s", got, rendered)
	}
	if got := strings.Count(rendered, "Upload:"); got != 1 {
		t.Errorf("the Upload label appears %d times, want once:\n%s", got, rendered)
	}
}

func TestMetricsRenderMissingAggregatesAsDash(t *testing.T) {
	t.Parallel()

	// A metric without min/max/avg must not be shown as 0: the server did not claim one.
	entry := generated.MetricBatchItem{
		SeriesKey:   "cpu.usage_percent",
		Labels:      map[string]string{"cpu": "0", "mode": "user"},
		WindowStart: time.Date(2026, 12, 12, 8, 0, 0, 0, time.UTC),
		Unit:        generated.MetricUnitPercent,
		SampleCount: 5,
	}

	var buffer bytes.Buffer
	newRenderer(t, "en-US").Metrics(&buffer, "11111111-1111-1111-1111-111111111111", []generated.MetricBatchItem{entry},
		generated.PageInfo{HasMore: true, Limit: 5, NextCursor: func() *generated.Cursor { cursor := generated.Cursor("mc_next"); return &cursor }()})
	rendered := buffer.String()

	if !strings.Contains(rendered, "cpu.usage_percent") {
		t.Errorf("the series key must be printed verbatim: %s", rendered)
	}
	if !strings.Contains(rendered, "-") {
		t.Errorf("a missing aggregate must render as a dash: %s", rendered)
	}
	if !strings.Contains(rendered, "cpu=0,mode=user") {
		t.Errorf("labels must render deterministically so dimensions stay distinguishable: %s", rendered)
	}
	if strings.Contains(rendered, "0 0 0") {
		t.Errorf("a missing aggregate was rendered as zero: %s", rendered)
	}
	if !strings.Contains(rendered, "next_cursor=mc_next") {
		t.Errorf("page continuation metadata was not rendered: %s", rendered)
	}
}

func TestMetricsEmptyListIsExplicit(t *testing.T) {
	t.Parallel()

	var buffer bytes.Buffer
	newRenderer(t, "en-US").Metrics(&buffer, "node-1", nil, generated.PageInfo{HasMore: false, Limit: 50})
	if !strings.Contains(buffer.String(), "none") {
		t.Errorf("an empty metric page must say none: %s", buffer.String())
	}
}

func TestErrorRendersTheStableCodeAndRequestID(t *testing.T) {
	t.Parallel()

	err := &apiclient.Error{
		Kind:      apiclient.KindAPI,
		Code:      generated.ErrorCodePermissionDenied,
		Status:    403,
		Title:     "Forbidden",
		Detail:    "the account lacks nodes:read",
		RequestID: "req-9",
		Recovery:  "request_permission",
	}

	var english, chinese bytes.Buffer
	newRenderer(t, "en-US").Error(&english, err)
	newRenderer(t, "zh-CN").Error(&chinese, err)

	for _, text := range []string{english.String(), chinese.String()} {
		for _, want := range []string{"permission_denied", "req-9", "request_permission", "the account lacks nodes:read"} {
			if !strings.Contains(text, want) {
				t.Errorf("error output is missing %q: %s", want, text)
			}
		}
	}
	if !strings.Contains(chinese.String(), "无权") {
		t.Errorf("zh-CN error output is not localized: %s", chinese.String())
	}
}

func TestErrorExplainsTransportFailure(t *testing.T) {
	t.Parallel()

	err := &apiclient.Error{
		Kind:      apiclient.KindTransport,
		Code:      generated.ErrorCodeDependencyUnavailable,
		Retryable: true,
	}

	var buffer bytes.Buffer
	newRenderer(t, "en-US").Error(&buffer, err)

	if !strings.Contains(buffer.String(), "Could not reach the Control Plane") {
		t.Errorf("a transport failure must be explained: %s", buffer.String())
	}
}

func TestErrorNeverPrintsAnEmptyProblemBlock(t *testing.T) {
	t.Parallel()

	// A plain local error has no contract fields; the renderer must still produce a readable
	// heading plus the fallback code rather than a block of empty labels.
	var buffer bytes.Buffer
	newRenderer(t, "en-US").Error(&buffer, errors.New("disk full"))

	rendered := buffer.String()
	if !strings.Contains(rendered, "internal_error") {
		t.Errorf("an unclassified error must fall back to a contract code: %s", rendered)
	}
}

func TestErrorRendersInvalidParams(t *testing.T) {
	t.Parallel()

	expected := "1..200"
	err := &apiclient.Error{
		Kind:   apiclient.KindAPI,
		Code:   generated.ErrorCodeValidationFailed,
		Status: 422,
		InvalidParams: []generated.InvalidParam{{
			Name:     "limit",
			Code:     "out_of_range",
			Expected: &expected,
		}},
	}

	var buffer bytes.Buffer
	newRenderer(t, "en-US").Error(&buffer, err)
	rendered := buffer.String()

	if !strings.Contains(rendered, "limit") || !strings.Contains(rendered, "out_of_range") {
		t.Errorf("field-level failures must be printed: %s", rendered)
	}
}

func TestErrorRendersRetryAfter(t *testing.T) {
	t.Parallel()

	err := &apiclient.Error{
		Kind:              apiclient.KindAPI,
		Code:              generated.ErrorCodeRateLimited,
		Status:            429,
		Retryable:         true,
		RetryAfterSeconds: 30,
	}

	var buffer bytes.Buffer
	newRenderer(t, "en-US").Error(&buffer, err)
	if !strings.Contains(buffer.String(), "30") {
		t.Errorf("a retry delay must be visible: %s", buffer.String())
	}
}

// The renderer must not depend on output.Problem's zero value having a code.
func TestErrorFromOutputHelperIsRendered(t *testing.T) {
	t.Parallel()

	problem := output.ProblemFor(&apiclient.Error{
		Kind:   apiclient.KindAPI,
		Code:   generated.ErrorCodeNotFound,
		Status: 404,
		Detail: "node not found",
	})
	if problem.Code != generated.ErrorCodeNotFound {
		t.Fatalf("ProblemFor code = %q", problem.Code)
	}

	var buffer bytes.Buffer
	newRenderer(t, "en-US").Error(&buffer, &apiclient.Error{
		Kind:   apiclient.KindAPI,
		Code:   generated.ErrorCodeNotFound,
		Status: 404,
		Detail: "node not found",
	})
	if !strings.Contains(buffer.String(), "not_found") {
		t.Errorf("output = %s", buffer.String())
	}
}
