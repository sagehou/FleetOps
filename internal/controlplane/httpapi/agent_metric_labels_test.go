package httpapi_test

import (
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"net/http"
	"net/http/httptest"
	"testing"
	"time"

	"github.com/sagehou/FleetOps/internal/api/generated"
	"github.com/sagehou/FleetOps/internal/app"
	"github.com/sagehou/FleetOps/internal/controlplane/httpapi"
	controltelemetry "github.com/sagehou/FleetOps/internal/controlplane/telemetry"
	"github.com/sagehou/FleetOps/internal/domain"
	"github.com/sagehou/FleetOps/internal/domain/contract"
)

type labelValidationTelemetry struct {
	app.TelemetryService
}

func (labelValidationTelemetry) SubmitMetricBatch(context.Context, app.Actor, domain.MetricBatch) (domain.MetricBatchAck, error) {
	return domain.MetricBatchAck{}, fmt.Errorf("%w: %w", controltelemetry.ErrInvalidReport,
		&controltelemetry.ValidationError{
			Field:  "aggregates[0].labels",
			Code:   "out_of_range",
			Detail: "aggregates[0].labels: 33 labels, limit is 32",
		})
}

type labelCapturingTelemetry struct {
	app.TelemetryService
	batch domain.MetricBatch
	calls int
}

func (c *labelCapturingTelemetry) SubmitMetricBatch(_ context.Context, _ app.Actor, batch domain.MetricBatch) (domain.MetricBatchAck, error) {
	c.calls++
	c.batch = batch
	return domain.MetricBatchAck{
		BatchID:         batch.BatchID,
		Accepted:        true,
		AcceptedSamples: len(batch.Samples),
		ServerTime:      time.Date(2026, 1, 2, 12, 0, 0, 0, time.UTC),
	}, nil
}

func labelAgentActor() app.Actor {
	return app.Actor{
		Principal: domain.Principal{Kind: contract.PrincipalKindAgent, ID: "93333333-3333-3333-3333-333333333333"},
		Capabilities: []domain.AgentCapabilityKind{
			contract.AgentCapabilityKindMetrics,
		},
		GrantsResolved: true,
	}
}

func newLabelServer(t *testing.T, telemetry app.TelemetryService) *httpapi.Server {
	t.Helper()
	server, _, _ := newTestServer(t, func(config *httpapi.Config) {
		config.Telemetry = telemetry
		config.Heartbeat = denialHeartbeat{}
		config.Agents = denialAgentService{}
		config.AgentAuth = denialAgentAuth{actor: labelAgentActor()}
		config.AgentConfig = denialAgentConfig{}
	})
	return server
}

// TestAgentMetricBatchLabelBoundsReturnStableInvalidParam proves a rejected aggregate label
// set reaches HTTP as 422 validation_failed with a stable machine invalid_params name and code.
func TestAgentMetricBatchLabelBoundsReturnStableInvalidParam(t *testing.T) {
	t.Parallel()

	server := newLabelServer(t, labelValidationTelemetry{})
	request := httptest.NewRequest(http.MethodPost, "/api/v1/agent/metrics/batches",
		bytes.NewReader([]byte(`{"batch_id":"batch-label-limit"}`)))
	request.Header.Set("Content-Type", "application/json")
	recorder := httptest.NewRecorder()
	server.ServeHTTP(recorder, request)
	if recorder.Code != http.StatusUnprocessableEntity {
		t.Fatalf("status = %d, want 422 (body %s)", recorder.Code, recorder.Body.String())
	}
	var problem generated.Problem
	if err := json.Unmarshal(recorder.Body.Bytes(), &problem); err != nil {
		t.Fatalf("decode problem: %v", err)
	}
	if problem.Code != generated.ErrorCodeValidationFailed {
		t.Fatalf("problem code = %q, want validation_failed", problem.Code)
	}
	if len(problem.InvalidParams) != 1 {
		t.Fatalf("invalid_params = %+v, want one field error", problem.InvalidParams)
	}
	if problem.InvalidParams[0].Name != "aggregates[0].labels" ||
		problem.InvalidParams[0].Code != "out_of_range" {
		t.Fatalf("invalid_params[0] = %+v, want aggregates[0].labels/out_of_range", problem.InvalidParams[0])
	}
}

// TestAgentMetricBatchCarriesAggregateLabels proves the HTTP adapter maps MetricBatchItem
// labels into the domain aggregate (and keeps sample labels), so the labels reach validation,
// aggregation storage and the read path.
func TestAgentMetricBatchCarriesAggregateLabels(t *testing.T) {
	t.Parallel()

	telemetry := &labelCapturingTelemetry{}
	server := newLabelServer(t, telemetry)
	now := time.Date(2026, 1, 2, 12, 0, 0, 0, time.UTC)
	delta, rate := 50.0, 0.5
	payload, err := json.Marshal(generated.MetricBatch{
		BatchID: "batch-label-wire",
		NodeID:  "94444444-4444-4444-4444-444444444444",
		AgentID: "93333333-3333-3333-3333-333333333333",
		Tier:    generated.UploadTierNormal,
		Samples: []generated.MetricSample{{
			SampleID:  "sample-label-wire",
			SeriesKey: "system.disk.used_bytes",
			Kind:      generated.MetricKindGauge,
			Unit:      generated.MetricUnitBytes,
			Value:     10,
			Labels:    map[string]string{"mount": "/"},
			SampledAt: now,
		}},
		Aggregates: []generated.MetricBatchItem{{
			SeriesKey:     "system.network.received_bytes",
			Kind:          generated.MetricKindCounter,
			Unit:          generated.MetricUnitBytesPerSecond,
			Labels:        map[string]string{"interface": "eth1"},
			WindowStart:   now.Add(-time.Minute),
			WindowEnd:     now,
			SampleCount:   2,
			Delta:         &delta,
			RatePerSecond: &rate,
		}},
	})
	if err != nil {
		t.Fatalf("marshal metric batch: %v", err)
	}
	request := httptest.NewRequest(http.MethodPost, "/api/v1/agent/metrics/batches", bytes.NewReader(payload))
	request.Header.Set("Content-Type", "application/json")
	recorder := httptest.NewRecorder()
	server.ServeHTTP(recorder, request)
	if recorder.Code != http.StatusOK {
		t.Fatalf("status = %d, want 200 (body %s)", recorder.Code, recorder.Body.String())
	}
	if telemetry.calls != 1 {
		t.Fatalf("service calls = %d, want 1", telemetry.calls)
	}
	if len(telemetry.batch.Aggregates) != 1 {
		t.Fatalf("mapped aggregates = %d, want 1", len(telemetry.batch.Aggregates))
	}
	if telemetry.batch.Aggregates[0].Labels["interface"] != "eth1" {
		t.Fatalf("mapped aggregate labels = %v, want interface=eth1", telemetry.batch.Aggregates[0].Labels)
	}
	if len(telemetry.batch.Samples) != 1 || telemetry.batch.Samples[0].Labels["mount"] != "/" {
		t.Fatalf("mapped sample labels = %+v, want mount=/", telemetry.batch.Samples)
	}
}
