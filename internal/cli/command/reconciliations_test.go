package command_test

import (
	"encoding/json"
	"net/http"
	"strings"
	"testing"
	"time"

	"github.com/sagehou/FleetOps/internal/api/generated"
	"github.com/sagehou/FleetOps/internal/cli/creds"
	"github.com/sagehou/FleetOps/internal/cli/output"
)

func TestTaskReconciliationsRequestsHistoryAndPreservesJSON(t *testing.T) {
	t.Parallel()
	const taskID = "11111111-1111-1111-1111-111111111111"
	var gotPath, gotCookie, gotAuth string
	handler := http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		gotPath, gotCookie, gotAuth = r.URL.Path, r.Header.Get("Cookie"), r.Header.Get("Authorization")
		if r.Method != http.MethodGet {
			t.Errorf("method = %s, want GET", r.Method)
		}
		w.Header().Set("Content-Type", "application/json")
		_, _ = w.Write([]byte(`{"items":[{"id":"22222222-2222-2222-2222-222222222222","task_id":"` + taskID + `","sequence":1,"kind":"manual","decision":"confirmed_applied","from_status":"unknown","to_status":"succeeded","attempt":1,"evidence_snapshot_id":"evidence-1","reason":"checked receipt","actor_kind":"user","actor_id":"33333333-3333-3333-3333-333333333333","actor_role":"owner","step_up_method":"totp","step_up_at":"2026-12-12T07:58:00Z","correction":false,"created_at":"2026-12-12T07:59:00Z"}]}`))
	})
	jsonHarness := newHarness(t, handler).withCredential()
	if code := jsonHarness.run(jsonHarness.defaultArgs("tasks", "reconciliations", taskID, "--output", "json")...); code != output.ExitOK {
		t.Fatalf("json exit = %d stderr=%s", code, jsonHarness.stderr.String())
	}
	if gotPath != "/api/v1/tasks/"+taskID+"/reconciliations" || gotCookie != "fleetops_session="+syntheticToken || gotAuth != "" {
		t.Fatalf("path=%q cookie=%q authorization=%q", gotPath, gotCookie, gotAuth)
	}
	var list generated.ReconciliationList
	if err := json.Unmarshal(jsonHarness.stdout.Bytes(), &list); err != nil || len(list.Items) != 1 ||
		list.Items[0].Decision != generated.ReconciliationDecisionConfirmedApplied ||
		list.Items[0].EvidenceSnapshotID != "evidence-1" {
		t.Fatalf("json output = %s err=%v", jsonHarness.stdout.String(), err)
	}

	humanHarness := newHarness(t, handler).withCredential()
	if code := humanHarness.run(humanHarness.defaultArgs("tasks", "reconciliations", taskID, "--language", "zh-CN")...); code != output.ExitOK {
		t.Fatalf("human exit = %d stderr=%s", code, humanHarness.stderr.String())
	}
	human := humanHarness.stdout.String()
	for _, want := range []string{"核对历史", taskID, "confirmed_applied", "evidence-1", "checked receipt", "owner", "totp"} {
		if !strings.Contains(human, want) {
			t.Fatalf("human output missing %q:\n%s", want, human)
		}
	}
	if strings.Contains(human, syntheticToken) || strings.Contains(human, syntheticCSRF) {
		t.Fatalf("human output leaked credential:\n%s", human)
	}
}

func TestTaskReconcileSendsCSRFAndIdempotencyKey(t *testing.T) {
	t.Parallel()
	const taskID = "11111111-1111-1111-1111-111111111111"
	var gotMethod, gotPath, gotCookie, gotCSRF, gotKey, gotAuth string
	var gotRequest generated.ReconciliationRequest
	handler := http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		gotMethod, gotPath = r.Method, r.URL.Path
		gotCookie, gotCSRF = r.Header.Get("Cookie"), r.Header.Get("X-CSRF-Token")
		gotKey, gotAuth = r.Header.Get("Idempotency-Key"), r.Header.Get("Authorization")
		if err := json.NewDecoder(r.Body).Decode(&gotRequest); err != nil {
			t.Errorf("decode request: %v", err)
		}
		w.Header().Set("Content-Type", "application/json")
		_, _ = w.Write([]byte(`{"id":"` + taskID + `","type":"systemd.unit.restart","status":"succeeded","risk":"high","created_by":{"kind":"user","id":"33333333-3333-3333-3333-333333333333"},"targets":[],"steps":[],"created_at":"2026-12-12T07:50:00Z","updated_at":"2026-12-12T07:59:00Z"}`))
	})
	h := newHarness(t, handler).withCredential()
	code := h.run(h.defaultArgs("tasks", "reconcile",
		"--outcome", "succeeded", "--evidence", "evidence-1", "--note", "checked receipt",
		"--step-up-method", "totp", "--idempotency-key", "reconcile-key-1", "--output", "json", taskID)...)
	if code != output.ExitOK {
		t.Fatalf("exit = %d stderr=%s", code, h.stderr.String())
	}
	if gotMethod != http.MethodPost || gotPath != "/api/v1/tasks/"+taskID+"/reconciliations" ||
		gotCookie != "fleetops_session="+syntheticToken || gotCSRF != syntheticCSRF ||
		gotKey != "reconcile-key-1" || gotAuth != "" {
		t.Fatalf("method=%q path=%q cookie=%q csrf=%q key=%q auth=%q", gotMethod, gotPath, gotCookie, gotCSRF, gotKey, gotAuth)
	}
	if gotRequest.Outcome != generated.ReconciliationOutcomeSucceeded || gotRequest.EvidenceSnapshotID != "evidence-1" ||
		gotRequest.Note != "checked receipt" || gotRequest.StepUpMethod != generated.StepUpMethodTOTP {
		t.Fatalf("request = %+v", gotRequest)
	}
	var task generated.Task
	if err := json.Unmarshal(h.stdout.Bytes(), &task); err != nil || string(task.ID) != taskID || task.Status != generated.TaskStatusSucceeded {
		t.Fatalf("task output = %s err=%v", h.stdout.String(), err)
	}
}

func TestTaskReconcileRequiresStoredCSRFSessionAndFlags(t *testing.T) {
	t.Parallel()
	requests := 0
	handler := http.HandlerFunc(func(http.ResponseWriter, *http.Request) { requests++ })
	h := newHarness(t, handler).withCredential()
	missing := h.run(h.defaultArgs("tasks", "reconcile",
		"--outcome", "succeeded", "--evidence", "evidence-1", "--step-up-method", "totp",
		"--idempotency-key", "reconcile-key-1", "11111111-1111-1111-1111-111111111111")...)
	if missing != output.ExitUsage || requests != 0 {
		t.Fatalf("missing note exit=%d requests=%d", missing, requests)
	}

	envHarness := newHarness(t, handler)
	envHarness.env = []string{"FLEETOPS_SESSION=env-cookie"}
	envCode := envHarness.run(envHarness.defaultArgs("tasks", "reconcile",
		"--outcome", "succeeded", "--evidence", "evidence-1", "--note", "checked",
		"--step-up-method", "totp", "--idempotency-key", "reconcile-key-1",
		"11111111-1111-1111-1111-111111111111")...)
	if envCode != output.ExitConfig || requests != 0 {
		t.Fatalf("env session exit=%d requests=%d stdout=%s stderr=%s", envCode, requests, envHarness.stdout.String(), envHarness.stderr.String())
	}
}

func TestTaskReconcileRejectsMissingCSRFOrOtherServerCredential(t *testing.T) {
	t.Parallel()
	requests := 0
	handler := http.HandlerFunc(func(http.ResponseWriter, *http.Request) { requests++ })
	noCSRF := newHarness(t, handler)
	if err := noCSRF.credentials.Save(creds.Credential{
		Method: creds.MethodSession, Server: noCSRF.server.URL, Token: creds.Secret(syntheticToken),
		CreatedAt: time.Date(2026, 12, 12, 8, 0, 0, 0, time.UTC),
	}); err != nil {
		t.Fatalf("save no-csrf credential: %v", err)
	}
	code := noCSRF.run(noCSRF.defaultArgs("tasks", "reconcile",
		"--outcome", "succeeded", "--evidence", "evidence-1", "--note", "checked",
		"--step-up-method", "totp", "--idempotency-key", "reconcile-key-1",
		"11111111-1111-1111-1111-111111111111", "--output", "json")...)
	if code != output.ExitConfig || requests != 0 || !strings.Contains(noCSRF.stdout.String(), "CSRF") {
		t.Fatalf("no-csrf exit=%d requests=%d stdout=%s stderr=%s", code, requests, noCSRF.stdout.String(), noCSRF.stderr.String())
	}
	otherServer := newHarness(t, handler)
	if err := otherServer.credentials.Save(creds.Credential{
		Method: creds.MethodSession, Server: "https://other.example.invalid", Token: creds.Secret(syntheticToken),
		CSRFToken: creds.Secret(syntheticCSRF), CreatedAt: time.Date(2026, 12, 12, 8, 0, 0, 0, time.UTC),
	}); err != nil {
		t.Fatalf("save other-server credential: %v", err)
	}
	code = otherServer.run(otherServer.defaultArgs("tasks", "reconcile",
		"--outcome", "succeeded", "--evidence", "evidence-1", "--note", "checked",
		"--step-up-method", "totp", "--idempotency-key", "reconcile-key-1",
		"11111111-1111-1111-1111-111111111111")...)
	if code != output.ExitConfig || requests != 0 {
		t.Fatalf("other-server exit=%d requests=%d stderr=%s", code, requests, otherServer.stderr.String())
	}
	helpHarness := newHarness(t, handler)
	if code := helpHarness.run("tasks"); code != output.ExitUsage || !strings.Contains(helpHarness.stderr.String(), "reconciliations or reconcile") {
		t.Fatalf("tasks no subcommand exit=%d stderr=%s", code, helpHarness.stderr.String())
	}
}
