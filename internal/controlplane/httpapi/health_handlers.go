package httpapi

import (
	"net/http"
	"time"

	"github.com/sagehou/FleetOps/internal/api/generated"
	"github.com/sagehou/FleetOps/internal/buildinfo"
)

// handleHealthLive reports process liveness.
//
// Liveness deliberately does not touch storage: a wedged database is a readiness problem,
// not a reason for an orchestrator to kill a process that could still drain its bounded
// queue. The body is the frozen HealthReport shape so an operator and a script read the same
// document.
func (s *Server) handleHealthLive(w http.ResponseWriter, _ *http.Request) {
	writeJSON(w, http.StatusOK, generated.HealthReport{
		State:     generated.HealthStateOk,
		CheckedAt: time.Now().UTC(),
		Version:   buildinfo.Current().Version,
	})
}

// handleHealthReady reports serving readiness.
//
// The adapter is only mounted after the store has migrated and every service has been
// constructed, so reaching this handler is itself evidence that the Control Plane started.
// Component-level errors are exposed by their own endpoints; the probe reports a stable
// state instead of leaking internal paths.
func (s *Server) handleHealthReady(w http.ResponseWriter, _ *http.Request) {
	writeJSON(w, http.StatusOK, generated.HealthReport{
		State:     generated.HealthStateOk,
		CheckedAt: time.Now().UTC(),
		Version:   buildinfo.Current().Version,
	})
}
