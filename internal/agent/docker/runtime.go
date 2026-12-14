package docker

import (
	"context"
	"errors"
	"fmt"
	"net/url"
	"sort"
	"strings"

	"github.com/sagehou/FleetOps/internal/agent/adapters"
)

// Runtime is the read-only DockerRuntime adapter.
//
// It implements adapters.DockerRuntime rather than inventing a parallel shape, so #10's
// collector consumes it without knowing whether the values came from a real daemon, a
// socket proxy or a fake.
type Runtime struct {
	client *Client
}

var _ adapters.DockerRuntime = (*Runtime)(nil)

// NewRuntime builds the adapter from a client configuration.
func NewRuntime(config Config) (*Runtime, error) {
	client, err := New(config)
	if err != nil {
		return nil, err
	}
	return &Runtime{client: client}, nil
}

// NewRuntimeWithClient wraps an existing client, so a caller can share one pinned version.
func NewRuntimeWithClient(client *Client) (*Runtime, error) {
	if client == nil {
		return nil, errors.New("docker: client is required")
	}
	return &Runtime{client: client}, nil
}

// engineVersion is the subset of /version the adapter reads.
//
// A struct rather than a map: an unknown field is ignored and a missing one stays at its
// zero value, so a newer daemon cannot inject a value into a field this code trusts.
//
// /version is the negotiation endpoint. /info reports ServerVersion but not ApiVersion,
// which is why the probe reads this one: an API version guessed from an image tag would be
// a fabricated fact.
type engineVersion struct {
	Version       string `json:"Version"`
	APIVersion    string `json:"ApiVersion"`
	MinAPIVersion string `json:"MinAPIVersion"`
	OSType        string `json:"Os"`
	Architecture  string `json:"Arch"`
}

// Version reports the Engine API version the adapter negotiated after probing the daemon.
//
// Probing is one GET to /version, which is also the capability check: a host without an
// Engine, an account without permission and a restricted proxy each fail differently here,
// and the caller gets the distinguishing error instead of a generic failure.
func (r *Runtime) Version(ctx context.Context) (string, error) {
	version, err := r.probe(ctx)
	if err != nil {
		return "", err
	}
	return version.APIVersion, nil
}

// Capability reports the Engine's availability and identity.
//
// The method never returns an error: an unreachable Engine is a state, not a failure. That
// is what lets inventory state the availability itself instead of letting an empty container
// list imply "a Docker host with nothing running".
func (r *Runtime) Capability(ctx context.Context) adapters.DockerCapability {
	version, err := r.probe(ctx)
	if err != nil {
		// The state is reported, the identity is not: a version nobody read is not a fact.
		return adapters.DockerCapability{State: dockerState(err)}
	}
	return adapters.DockerCapability{
		State:         adapters.CapabilityStateAvailable,
		ServerVersion: version.Version,
		APIVersion:    version.APIVersion,
		OSType:        version.OSType,
		Architecture:  version.Architecture,
	}
}

// dockerState classifies a probe failure.
//
// It starts from the shared classification so every collector answers with one vocabulary, then
// refines the one condition only a version-pinned collector can recognise: an Engine that speaks
// an incompatible API version needs an upgrade, not a retry, so reporting it as a generic failure
// would send an operator down the wrong path.
func dockerState(err error) adapters.CapabilityState {
	if errors.Is(err, ErrUnsupportedAPI) {
		return adapters.CapabilityStateUnsupportedVersion
	}
	return adapters.ClassifyCapabilityState(err)
}

// probe reads /version and validates the reported API version.
func (r *Runtime) probe(ctx context.Context) (engineVersion, error) {
	var version engineVersion
	if err := r.client.get(ctx, "/version", nil, &version); err != nil {
		return engineVersion{}, err
	}
	// The daemon reports the API version it prefers. An older one may still serve the
	// pinned version, but a major mismatch means the pinned path does not exist, and
	// continuing would fail later with a confusing 404.
	if version.APIVersion == "" {
		// A proxy that answers /version without the API version is not an Engine-shaped
		// response; treat it as restricted rather than as a working daemon.
		return engineVersion{}, fmt.Errorf("%w: the Engine did not report its API version", ErrRestricted)
	}
	if !versionSupported(version.APIVersion, r.client.APIVersion()) {
		return engineVersion{}, fmt.Errorf("%w: the Engine speaks API %s but %s is required",
			ErrUnsupportedAPI, version.APIVersion, r.client.APIVersion())
	}
	return version, nil
}

// versionSupported reports whether a daemon API version can serve the pinned one.
//
// Only the major version is compared: Engine API versions are "1.NN", the minor version is
// additive, and a newer daemon serves an older pinned path. A different major version means
// the path prefix itself changed.
func versionSupported(reported, pinned string) bool {
	reportedMajor, _, _ := strings.Cut(reported, ".")
	pinnedMajor, _, _ := strings.Cut(pinned, ".")
	return reportedMajor == pinnedMajor && reportedMajor != ""
}

// containerSummary is the subset of /containers/json the adapter reads.
//
// The whitelist is the sensitive-data control: the Engine also returns Config.Env inside
// Inspect, and a struct without that field cannot carry it into inventory. Adding a field
// here is a deliberate widening that a reviewer sees.
type containerSummary struct {
	ID      string            `json:"Id"`
	Names   []string          `json:"Names"`
	Image   string            `json:"Image"`
	ImageID string            `json:"ImageID"`
	State   string            `json:"State"`
	Status  string            `json:"Status"`
	Labels  map[string]string `json:"Labels"`
	Ports   []portBinding     `json:"Ports"`
}

// portBinding is one published port mapping.
type portBinding struct {
	IP          string `json:"IP"`
	PrivatePort int    `json:"PrivatePort"`
	PublicPort  int    `json:"PublicPort"`
	Type        string `json:"Type"`
}

// ListContainers returns the observed containers, read-only.
//
// The list endpoint is asked for its full set and then summarised locally, because
// /containers/json does not include the health state. Health comes from one inspect per
// container, and that request is built from a fixed template so no caller text reaches it.
func (r *Runtime) ListContainers(ctx context.Context) ([]adapters.ContainerState, error) {
	// Probing first makes "Docker absent" and "old API" surface as themselves instead of
	// as an empty list, which would look like a Docker host with no containers.
	if _, err := r.probe(ctx); err != nil {
		return nil, err
	}
	var summaries []containerSummary
	if err := r.client.get(ctx, "/containers/json", url.Values{"all": {"1"}}, &summaries); err != nil {
		return nil, err
	}
	states := make([]adapters.ContainerState, 0, len(summaries))
	for _, summary := range summaries {
		state, err := r.containerState(ctx, summary)
		if err != nil {
			// One unreadable container must not discard the whole snapshot: the report is
			// marked incomplete by the caller, and the remaining containers are still
			// evidence. A permission error is different: it means the account cannot read
			// any container, so the caller must see the real cause.
			if errors.Is(err, adapters.ErrPermissionDenied) {
				return nil, err
			}
			continue
		}
		states = append(states, state)
	}
	sort.Slice(states, func(i, j int) bool { return states[i].ID < states[j].ID })
	return states, nil
}

// inspectResult is the whitelisted subset of /containers/{id}/json.
//
// Health, resource limits and mount *metadata* live here. Mount contents do not: the
// engine reports a source and a destination, never the bytes behind them, and this struct
// has no field that could carry file contents even if a future API added one.
type inspectResult struct {
	ID    string `json:"Id"`
	Name  string `json:"Name"`
	State struct {
		Status string `json:"Status"`
		Health *struct {
			Status string `json:"Status"`
		} `json:"Health"`
	} `json:"State"`
	Config struct {
		Image  string            `json:"Image"`
		Labels map[string]string `json:"Labels"`
		// Config.Env is deliberately absent. The Engine returns it; this struct cannot
		// decode it, so an environment secret has no path into inventory.
	} `json:"Config"`
	// Image is the resolved image identity, reported as a plain "sha256:..." string by
	// `docker inspect`. The image reference an operator typed lives in Config.Image.
	Image      string `json:"Image"`
	HostConfig struct {
		// Memory is the memory limit in bytes. Zero means unlimited.
		Memory int64 `json:"Memory"`
		// NanoCPUs is the CPU quota in units of 1e-9 CPU. Zero means unlimited.
		NanoCPUs int64 `json:"NanoCPUs"`
		// CPUShares is the relative CPU weight, legacy but still reported. The Go name is
		// the initialism form; the JSON tag keeps the Engine's own spelling.
		CPUShares int64 `json:"CpuShares"`
		// PidsLimit bounds processes. Nil means unlimited.
		PidsLimit *int64 `json:"PidsLimit"`
	} `json:"HostConfig"`
	NetworkSettings struct {
		Ports map[string][]portBinding `json:"Ports"`
	} `json:"NetworkSettings"`
	Mounts []struct {
		Type        string `json:"Type"`
		Name        string `json:"Name"`
		Source      string `json:"Source"`
		Destination string `json:"Destination"`
		Mode        string `json:"Mode"`
		ReadWrite   bool   `json:"RW"`
	} `json:"Mounts"`
}

// containerState merges the list summary with the whitelisted inspect fields.
func (r *Runtime) containerState(ctx context.Context, summary containerSummary) (adapters.ContainerState, error) {
	var detail inspectResult
	// The path segment is the container id as reported by the daemon, never caller input,
	// and it is validated as an identifier before use so a malformed id cannot become a
	// path traversal.
	if !validContainerID(summary.ID) {
		return adapters.ContainerState{}, fmt.Errorf("%w: container id is not an identifier", ErrQuery)
	}
	if err := r.client.get(ctx, "/containers/"+summary.ID+"/json", nil, &detail); err != nil {
		return adapters.ContainerState{}, err
	}
	return adapters.ContainerState{
		ID:                 strings.TrimSpace(summary.ID),
		Name:               containerName(detail.Name, summary.Names),
		Image:              chooseString(detail.Config.Image, summary.Image),
		ImageDigest:        imageDigest(summary.ImageID),
		Status:             chooseString(detail.State.Status, summary.State),
		Health:             healthState(detail.State.Health),
		ComposeProject:     detail.Config.Labels[LabelComposeProject],
		ComposeService:     detail.Config.Labels[LabelComposeService],
		ComposeWorkingDir:  detail.Config.Labels[LabelComposeProjectWorkingDir],
		ComposeConfigFiles: splitConfigFiles(detail.Config.Labels[LabelComposeConfigFiles]),
		Labels:             watchtowerLabels(chooseLabels(detail.Config.Labels, summary.Labels)),
		Ports:              portMappings(detail.NetworkSettings.Ports, summary.Ports),
		Limits: adapters.ResourceLimits{
			MemoryBytes: detail.HostConfig.Memory,
			NanoCPUs:    detail.HostConfig.NanoCPUs,
			CPUShares:   detail.HostConfig.CPUShares,
			PidsLimit:   detail.HostConfig.PidsLimit,
		},
		Mounts: mountMetadata(detail.Mounts),
	}, nil
}
