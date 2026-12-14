package main

import (
	"context"
	"errors"
	"flag"
	"fmt"
	"io"
	"path/filepath"
	"strings"

	"github.com/sagehou/FleetOps/internal/controlplane/disasterrecovery"
	"github.com/sagehou/FleetOps/internal/domain"
	"github.com/sagehou/FleetOps/internal/persistence"
)

// runDisasterRecovery implements the local operator commands for application-consistent backups,
// shadow restore drills and the checkpointed recovery workflow (Issue #51).
//
// Like the maintenance commands these run against the local database file, so they work while the
// Control Plane is down and their authorization is the filesystem permission on the data directory.
// Every command prints one indented JSON document with stable field names.
func runDisasterRecovery(args []string, dataDir string, stdout, stderr io.Writer) error {
	if len(args) == 0 {
		return errors.New(drUsage)
	}
	command := args[0]
	fs := flag.NewFlagSet("disaster-recovery "+command, flag.ContinueOnError)
	fs.SetOutput(stderr)
	reason := fs.String("reason", "", "operator-readable reason recorded with the batch")
	retain := fs.Int("retain", 0, "batches to keep (0 uses the default)")
	batch := fs.String("batch", "", "batch id to drill")
	target := fs.String("target", "", "explicit empty shadow target (drill only)")
	if err := fs.Parse(args[1:]); err != nil {
		return err
	}
	if fs.NArg() > 0 {
		return fmt.Errorf("unexpected positional arguments: %v", fs.Args())
	}
	if strings.TrimSpace(dataDir) == "" {
		return errors.New("--data-dir is required")
	}
	ctx := context.Background()
	local, err := localMaintenancePaths(dataDir)
	if err != nil {
		return err
	}
	paths, err := disasterRecoveryPaths(dataDir)
	if err != nil {
		return err
	}

	switch command {
	case "status":
		store, err := openLocalStore(ctx, local)
		if err != nil {
			return err
		}
		service, buildErr := newDisasterRecoveryService(store, paths, *retain)
		if buildErr != nil {
			_ = store.Close()
			return buildErr
		}
		status, inspectErr := service.Status(ctx)
		closeErr := store.Close()
		if encodeErr := writeMaintenanceJSON(stdout, status); encodeErr != nil {
			return encodeErr
		}
		return errors.Join(inspectErr, closeErr)

	case "list":
		store, err := openLocalStore(ctx, local)
		if err != nil {
			return err
		}
		service, buildErr := newDisasterRecoveryService(store, paths, *retain)
		if buildErr != nil {
			_ = store.Close()
			return buildErr
		}
		batches, listErr := service.ListBatches(ctx, persistence.MaxPageLimit)
		closeErr := store.Close()
		if encodeErr := writeMaintenanceJSON(stdout, batches); encodeErr != nil {
			return encodeErr
		}
		return errors.Join(listErr, closeErr)

	case "backup":
		store, err := openLocalStore(ctx, local)
		if err != nil {
			return err
		}
		service, buildErr := newDisasterRecoveryService(store, paths, *retain)
		if buildErr != nil {
			_ = store.Close()
			return buildErr
		}
		created, createErr := service.CreateBatch(ctx, *reason)
		closeErr := store.Close()
		if encodeErr := writeMaintenanceJSON(stdout, created); encodeErr != nil {
			return encodeErr
		}
		return errors.Join(createErr, closeErr)

	case "drill":
		if strings.TrimSpace(*batch) == "" {
			return errors.New("--batch is required")
		}
		store, err := openLocalStore(ctx, local)
		if err != nil {
			return err
		}
		service, buildErr := newDisasterRecoveryService(store, paths, *retain)
		if buildErr != nil {
			_ = store.Close()
			return buildErr
		}
		var (
			drill    domain.DRDrill
			drillErr error
		)
		if strings.TrimSpace(*target) != "" {
			restored, restoreErr := service.RestoreShadowAt(ctx, *batch, *target)
			if restoreErr != nil {
				drillErr = restoreErr
			} else {
				drill, drillErr = service.VerifyShadow(ctx, restored)
			}
		} else {
			drill, drillErr = service.Drill(ctx, *batch)
		}
		closeErr := store.Close()
		if encodeErr := writeMaintenanceJSON(stdout, drill); encodeErr != nil {
			return encodeErr
		}
		return errors.Join(drillErr, closeErr)

	case "prune":
		store, err := openLocalStore(ctx, local)
		if err != nil {
			return err
		}
		service, buildErr := newDisasterRecoveryService(store, paths, *retain)
		if buildErr != nil {
			_ = store.Close()
			return buildErr
		}
		outcome, pruneErr := service.Prune(ctx, *retain)
		closeErr := store.Close()
		if encodeErr := writeMaintenanceJSON(stdout, outcome); encodeErr != nil {
			return encodeErr
		}
		return errors.Join(pruneErr, closeErr)

	case "workflow":
		store, err := openLocalStore(ctx, local)
		if err != nil {
			return err
		}
		gate, gateErr := disasterrecovery.NewFileWriteGate(paths.freeze)
		if gateErr != nil {
			_ = store.Close()
			return gateErr
		}
		service, workflowErr := disasterrecovery.New(disasterrecovery.Config{
			Store:           store,
			Directory:       paths.batchDir,
			DrillRoot:       paths.drillRoot,
			ProductionPaths: paths.production,
			Retain:          *retain,
			Quiescer:        gate,
		})
		if workflowErr != nil {
			_ = store.Close()
			return workflowErr
		}
		run, workflowRunErr := service.RunWorkflow(ctx, disasterrecovery.NewDefaultWorkflowOps(service))
		if encodeErr := writeMaintenanceJSON(stdout, run); encodeErr != nil {
			return encodeErr
		}
		return errors.Join(workflowRunErr, store.Close())

	default:
		return fmt.Errorf("unknown disaster-recovery command %q\n%s", command, drUsage)
	}
}

// drPaths are the derived files for one data directory's disaster-recovery work.
type drPaths struct {
	batchDir   string
	drillRoot  string
	freeze     string
	production []string
}

// disasterRecoveryPaths derives the disaster-recovery paths from the same data layout the Control
// Plane uses.
func disasterRecoveryPaths(dataDir string) (drPaths, error) {
	absolute, err := filepath.Abs(dataDir)
	if err != nil {
		return drPaths{}, fmt.Errorf("resolve data directory: %w", err)
	}
	root := filepath.Join(absolute, "disaster-recovery")
	paths := drPaths{
		batchDir:  filepath.Join(root, "batches"),
		drillRoot: filepath.Join(root, "drills"),
		freeze:    filepath.Join(root, "write.freeze"),
		production: []string{
			filepath.Join(absolute, "fleetops.db"),
			filepath.Join(absolute, "backups"),
			filepath.Join(absolute, "restore"),
			filepath.Join(absolute, "maintenance"),
		},
	}
	return paths, nil
}

// newDisasterRecoveryService builds the service with the local store and the derived paths. The
// production paths protect the live database and the #28 backup/restore workspaces from a shadow
// target.
func newDisasterRecoveryService(store persistence.Store, paths drPaths, retain int) (*disasterrecovery.Service, error) {
	gate, err := disasterrecovery.NewFileWriteGate(paths.freeze)
	if err != nil {
		return nil, err
	}
	return disasterrecovery.New(disasterrecovery.Config{
		Store:           store,
		Directory:       paths.batchDir,
		DrillRoot:       paths.drillRoot,
		ProductionPaths: paths.production,
		Retain:          retain,
		Quiescer:        gate,
	})
}

const drUsage = "usage: fleetopsctl [--data-dir <dir>] disaster-recovery " +
	"status|list|backup|drill|prune|workflow\n" +
	"       backup [--reason <text>]\n" +
	"       drill --batch <id> [--target <empty-dir>]\n" +
	"       workflow [--reason <text>]"
