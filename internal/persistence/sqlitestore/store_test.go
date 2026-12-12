package sqlitestore_test

import (
	"context"
	"errors"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/sagehou/FleetOps/internal/domain"
	"github.com/sagehou/FleetOps/internal/persistence"
	"github.com/sagehou/FleetOps/internal/persistence/sqlitestore"
	"github.com/sagehou/FleetOps/internal/storage/sqliteconn"
)

// fakeMountInfo marks a real temporary directory as a network filesystem.
//
// Using a real directory keeps the test self-contained: the guard is decided by the mount table, not
// by where the path happens to be, so no privileged mount and no absolute path outside the sandbox
// is needed. If the guard were broken, the database would simply be created in the temporary
// directory instead of polluting the host.
func fakeMountInfo(t *testing.T, directory, fsType string) string {
	t.Helper()
	if strings.ContainsAny(directory, " \t") {
		t.Fatalf("mount point %q cannot be represented in a mount table line", directory)
	}
	path := filepath.Join(t.TempDir(), "mountinfo")
	content := "21 1 8:1 / / rw,relatime - ext4 /dev/vda1 rw\n" +
		"67 21 0:55 / " + directory + " rw,relatime - " + fsType + " nas.local:/export rw\n"
	if err := os.WriteFile(path, []byte(content), 0o600); err != nil {
		t.Fatalf("write mount table: %v", err)
	}
	return path
}

// TestOpenRefusesNetworkFilesystemByDefault is the guard against a fail-open default.
//
// The project baseline forbids a live WAL database on shared NFS, and the zero value of a config
// struct is what an unaware caller gets. An earlier revision documented the guard as "on by
// default" while the constructor passed a false through untouched, so it never ran. This test opts
// in to nothing: the default must refuse.
func TestOpenRefusesNetworkFilesystemByDefault(t *testing.T) {
	t.Parallel()

	directory := t.TempDir()
	mountPath := fakeMountInfo(t, directory, "nfs4")
	databasePath := filepath.Join(directory, "fleetops", "controlplane.sqlite")

	_, err := sqlitestore.New(context.Background(), sqlitestore.Config{
		Path:             databasePath,
		BackupDirectory:  filepath.Join(directory, "backups"),
		RestoreWorkspace: filepath.Join(directory, "restore"),
		MountInfoPath:    mountPath,
	})
	if !errors.Is(err, sqliteconn.ErrNonLocalFilesystem) {
		t.Fatalf("opening a store on nfs4 returned %v, want ErrNonLocalFilesystem", err)
	}
	// A refused open must leave no trace that a later process could mistake for a usable location.
	if _, statErr := os.Stat(filepath.Dir(databasePath)); !errors.Is(statErr, os.ErrNotExist) {
		t.Errorf("the database directory exists after a refused open: %v", statErr)
	}
}

// TestAllowNetworkFilesystemIsExplicit proves the only way past the guard is to name it.
//
// The pair with the previous test is the point: identical mount table, identical path, and the
// single difference is a field that has to be set to its non-zero value on purpose.
func TestAllowNetworkFilesystemIsExplicit(t *testing.T) {
	t.Parallel()

	directory := t.TempDir()
	mountPath := fakeMountInfo(t, directory, "cifs")

	store, err := sqlitestore.New(context.Background(), sqlitestore.Config{
		Path:                   filepath.Join(directory, "fleetops", "controlplane.sqlite"),
		BackupDirectory:        filepath.Join(directory, "backups"),
		RestoreWorkspace:       filepath.Join(directory, "restore"),
		MountInfoPath:          mountPath,
		AllowNetworkFilesystem: true,
	})
	if err != nil {
		t.Fatalf("opening with AllowNetworkFilesystem returned %v, want success", err)
	}
	if err := store.Close(); err != nil {
		t.Fatalf("close store: %v", err)
	}
}

// TestPaginationDescending proves a descending page is really descending.
//
// The declared field used to be accepted and ignored, which is worse than absent: a caller asked
// for reverse order, received ascending rows, and had no way to notice.
func TestPaginationDescending(t *testing.T) {
	t.Parallel()

	ctx := context.Background()
	store := openStore(t)
	if _, err := store.Migrate(ctx); err != nil {
		t.Fatalf("migrate: %v", err)
	}
	for index := 0; index < 5; index++ {
		node, err := domain.NewNode(nodeID(index), nodeName(index), timeAt(t))
		if err != nil {
			t.Fatalf("construct node %d: %v", index, err)
		}
		if err := store.Nodes().CreateNode(ctx, *node); err != nil {
			t.Fatalf("create node %d: %v", index, err)
		}
	}

	// Ascending, two per page: the identifiers must arrive in name order.
	ascending := readAllNodes(t, store, false)
	if len(ascending) != 5 {
		t.Fatalf("ascending pages returned %d nodes, want 5", len(ascending))
	}
	for index, node := range ascending {
		if want := nodeName(index); node.DisplayName != want {
			t.Fatalf("ascending position %d = %q, want %q", index, node.DisplayName, want)
		}
	}

	// Descending: the same set, in the opposite order, still with no repeats or gaps.
	descending := readAllNodes(t, store, true)
	if len(descending) != len(ascending) {
		t.Fatalf("descending pages returned %d nodes, want %d", len(descending), len(ascending))
	}
	for index, node := range descending {
		want := ascending[len(ascending)-1-index].DisplayName
		if node.DisplayName != want {
			t.Fatalf("descending position %d = %q, want %q", index, node.DisplayName, want)
		}
	}

	// The same ordering rule applies to groups and Agent identities.
	group, err := domain.NewNodeGroup("00000000-0000-0000-0000-0000000000aa", "alpha", timeAt(t))
	if err != nil {
		t.Fatalf("construct group: %v", err)
	}
	if err := store.NodeGroups().CreateNodeGroup(ctx, *group); err != nil {
		t.Fatalf("create group: %v", err)
	}
	groups, err := store.NodeGroups().ListNodeGroups(ctx, persistence.NodeGroupFilter{},
		persistence.Page{Descending: true, Limit: 10})
	if err != nil {
		t.Fatalf("list groups descending: %v", err)
	}
	if len(groups.Items) != 1 {
		t.Fatalf("descending group page returned %d items, want 1", len(groups.Items))
	}
}

// readAllNodes pages through every node in the requested direction.
func readAllNodes(t *testing.T, store *sqlitestore.Store, descending bool) []domain.Node {
	t.Helper()
	ctx := context.Background()
	var all []domain.Node
	page := persistence.Page{Limit: 2, Descending: descending}
	for round := 0; round < 10; round++ {
		result, err := store.Nodes().ListNodes(ctx, persistence.NodeFilter{}, page)
		if err != nil {
			t.Fatalf("list nodes (descending=%v): %v", descending, err)
		}
		all = append(all, result.Items...)
		if !result.HasMore {
			return all
		}
		if result.NextCursor == "" {
			t.Fatalf("page %d reports more results but returned no cursor", round)
		}
		page.Cursor = result.NextCursor
	}
	t.Fatalf("pagination did not terminate (descending=%v)", descending)
	return all
}
