package docker

import (
	"strings"
	"testing"
)

// TestWatchtowerLabelsCopyOnlyTheNamespace proves the bounded label copy cannot carry an
// arbitrary container label into inventory, while the scope/instance labels the observer needs
// survive even when a hostile container adds many watchtower-prefixed decoys.
func TestWatchtowerLabelsCopyOnlyTheNamespace(t *testing.T) {
	t.Parallel()

	labels := map[string]string{
		"com.centurylinklabs.watchtower":         "true",
		"com.centurylinklabs.watchtower.scope":   "shop",
		"com.centurylinklabs.watchtower.enable":  "true",
		"com.example.secret":                     "token=do-not-copy",
		"com.centurylinklabs.watchtower.decoy1":  "x",
		"com.centurylinklabs.watchtower.decoy2":  "x",
		"com.centurylinklabs.watchtower.decoy3":  "x",
		"com.centurylinklabs.watchtower.decoy4":  "x",
		"com.centurylinklabs.watchtower.decoy5":  "x",
		"com.centurylinklabs.watchtower.decoy6":  "x",
		"com.centurylinklabs.watchtower.decoy7":  "x",
		"com.centurylinklabs.watchtower.decoy8":  "x",
		"com.centurylinklabs.watchtower.decoy9":  "x",
		"com.centurylinklabs.watchtower.decoy10": "x",
	}
	copied := watchtowerLabels(labels)
	if copied["com.centurylinklabs.watchtower.scope"] != "shop" {
		t.Errorf("scope label = %q, want shop", copied["com.centurylinklabs.watchtower.scope"])
	}
	if copied["com.centurylinklabs.watchtower"] != "true" {
		t.Error("the instance label was not copied")
	}
	if _, leaked := copied["com.example.secret"]; leaked {
		t.Error("an arbitrary container label reached the collected state")
	}
	for key, value := range copied {
		if !strings.HasPrefix(key, "com.centurylinklabs.watchtower") {
			t.Errorf("copied label %q is outside the bounded namespace", key)
		}
		if strings.Contains(value, "do-not-copy") {
			t.Errorf("copied label %q carried a secret", key)
		}
	}
	if len(copied) > watchtowerLabelLimit {
		t.Errorf("copied %d labels, limit is %d", len(copied), watchtowerLabelLimit)
	}
}
