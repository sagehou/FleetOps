package fault

import (
	"context"
	"errors"
	"net/http"
	"net/http/httptest"
	"testing"
	"time"
)

func TestDuplicationRecordsEveryAttempt(t *testing.T) {
	t.Parallel()

	injector := NewDuplication()
	seen := make(map[string]bool)
	deliver := func(identity string, _ []byte) (bool, error) {
		if seen[identity] {
			return true, nil
		}
		seen[identity] = true

		return false, nil
	}

	results, err := injector.Deliver("batch-1", []byte("x"), 3, deliver)
	if err != nil {
		t.Fatalf("Deliver: %v", err)
	}
	if len(results) != 3 {
		t.Fatalf("results = %d, want 3", len(results))
	}
	if results[0].Duplicate {
		t.Error("the first attempt must not be a duplicate")
	}
	if !results[1].Duplicate || !results[2].Duplicate {
		t.Error("later attempts must be duplicates")
	}
	if injector.Deliveries("batch-1") != 3 {
		t.Errorf("Deliveries = %d, want 3", injector.Deliveries("batch-1"))
	}
}

func TestDuplicationRequiresIdentity(t *testing.T) {
	t.Parallel()

	injector := NewDuplication()
	if _, err := injector.Deliver("", nil, 1, func(string, []byte) (bool, error) { return false, nil }); err == nil {
		t.Fatal("expected an error for a missing identity")
	}
}

func TestBusyRetriesThenSucceeds(t *testing.T) {
	t.Parallel()

	attempts := 0
	busyFirst := func() error {
		attempts++
		if attempts < 3 {
			return errors.New("busy")
		}

		return nil
	}

	history, err := Busy(busyFirst, 5, func(error) bool { return true }, time.Millisecond)
	if err != nil {
		t.Fatalf("Busy: %v", err)
	}
	if len(history) != 3 {
		t.Errorf("attempts = %d, want 3", len(history))
	}
	if history[2].Err != nil {
		t.Errorf("last attempt error = %v, want nil", history[2].Err)
	}
}

func TestBusyStopsOnPermanentError(t *testing.T) {
	t.Parallel()

	attempts := 0
	permanent := func() error {
		attempts++
		return errors.New("syntax error")
	}

	history, err := Busy(permanent, 5, func(err error) bool { return err.Error() == "busy" }, time.Millisecond)
	if err == nil {
		t.Fatal("expected the permanent error to be returned")
	}
	if len(history) != 1 {
		t.Errorf("attempts = %d, want 1 (a permanent error must not be retried)", len(history))
	}
}

func TestBusyExhaustsBudget(t *testing.T) {
	t.Parallel()

	alwaysBusy := func() error { return errors.New("busy") }

	history, err := Busy(alwaysBusy, 2, func(error) bool { return true }, time.Millisecond)
	if err == nil {
		t.Fatal("expected the busy error after the budget")
	}
	if len(history) != 2 {
		t.Errorf("attempts = %d, want 2", len(history))
	}
}

func TestDiskReserveAndRelease(t *testing.T) {
	t.Parallel()

	disk, err := NewDisk(t.TempDir(), 100)
	if err != nil {
		t.Fatalf("NewDisk: %v", err)
	}

	if err := disk.Reserve("a", 60); err != nil {
		t.Fatalf("Reserve: %v", err)
	}
	if err := disk.Reserve("b", 60); !errors.Is(err, ErrFull) {
		t.Fatalf("second Reserve = %v, want ErrFull", err)
	}
	if len(disk.Refusals()) != 1 {
		t.Errorf("refusals = %d, want 1", len(disk.Refusals()))
	}

	disk.Release(60)
	if err := disk.Reserve("b", 60); err != nil {
		t.Fatalf("Reserve after Release: %v", err)
	}
}

func TestDiskWriteFileFailsClosed(t *testing.T) {
	t.Parallel()

	disk, err := NewDisk(t.TempDir(), 10)
	if err != nil {
		t.Fatalf("NewDisk: %v", err)
	}

	path := disk.Dir() + "/data.bin"
	if err := disk.WriteFile(path, make([]byte, 20), 0o600); !errors.Is(err, ErrFull) {
		t.Fatalf("WriteFile = %v, want ErrFull", err)
	}
}

func TestDiskSafeJoinRejectsEscape(t *testing.T) {
	t.Parallel()

	disk, err := NewDisk(t.TempDir(), 100)
	if err != nil {
		t.Fatalf("NewDisk: %v", err)
	}

	if _, err := disk.SafeJoin("../escape"); err == nil {
		t.Fatal("expected an error for a path escaping the root")
	}
	if _, err := disk.SafeJoin("nested/file"); err != nil {
		t.Fatalf("SafeJoin for a nested path: %v", err)
	}
}

func TestNetworkPassthroughAndRefusal(t *testing.T) {
	t.Parallel()

	target := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		w.WriteHeader(http.StatusOK)
	}))
	t.Cleanup(target.Close)

	proxy, err := NewNetwork(target.URL)
	if err != nil {
		t.Fatalf("NewNetwork: %v", err)
	}
	t.Cleanup(func() {
		_ = proxy.Close()
	})

	client := &http.Client{Timeout: 5 * time.Second}

	status := getStatus(t, client, proxy.URL())
	if status != http.StatusOK {
		t.Errorf("pass-through status = %d, want 200", status)
	}

	proxy.RefuseNext(1)
	status = getStatus(t, client, proxy.URL())
	if status != http.StatusServiceUnavailable {
		t.Errorf("refused status = %d, want 503", status)
	}

	// The budget was one request, so the proxy is transparent again.
	status = getStatus(t, client, proxy.URL())
	if status != http.StatusOK {
		t.Errorf("status after healing = %d, want 200", status)
	}
	if proxy.Failures() != 1 {
		t.Errorf("failures = %d, want 1", proxy.Failures())
	}
}

func TestNetworkRejectsNonHTTPTarget(t *testing.T) {
	t.Parallel()

	if _, err := NewNetwork("not-a-url"); err == nil {
		t.Fatal("expected an error for a non-URL target")
	}
	if _, err := NewNetwork("ftp://example.test"); err == nil {
		t.Fatal("expected an error for a non-http scheme")
	}
}

func TestIsConnectionErrorClassification(t *testing.T) {
	t.Parallel()

	if IsConnectionError(nil) {
		t.Error("nil must not be a connection error")
	}
	if !IsConnectionError(errors.New("unexpected EOF")) {
		t.Error("unexpected EOF should be a connection error")
	}
	if IsConnectionError(errors.New("validation failed: unknown field")) {
		t.Error("an application error must not be classified as a transport failure")
	}
}

func getStatus(t *testing.T, client *http.Client, url string) int {
	t.Helper()

	req, err := http.NewRequestWithContext(context.Background(), http.MethodGet, url, nil)
	if err != nil {
		t.Fatalf("build request: %v", err)
	}
	resp, err := client.Do(req)
	if err != nil {
		t.Fatalf("request: %v", err)
	}
	defer func() {
		_ = resp.Body.Close()
	}()

	return resp.StatusCode
}
