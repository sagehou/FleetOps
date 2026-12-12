package fault

import (
	"bytes"
	"context"
	"errors"
	"net/http"
	"net/http/httptest"
	"testing"
	"time"
)

// These tests exercise every injector surface the feature issues call, so an
// injector that silently stops working fails here instead of producing a
// misleading green integration case.

func TestDiskFillAndReleaseFiller(t *testing.T) {
	t.Parallel()

	disk, err := NewDisk(t.TempDir(), 1024)
	if err != nil {
		t.Fatalf("NewDisk: %v", err)
	}

	filler, err := disk.Fill(64)
	if err != nil {
		t.Fatalf("Fill: %v", err)
	}
	if disk.Usage() == "" {
		t.Error("Usage should describe the disk")
	}

	// Only 64 bytes remain, so a larger write must be refused.
	if err := disk.Reserve("too-big", 128); !errors.Is(err, ErrFull) {
		t.Fatalf("Reserve after Fill = %v, want ErrFull", err)
	}
	if len(disk.Refusals()) == 0 {
		t.Error("the refusal must be recorded")
	}
	disk.ResetRefusals()
	if len(disk.Refusals()) != 0 {
		t.Error("ResetRefusals did not clear the record")
	}

	if err := disk.ReleaseFiller(filler); err != nil {
		t.Fatalf("ReleaseFiller: %v", err)
	}
	if disk.Used() != 0 {
		t.Errorf("used = %d, want 0 after releasing the filler", disk.Used())
	}
}

func TestDiskCapacityChanges(t *testing.T) {
	t.Parallel()

	disk, err := NewDisk(t.TempDir(), 100)
	if err != nil {
		t.Fatalf("NewDisk: %v", err)
	}
	if disk.Capacity() != 100 {
		t.Errorf("capacity = %d, want 100", disk.Capacity())
	}

	disk.SetCapacity(10)
	if disk.Capacity() != 10 {
		t.Errorf("capacity after SetCapacity = %d, want 10", disk.Capacity())
	}

	// ReserveAll is all-or-nothing: a request that does not fit reserves nothing.
	if err := disk.ReserveAll("atomic", 20); !errors.Is(err, ErrFull) {
		t.Fatalf("ReserveAll = %v, want ErrFull", err)
	}
	if disk.Used() != 0 {
		t.Errorf("used = %d, want 0 after a refused atomic reservation", disk.Used())
	}
}

func TestDiskCopyRespectsCapacity(t *testing.T) {
	t.Parallel()

	disk, err := NewDisk(t.TempDir(), 8)
	if err != nil {
		t.Fatalf("NewDisk: %v", err)
	}

	if err := disk.Copy(disk.Dir()+"/small", bytes.NewReader([]byte("12345678"))); err != nil {
		t.Fatalf("Copy: %v", err)
	}
	if err := disk.Copy(disk.Dir()+"/overflow", bytes.NewReader([]byte("more"))); !errors.Is(err, ErrFull) {
		t.Fatalf("second Copy = %v, want ErrFull", err)
	}
}

func TestDuplicationResultsAndReset(t *testing.T) {
	t.Parallel()

	injector := NewDuplication()
	if _, err := injector.Deliver("id-1", nil, 2, func(string, []byte) (bool, error) { return false, nil }); err != nil {
		t.Fatalf("Deliver: %v", err)
	}
	if len(injector.Results()) != 2 {
		t.Errorf("results = %d, want 2", len(injector.Results()))
	}

	injector.Reset()
	if len(injector.Results()) != 0 {
		t.Error("Reset did not clear the recorded results")
	}
	if injector.Deliveries("id-1") != 0 {
		t.Error("Reset did not clear the delivery counts")
	}
}

func TestNetworkRemainingModes(t *testing.T) {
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

	client := &http.Client{Timeout: 5 * time.Second, Transport: &http.Transport{DisableKeepAlives: true}}

	proxy.StatusNext(1, http.StatusTeapot)
	if got := getStatus(t, client, proxy.URL()); got != http.StatusTeapot {
		t.Errorf("status = %d, want 418", got)
	}

	proxy.DelayNext(1, 10*time.Millisecond)
	if got := getStatus(t, client, proxy.URL()); got != http.StatusOK {
		t.Errorf("status after delay = %d, want 200", got)
	}

	proxy.GarbageNext(1)
	if _, err := (&httpProbe{base: proxy.URL()}).get(context.Background(), "/"); err == nil {
		t.Error("a garbage reply must surface as an error")
	}

	proxy.RefuseNext(2)
	proxy.Heal()
	if got := getStatus(t, client, proxy.URL()); got != http.StatusOK {
		t.Errorf("status after Heal = %d, want 200", got)
	}

	if len(proxy.Events()) == 0 {
		t.Error("the proxy should record the decisions it made")
	}
	if proxy.Requests() == 0 {
		t.Error("the proxy should count the requests it handled")
	}
}

// httpProbe is a local minimal client (the integration package has its own).
type httpProbe struct{ base string }

func (p *httpProbe) get(ctx context.Context, path string) (int, error) {
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, p.base+path, nil)
	if err != nil {
		return 0, err
	}
	client := &http.Client{Timeout: 5 * time.Second, Transport: &http.Transport{DisableKeepAlives: true}}
	resp, err := client.Do(req)
	if err != nil {
		return 0, err
	}
	defer func() {
		_ = resp.Body.Close()
	}()

	return resp.StatusCode, nil
}
