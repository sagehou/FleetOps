package httpapi

import (
	"errors"
	"net/http"
	"net/http/httptest"
	"testing"
	"testing/synctest"
	"time"
)

type claimDeadlineTestWriter struct {
	*httptest.ResponseRecorder
	calls    int
	deadline time.Time
	err      error
}

func (w *claimDeadlineTestWriter) SetWriteDeadline(deadline time.Time) error {
	w.calls++
	w.deadline = deadline
	return w.err
}

type claimDeadlineUnwrapWriter struct {
	http.ResponseWriter
}

func (w claimDeadlineUnwrapWriter) Unwrap() http.ResponseWriter {
	return w.ResponseWriter
}

func TestClaimResponseDeadline(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		for _, wait := range []int64{25, 60} {
			writer := &claimDeadlineTestWriter{ResponseRecorder: httptest.NewRecorder()}
			now := time.Now()
			if err := setClaimWriteDeadline(writer, wait); err != nil {
				t.Fatalf("setClaimWriteDeadline(%d) error = %v, want nil", wait, err)
			}
			want := now.Add((time.Duration(wait) + 30) * time.Second)
			if writer.calls != 1 || !writer.deadline.Equal(want) {
				t.Fatalf("setClaimWriteDeadline(%d) calls = %d deadline = %s, want 1 call at %s",
					wait, writer.calls, writer.deadline, want)
			}
		}

		for _, wait := range []int64{0, -5} {
			writer := &claimDeadlineTestWriter{ResponseRecorder: httptest.NewRecorder()}
			if err := setClaimWriteDeadline(writer, wait); err != nil {
				t.Fatalf("setClaimWriteDeadline(%d) error = %v, want nil", wait, err)
			}
			if writer.calls != 0 {
				t.Fatalf("setClaimWriteDeadline(%d) set %d deadlines, want none", wait, writer.calls)
			}
		}

		underlying := &claimDeadlineTestWriter{ResponseRecorder: httptest.NewRecorder()}
		now := time.Now()
		if err := setClaimWriteDeadline(claimDeadlineUnwrapWriter{ResponseWriter: underlying}, 25); err != nil {
			t.Fatalf("setClaimWriteDeadline through Unwrap error = %v, want nil", err)
		}
		want := now.Add(55 * time.Second)
		if underlying.calls != 1 || !underlying.deadline.Equal(want) {
			t.Fatalf("through Unwrap calls = %d deadline = %s, want 1 call at %s",
				underlying.calls, underlying.deadline, want)
		}

		sentinel := errors.New("deadline rejected")
		failing := &claimDeadlineTestWriter{ResponseRecorder: httptest.NewRecorder(), err: sentinel}
		if err := setClaimWriteDeadline(failing, 25); !errors.Is(err, sentinel) {
			t.Fatalf("setClaimWriteDeadline error = %v, want %v", err, sentinel)
		}
		if failing.calls != 1 {
			t.Fatalf("failing writer calls = %d, want 1", failing.calls)
		}

		if err := setClaimWriteDeadline(httptest.NewRecorder(), 25); !errors.Is(err, http.ErrNotSupported) {
			t.Fatalf("unsupported recorder error = %v, want %v", err, http.ErrNotSupported)
		}
		if err := setClaimWriteDeadline(claimDeadlineUnwrapWriter{ResponseWriter: httptest.NewRecorder()}, 25); !errors.Is(err, http.ErrNotSupported) {
			t.Fatalf("unsupported recorder through Unwrap error = %v, want %v", err, http.ErrNotSupported)
		}
	})
}
