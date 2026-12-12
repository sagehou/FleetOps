package process

import (
	"bufio"
	"context"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"os"
	"strings"
	"time"
)

// WaitForLogLine returns a readiness probe that succeeds once path contains
// every wanted marker.
//
// Reading the child's own output is the most honest readiness signal: it proves
// the process reached the point in its startup where it declares itself ready,
// rather than merely proving the process was forked.
func WaitForLogLine(path string, expect ...string) func(ctx context.Context, _ ReadyState) error {
	return func(ctx context.Context, _ ReadyState) error {
		return pollUntil(ctx, 20*time.Millisecond, func() (bool, error) {
			body, err := os.ReadFile(path)
			if err != nil {
				if errors.Is(err, os.ErrNotExist) {
					return false, nil
				}

				return false, err
			}
			text := string(body)
			for _, marker := range expect {
				if !strings.Contains(text, marker) {
					return false, nil
				}
			}

			return true, nil
		})
	}
}

// WaitForHTTP returns a readiness probe that succeeds once url answers with one
// of the accepted status codes.
func WaitForHTTP(url string, accept ...int) func(ctx context.Context, _ ReadyState) error {
	if len(accept) == 0 {
		accept = []int{http.StatusOK}
	}
	accepted := make(map[int]bool, len(accept))
	for _, code := range accept {
		accepted[code] = true
	}

	client := &http.Client{Timeout: 2 * time.Second}

	return func(ctx context.Context, _ ReadyState) error {
		return pollUntil(ctx, 20*time.Millisecond, func() (bool, error) {
			req, err := http.NewRequestWithContext(ctx, http.MethodGet, url, nil)
			if err != nil {
				return false, err
			}
			resp, err := client.Do(req)
			if err != nil {
				return false, nil
			}
			_, _ = io.Copy(io.Discard, io.LimitReader(resp.Body, 4096))
			_ = resp.Body.Close()

			return accepted[resp.StatusCode], nil
		})
	}
}

// WaitForPort returns a readiness probe that succeeds once a TCP connection to
// address is accepted.
func WaitForPort(address string) func(ctx context.Context, _ ReadyState) error {
	return func(ctx context.Context, _ ReadyState) error {
		return pollUntil(ctx, 20*time.Millisecond, func() (bool, error) {
			dialer := &net.Dialer{Timeout: time.Second}
			conn, err := dialer.DialContext(ctx, "tcp", address)
			if err != nil {
				return false, nil
			}
			_ = conn.Close()

			return true, nil
		})
	}
}

func pollUntil(ctx context.Context, interval time.Duration, probe func() (bool, error)) error {
	ticker := time.NewTicker(interval)
	defer ticker.Stop()

	var lastErr error
	for {
		ok, err := probe()
		if err != nil {
			lastErr = err
		}
		if ok {
			return nil
		}

		select {
		case <-ctx.Done():
			if lastErr != nil {
				return fmt.Errorf("%w (last probe error: %v)", ctx.Err(), lastErr)
			}

			return ctx.Err()
		case <-ticker.C:
		}
	}
}

// LogTail returns the last maxLines lines of a file, used in failure messages.
func LogTail(path string, maxLines int) (string, error) {
	file, err := os.Open(path)
	if err != nil {
		return "", err
	}

	defer func() {
		_ = file.Close()
	}()

	lines := make([]string, 0, maxLines)
	scanner := bufio.NewScanner(file)
	scanner.Buffer(make([]byte, 0, 64*1024), 1024*1024)
	for scanner.Scan() {
		lines = append(lines, scanner.Text())
		if len(lines) > maxLines {
			lines = lines[1:]
		}
	}
	if err := scanner.Err(); err != nil {
		return "", err
	}

	return strings.Join(lines, "\n"), nil
}
