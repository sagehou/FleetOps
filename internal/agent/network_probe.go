package agent

import (
	"context"
	"net"
	"net/url"
	"strings"
	"time"
)

// controlPlaneNetworkProbe builds a read-only TCP reachability check for the post-upgrade health
// report.
//
// It proves the Agent can still open a connection to the configured Control Plane origin; it does
// not authenticate, fetch a URL or change the task's outcome. A probe failure is health evidence
// ("the network path may be down"), not proof that an upgrade failed. Plain HTTP on loopback is
// the integration harness case; the port rule mirrors the transport's own scheme handling.
func controlPlaneNetworkProbe(serverURL string, timeout time.Duration) func(context.Context) error {
	origin := strings.TrimSpace(serverURL)
	if origin == "" {
		return nil
	}
	parsed, err := url.Parse(origin)
	if err != nil || parsed.Host == "" {
		return nil
	}
	port := parsed.Port()
	if port == "" {
		switch strings.ToLower(parsed.Scheme) {
		case "http":
			port = "80"
		default:
			port = "443"
		}
	}
	address := net.JoinHostPort(parsed.Hostname(), port)
	return func(ctx context.Context) error {
		probeCtx, cancel := context.WithTimeout(ctx, timeout)
		defer cancel()
		dialer := net.Dialer{Timeout: timeout}
		connection, err := dialer.DialContext(probeCtx, "tcp", address)
		if err != nil {
			return err
		}
		return connection.Close()
	}
}
