// Package origin validates Control Plane origins for enrollment and signed delivery.
package origin

import (
	"errors"
	"net"
	"net/url"
	"strings"
)

// Parse accepts a bare HTTPS origin or a loopback HTTP origin. Callers may
// further restrict HTTP. Never include the untrusted URL in diagnostics.
func Parse(raw string) (*url.URL, error) {
	raw = strings.TrimSpace(raw)
	if raw == "" {
		return nil, errors.New("a Control Plane URL is required")
	}
	parsed, err := url.Parse(raw)
	if err != nil {
		return nil, errors.New("the Control Plane URL is not valid")
	}
	if parsed.Scheme != "https" && parsed.Scheme != "http" {
		return nil, errors.New("the Control Plane URL must use https")
	}
	if parsed.Hostname() == "" || parsed.User != nil || parsed.ForceQuery || parsed.RawQuery != "" || strings.Contains(raw, "#") {
		return nil, errors.New("the Control Plane URL must be a bare origin")
	}
	if path := parsed.EscapedPath(); path != "" && path != "/" {
		return nil, errors.New("the Control Plane URL must not contain a path")
	}
	if parsed.Scheme == "http" {
		host := parsed.Hostname()
		if !isLoopback(host) {
			return nil, errors.New("plain HTTP is only accepted for a loopback address; use https")
		}
	}
	parsed.Path = ""
	return parsed, nil
}

func isLoopback(host string) bool {
	if strings.EqualFold(host, "localhost") {
		return true
	}
	ip := net.ParseIP(host)
	return ip != nil && ip.IsLoopback()
}
