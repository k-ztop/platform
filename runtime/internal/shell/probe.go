package shell

import (
	"context"
	"crypto/tls"
	"net"
	"net/http"
	"time"
)

// Probe asks a running service on listen for GET /healthz (204) over HTTP, then HTTPS. It
// returns the process exit code for -healthcheck.
func Probe(listen string) int {
	c := &http.Client{Timeout: 2 * time.Second, Transport: &http.Transport{
		TLSClientConfig: &tls.Config{InsecureSkipVerify: true}}} //nolint:gosec // local liveness probe of our own process only
	for _, scheme := range []string{"http", "https"} {
		ctx, cancel := context.WithTimeout(context.Background(), 2*time.Second)
		req, err := http.NewRequestWithContext(ctx, http.MethodGet, scheme+"://"+listen+"/healthz", nil)
		if err == nil {
			if res, err := c.Do(req); err == nil {
				_ = res.Body.Close()
				if res.StatusCode == http.StatusNoContent {
					cancel()
					return 0
				}
			}
		}
		cancel()
	}
	return 1
}

// Listen opens a TCP listener (net.ListenConfig, so the call carries a context).
func Listen(ctx context.Context, addr string) (net.Listener, error) {
	var lc net.ListenConfig
	return lc.Listen(ctx, "tcp", addr)
}
