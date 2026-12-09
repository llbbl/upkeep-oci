package registry

import (
	"context"
	"errors"
	"io"
	"net/http"
	"net/url"
	"sync"
)

const maxDiscoveryBody = 64 << 10

type guard struct {
	client   *Client
	registry url.URL
	realm    *url.URL
}

// A local registry is probed over both schemes, and the probe of the wrong scheme usually fails first.
// Keep the most informative outcome: a rate limit, then another status, then a timeout, and a 400 last
// because a TLS listener answers a plaintext request with one.
type discovery struct {
	inner   http.RoundTripper
	mu      sync.Mutex
	failure error
}

func (d *discovery) RoundTrip(req *http.Request) (*http.Response, error) {
	d.mu.Lock()
	stopped := d.failure
	d.mu.Unlock()
	if errors.Is(stopped, ErrRateLimited) {
		return nil, stopped
	}
	resp, err := d.inner.RoundTrip(req)
	if resp != nil {
		// The library drains a discovery response to its end, so cap what a registry can make it read.
		resp.Body = struct {
			io.Reader
			io.Closer
		}{io.LimitReader(resp.Body, maxDiscoveryBody), resp.Body}
	}
	var failure error
	var typed *Error
	if resp != nil && resp.StatusCode >= 400 && resp.StatusCode != http.StatusUnauthorized {
		failure = statusError(resp.StatusCode, resp.Header.Get("Retry-After"))
	} else if errors.As(err, &typed) && (typed.StatusCode != 0 || typed.Kind == ErrTimeout) {
		failure = typed
	}
	if failure != nil {
		d.mu.Lock()
		if rank(failure) > rank(d.failure) {
			d.failure = failure
		}
		d.mu.Unlock()
	}
	return resp, err
}

func rank(err error) int {
	var typed *Error
	switch {
	case !errors.As(err, &typed):
		return 0
	case typed.Kind == ErrRateLimited:
		return 4
	case typed.StatusCode == http.StatusBadRequest:
		return 1
	case typed.StatusCode != 0:
		return 3
	default:
		return 2
	}
}

func (d *discovery) result(err error) error {
	d.mu.Lock()
	defer d.mu.Unlock()
	if d.failure != nil {
		return d.failure
	}
	return safeError(err)
}

func (g *guard) secure(u *url.URL) bool {
	return u.Scheme == "https" || (u.Scheme == "http" && (g.client.options.Insecure || loopback(u.Hostname())))
}

func (g *guard) RoundTrip(req *http.Request) (*http.Response, error) {
	u := req.URL
	registry := u.Host == g.registry.Host
	token := g.realm != nil && u.Scheme == g.realm.Scheme && u.Host == g.realm.Host && u.Path == g.realm.Path
	if u.User != nil || !g.secure(u) || (!registry && !token) {
		return nil, ErrInvalid
	}
	ctx, cancel := context.WithTimeout(req.Context(), g.client.options.Timeout)
	select {
	case g.client.slots <- struct{}{}:
	case <-ctx.Done():
		cancel()
		return nil, safeError(ctx.Err())
	}
	release := func() { <-g.client.slots; cancel() }
	resp, err := g.client.options.Transport.RoundTrip(req.Clone(ctx))
	if err != nil {
		release()
		return nil, safeError(err)
	}
	// Stop redirects below every http.Client, including the library's token client.
	if resp.StatusCode >= 300 && resp.StatusCode < 400 {
		_ = resp.Body.Close()
		release()
		return nil, &Error{Kind: ErrNetwork, StatusCode: resp.StatusCode}
	}
	if resp.StatusCode == http.StatusTooManyRequests {
		_ = resp.Body.Close()
		release()
		return nil, statusError(resp.StatusCode, resp.Header.Get("Retry-After"))
	}
	resp.Body = &responseBody{ReadCloser: resp.Body, release: release}
	return resp, nil
}

type responseBody struct {
	io.ReadCloser
	release func()
	once    sync.Once
}

func (b *responseBody) Close() error {
	err := b.ReadCloser.Close()
	b.once.Do(b.release)
	return safeError(err)
}
