package registry

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"errors"
	"fmt"
	"io"
	"log"
	"log/slog"
	"net"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/google/go-containerregistry/pkg/authn"
	"github.com/google/go-containerregistry/pkg/logs"
)

const secret = "recognizable-FAKE-registry-secret-42"
const digestValue = "sha256:aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa"
const manifestBody = `{"schemaVersion":2,"mediaType":"application/vnd.oci.image.manifest.v1+json","config":{"mediaType":"application/vnd.oci.image.config.v1+json","digest":"` + digestValue + `","size":2},"layers":[]}`

type fakeKeychain struct {
	auth authn.Authenticator
	err  error
}

func (k fakeKeychain) Resolve(authn.Resource) (authn.Authenticator, error) {
	if k.auth == nil {
		return authn.FromConfig(authn.AuthConfig{Username: "tester", Password: secret}), k.err
	}
	return k.auth, k.err
}

func fake(t *testing.T, handler http.HandlerFunc, options Options) (*Client, string) {
	t.Helper()
	captureLogs(t)
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path == "/v2/" {
			w.WriteHeader(http.StatusOK)
			return
		}
		handler(w, r)
	}))
	t.Cleanup(server.Close)
	if options.Keychain == nil {
		options.Keychain = fakeKeychain{}
	}
	return New(options), strings.TrimPrefix(server.URL, "http://") + "/app"
}

func tags(w http.ResponseWriter) { _, _ = io.WriteString(w, `{"tags":["1","2"]}`) }

func TestPagination(t *testing.T) {
	var pages atomic.Int32
	client, repo := fake(t, func(w http.ResponseWriter, r *http.Request) {
		pages.Add(1)
		if r.URL.Query().Get("last") == "" {
			w.Header().Add("Link", `</v2/app/tags/list?last=1>; rel="next"`)
			_, _ = io.WriteString(w, `{"tags":["1"]}`)
			return
		}
		_, _ = io.WriteString(w, `{"tags":["2"]}`)
	}, Options{})
	got, err := client.ListTags(t.Context(), repo)
	if err != nil || strings.Join(got, ",") != "1,2" || pages.Load() != 2 {
		t.Fatalf("tags=%v error=%v pages=%d", got, err, pages.Load())
	}
}

func TestPageLimit(t *testing.T) {
	var pages atomic.Int32
	client, repo := fake(t, func(w http.ResponseWriter, _ *http.Request) {
		pages.Add(1)
		w.Header().Set("Link", `</v2/app/tags/list?last=again>; rel="next"`)
		tags(w)
	}, Options{MaxPages: 3})
	got, err := client.ListTags(t.Context(), repo)
	if !errors.Is(err, ErrPageLimit) || pages.Load() != 3 || len(got) != 0 {
		t.Fatalf("tags=%v error=%v pages=%d", got, err, pages.Load())
	}
}

func TestDigest(t *testing.T) {
	for _, fallback := range []int{0, http.StatusMethodNotAllowed, http.StatusNotImplemented} {
		t.Run(fmt.Sprint(fallback), func(t *testing.T) {
			var heads, gets atomic.Int32
			want := digestValue
			if fallback != 0 {
				want = manifestDigest
			}
			client, repo := fake(t, func(w http.ResponseWriter, r *http.Request) {
				if r.URL.Path != "/v2/app/manifests/one" || !strings.Contains(r.Header.Get("Accept"), "application/vnd.oci.image.manifest.v1+json") {
					t.Errorf("unexpected manifest request")
				}
				if r.Method == http.MethodHead {
					heads.Add(1)
					if fallback != 0 {
						w.WriteHeader(fallback)
						return
					}
				} else {
					gets.Add(1)
				}
				w.Header().Set("Docker-Content-Digest", want)
				if r.Method == http.MethodGet {
					w.Header().Set("Content-Type", "application/vnd.oci.image.manifest.v1+json")
					_, _ = io.WriteString(w, manifestBody)
				}
			}, Options{})
			got, err := client.Digest(t.Context(), repo+":one")
			wantGets := int32(0)
			if fallback != 0 {
				wantGets = 1
			}
			if err != nil || got != want || heads.Load() != 1 || gets.Load() != wantGets {
				t.Fatalf("digest=%s error=%v HEAD=%d GET=%d", got, err, heads.Load(), gets.Load())
			}
		})
	}
}

var manifestDigest = func() string {
	hash := sha256.Sum256([]byte(manifestBody))
	return "sha256:" + hex.EncodeToString(hash[:])
}()

func TestDigestMismatch(t *testing.T) {
	other := "sha256:" + strings.Repeat("b", 64)
	for _, tc := range []struct {
		name, identifier, header string
		body                     bool
		want                     string
	}{
		{name: "pinned and confirmed", identifier: "@" + digestValue, header: digestValue, want: digestValue},
		{name: "pinned and contradicted", identifier: "@" + digestValue, header: other},
		{name: "pinned and body differs", identifier: "@" + digestValue, body: true},
		{name: "pinned and body matches", identifier: "@" + manifestDigest, body: true, want: manifestDigest},
		{name: "header contradicts body", identifier: ":one", header: other, body: true},
		{name: "header in another algorithm", identifier: ":one", header: "sha512:" + strings.Repeat("c", 128), body: true, want: "sha512:" + strings.Repeat("c", 128)},
	} {
		t.Run(tc.name, func(t *testing.T) {
			client, repo := fake(t, func(w http.ResponseWriter, r *http.Request) {
				if tc.body && r.Method == http.MethodHead {
					w.WriteHeader(http.StatusMethodNotAllowed)
					return
				}
				if tc.header != "" {
					w.Header().Set("Docker-Content-Digest", tc.header)
				}
				if tc.body {
					w.Header().Set("Content-Type", "application/vnd.oci.image.manifest.v1+json")
					_, _ = io.WriteString(w, manifestBody)
				}
			}, Options{})
			got, err := client.Digest(t.Context(), repo+tc.identifier)
			if tc.want == "" && !errors.Is(err, ErrInvalid) || tc.want != "" && (err != nil || got != tc.want) {
				t.Fatalf("digest=%q error=%v", got, err)
			}
		})
	}
}

func TestManifestHashFallback(t *testing.T) {
	body := manifestBody
	client, repo := fake(t, func(w http.ResponseWriter, r *http.Request) {
		if r.Method == http.MethodHead {
			w.WriteHeader(http.StatusMethodNotAllowed)
			return
		}
		w.Header().Set("Content-Type", "application/vnd.oci.image.manifest.v1+json")
		_, _ = io.WriteString(w, body)
	}, Options{})
	hash := sha256.Sum256([]byte(body))
	got, err := client.Digest(t.Context(), repo+":one")
	if err != nil || got != "sha256:"+hex.EncodeToString(hash[:]) {
		t.Fatalf("digest=%s error=%v", got, err)
	}
}

func TestStatusErrors(t *testing.T) {
	for _, tc := range []struct {
		status int
		kind   error
	}{
		{401, ErrUnauthorized}, {403, ErrUnauthorized}, {404, ErrNotFound}, {429, ErrRateLimited}, {408, ErrTimeout}, {500, ErrNetwork},
	} {
		t.Run(fmt.Sprint(tc.status), func(t *testing.T) {
			for _, operation := range []string{"tags", "digest"} {
				t.Run(operation, func(t *testing.T) {
					var calls atomic.Int32
					client, repo := fake(t, func(w http.ResponseWriter, _ *http.Request) {
						calls.Add(1)
						w.Header().Set("Retry-After", "7")
						w.WriteHeader(tc.status)
						_, _ = io.WriteString(w, secret)
					}, Options{})
					var err error
					if operation == "tags" {
						_, err = client.ListTags(t.Context(), repo)
					} else {
						_, err = client.Digest(t.Context(), repo+":one")
					}
					var typed *Error
					if !errors.Is(err, tc.kind) || !errors.As(err, &typed) || typed.StatusCode != tc.status || calls.Load() != 1 {
						t.Fatalf("error=%v typed=%+v calls=%d", err, typed, calls.Load())
					}
					if tc.status == 429 && typed.RetryAfter != 7*time.Second {
						t.Fatalf("Retry-After=%v", typed.RetryAfter)
					}
				})
			}
		})
	}
}

func TestTimeout(t *testing.T) {
	for _, body := range []bool{false, true} {
		t.Run(fmt.Sprint(body), func(t *testing.T) {
			client, repo := fake(t, func(w http.ResponseWriter, r *http.Request) {
				if body {
					w.WriteHeader(http.StatusOK)
					w.(http.Flusher).Flush()
				}
				<-r.Context().Done()
			}, Options{Timeout: 40 * time.Millisecond})
			_, err := client.ListTags(t.Context(), repo)
			if !errors.Is(err, ErrTimeout) {
				t.Fatalf("error=%v", err)
			}
		})
	}
}

func TestDroppedConnection(t *testing.T) {
	client, repo := fake(t, func(w http.ResponseWriter, _ *http.Request) {
		conn, _, err := w.(http.Hijacker).Hijack()
		if err != nil {
			t.Error(err)
			return
		}
		_ = conn.Close()
	}, Options{})
	_, err := client.ListTags(t.Context(), repo)
	if !errors.Is(err, ErrNetwork) {
		t.Fatalf("error=%v", err)
	}
}

func TestAuthentication(t *testing.T) {
	captureLogs(t)
	for _, bearer := range []bool{false, true} {
		t.Run(fmt.Sprint(bearer), func(t *testing.T) {
			var base string
			var tokenCalls atomic.Int32
			server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				if r.URL.Path == "/v2/" {
					challenge := `Basic realm="test"`
					if bearer {
						challenge = `Bearer realm="` + base + `/token",service="registry"`
					}
					w.Header().Set("WWW-Authenticate", challenge)
					w.WriteHeader(401)
					return
				}
				if r.URL.Path == "/token" {
					tokenCalls.Add(1)
					user, pass, ok := r.BasicAuth()
					if !ok || user != "tester" || pass != secret || r.URL.Query().Get("scope") != "repository:app:pull" {
						w.WriteHeader(401)
						return
					}
					_, _ = io.WriteString(w, `{"access_token":"`+secret+`"}`)
					return
				}
				if bearer {
					if r.Header.Get("Authorization") != "Bearer "+secret {
						w.WriteHeader(401)
						return
					}
				} else {
					user, pass, ok := r.BasicAuth()
					if !ok || user != "tester" || pass != secret {
						w.WriteHeader(401)
						return
					}
				}
				if r.Method == http.MethodHead {
					w.Header().Set("Docker-Content-Digest", digestValue)
				} else {
					tags(w)
				}
			}))
			defer server.Close()
			base = server.URL
			client := New(Options{Keychain: fakeKeychain{}})
			repo := strings.TrimPrefix(base, "http://") + "/app"
			got, err := client.ListTags(t.Context(), repo)
			if err != nil || len(got) != 2 {
				t.Fatalf("tags=%v error=%v", got, err)
			}
			digest, err := client.Digest(t.Context(), repo+":one")
			if err != nil || digest != digestValue {
				t.Fatalf("digest=%s error=%v", digest, err)
			}
			if bearer && tokenCalls.Load() != 2 {
				t.Fatalf("token calls=%d", tokenCalls.Load())
			}
		})
	}
}

func TestCache(t *testing.T) {
	for _, operation := range []string{"tags", "digest"} {
		t.Run(operation, func(t *testing.T) {
			var calls atomic.Int32
			entered, release := make(chan struct{}), make(chan struct{})
			client, repo := fake(t, func(w http.ResponseWriter, r *http.Request) {
				if calls.Add(1) == 1 {
					close(entered)
				}
				<-release
				if r.Method == http.MethodHead {
					w.Header().Set("Docker-Content-Digest", digestValue)
				} else {
					tags(w)
				}
			}, Options{})
			var wg sync.WaitGroup
			for range 20 {
				wg.Go(func() {
					if operation == "tags" {
						got, err := client.ListTags(t.Context(), repo)
						if err != nil || len(got) != 2 {
							t.Errorf("tags=%v error=%v", got, err)
						}
						if len(got) > 0 {
							got[0] = "mutated"
						}
					} else {
						got, err := client.Digest(t.Context(), repo+":one")
						if err != nil || got != digestValue {
							t.Errorf("digest=%s error=%v", got, err)
						}
					}
				})
			}
			<-entered
			close(release)
			wg.Wait()
			if operation == "tags" {
				got, err := client.ListTags(t.Context(), repo)
				if err != nil || strings.Join(got, ",") != "1,2" {
					t.Fatalf("cache tags=%v error=%v", got, err)
				}
			} else {
				_, _ = client.Digest(t.Context(), repo+":one")
			}
			if calls.Load() != 1 {
				t.Fatalf("calls=%d", calls.Load())
			}
		})
	}
}

func TestConcurrency(t *testing.T) {
	captureLogs(t)
	var active, peak atomic.Int32
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		current := active.Add(1)
		defer active.Add(-1)
		for old := peak.Load(); current > old; old = peak.Load() {
			if peak.CompareAndSwap(old, current) {
				break
			}
		}
		time.Sleep(20 * time.Millisecond)
		if r.URL.Path == "/v2/" {
			return
		}
		tags(w)
	}))
	defer server.Close()
	client := New(Options{Keychain: fakeKeychain{}, Concurrency: 2})
	repo := strings.TrimPrefix(server.URL, "http://") + "/app"
	var wg sync.WaitGroup
	for i := range 10 {
		wg.Go(func() {
			if _, err := client.ListTags(t.Context(), fmt.Sprintf("%s%d", repo, i)); err != nil {
				t.Error(err)
			}
		})
	}
	wg.Wait()
	if peak.Load() != 2 {
		t.Fatalf("peak=%d", peak.Load())
	}
}

func TestCancellation(t *testing.T) {
	entered := make(chan struct{})
	client, repo := fake(t, func(_ http.ResponseWriter, r *http.Request) {
		close(entered)
		<-r.Context().Done()
	}, Options{})
	ctx, cancel := context.WithCancel(t.Context())
	done := make(chan error, 1)
	go func() { _, err := client.ListTags(ctx, repo); done <- err }()
	<-entered
	cancel()
	select {
	case err := <-done:
		if !errors.Is(err, context.Canceled) {
			t.Fatalf("error=%v", err)
		}
	case <-time.After(time.Second):
		t.Fatal("cancellation was not prompt")
	}
}

func TestTokenRedirect(t *testing.T) {
	captureLogs(t)
	var otherCalls atomic.Int32
	other := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		otherCalls.Add(1)
		t.Errorf("redirect reached another host, credential present=%t", r.Header.Get("Authorization") != "")
		w.WriteHeader(500)
	}))
	defer other.Close()
	redirect := mustURL(t, other.URL)
	redirect.Host = net.JoinHostPort("localhost", redirect.Port())
	var base string
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path == "/v2/" {
			w.Header().Set("WWW-Authenticate", `Bearer realm="`+base+`/token"`)
			w.WriteHeader(401)
			return
		}
		http.Redirect(w, r, redirect.String()+"/token", http.StatusTemporaryRedirect)
	}))
	defer server.Close()
	base = server.URL
	_, err := New(Options{Keychain: fakeKeychain{}}).ListTags(t.Context(), strings.TrimPrefix(base, "http://")+"/app")
	var typed *Error
	if !errors.Is(err, ErrNetwork) || !errors.As(err, &typed) || typed.StatusCode != http.StatusTemporaryRedirect || otherCalls.Load() != 0 {
		t.Fatalf("error=%v other calls=%d", err, otherCalls.Load())
	}
}

func TestSecurityPaths(t *testing.T) {
	captureLogs(t)
	for _, tc := range []string{"success", "401", "404", "429", "timeout", "drop", "bad-json", "bad-digest", "helper", "invalid-userinfo"} {
		t.Run(tc, func(t *testing.T) {
			options := Options{Timeout: 30 * time.Millisecond}
			if tc == "helper" {
				options.Keychain = fakeKeychain{err: errors.New("Authorization: Basic " + secret)}
			}
			client, repo := fake(t, func(w http.ResponseWriter, r *http.Request) {
				switch tc {
				case "401":
					w.WriteHeader(401)
				case "404":
					w.WriteHeader(404)
				case "429":
					w.Header().Set("Retry-After", "2")
					w.WriteHeader(429)
				case "timeout":
					<-r.Context().Done()
					return
				case "drop":
					conn, _, err := w.(http.Hijacker).Hijack()
					if err == nil {
						_ = conn.Close()
					}
					return
				case "bad-json":
					_, _ = io.WriteString(w, secret)
					return
				case "bad-digest":
					w.Header().Set("Docker-Content-Digest", secret)
					return
				default:
					if r.Method == http.MethodHead {
						w.Header().Set("Docker-Content-Digest", digestValue)
					} else {
						tags(w)
					}
					return
				}
				_, _ = io.WriteString(w, "Authorization: Basic "+secret)
			}, options)
			if tc == "invalid-userinfo" {
				repo = "http://tester:" + secret + "@" + repo
			}
			_, tagErr := client.ListTags(t.Context(), repo)
			_, digestErr := client.Digest(t.Context(), repo+":one")
			if tc == "success" {
				if tagErr != nil || digestErr != nil {
					t.Fatalf("success failed: tags=%v digest=%v", tagErr, digestErr)
				}
			} else if tagErr == nil || digestErr == nil {
				t.Fatal("failure unexpectedly succeeded")
			}
			for _, err := range []error{tagErr, digestErr} {
				if err != nil {
					for _, text := range []string{err.Error(), fmt.Sprintf("%+v", err), fmt.Sprintf("%#v", err)} {
						if strings.Contains(text, secret) || strings.Contains(text, base64.StdEncoding.EncodeToString([]byte("tester:"+secret))) {
							t.Fatal("error contains credentials")
						}
					}
				}
			}
		})
	}
}

type logBuffer struct {
	mu sync.Mutex
	bytes.Buffer
}

func (b *logBuffer) Write(data []byte) (int, error) {
	b.mu.Lock()
	defer b.mu.Unlock()
	return b.Buffer.Write(data)
}
func (b *logBuffer) text() string { b.mu.Lock(); defer b.mu.Unlock(); return b.String() }

func captureLogs(t *testing.T) {
	t.Helper()
	var output logBuffer
	loggers := []*log.Logger{logs.Debug, logs.Warn, logs.Progress}
	previous := make([]io.Writer, len(loggers))
	for i, logger := range loggers {
		previous[i] = logger.Writer()
		logger.SetOutput(&output)
	}
	previousSlog := slog.Default()
	slog.SetDefault(slog.New(slog.NewTextHandler(&output, &slog.HandlerOptions{Level: slog.LevelDebug})))
	t.Cleanup(func() {
		for i, logger := range loggers {
			logger.SetOutput(previous[i])
		}
		slog.SetDefault(previousSlog)
		text := output.text()
		if strings.Contains(text, secret) || strings.Contains(text, "Basic ") || strings.Contains(text, "Bearer ") || strings.Contains(text, base64.StdEncoding.EncodeToString([]byte("tester:"+secret))) {
			t.Error("logs contain credentials")
		}
	})
}

func TestSharedCancellation(t *testing.T) {
	entered, release := make(chan struct{}), make(chan struct{})
	client, repo := fake(t, func(w http.ResponseWriter, r *http.Request) {
		close(entered)
		select {
		case <-release:
			tags(w)
		case <-r.Context().Done():
		}
	}, Options{})
	ctx, cancel := context.WithCancel(t.Context())
	first, second := make(chan error, 1), make(chan error, 1)
	go func() { _, err := client.ListTags(ctx, repo); first <- err }()
	<-entered
	go func() { _, err := client.ListTags(t.Context(), repo); second <- err }()
	deadline := time.Now().Add(time.Second)
	for {
		client.mu.Lock()
		waiters := client.cache["tags:"+repo].waiters
		client.mu.Unlock()
		if waiters == 2 {
			break
		}
		if time.Now().After(deadline) {
			t.Fatal("second caller did not join request")
		}
		time.Sleep(time.Millisecond)
	}
	cancel()
	if err := <-first; !errors.Is(err, context.Canceled) {
		t.Fatalf("first=%v", err)
	}
	close(release)
	if err := <-second; err != nil {
		t.Fatalf("second=%v", err)
	}
}

func TestFailureCache(t *testing.T) {
	for _, operation := range []string{"tags", "digest"} {
		t.Run(operation, func(t *testing.T) {
			var calls atomic.Int32
			client, repo := fake(t, func(w http.ResponseWriter, _ *http.Request) { calls.Add(1); w.WriteHeader(http.StatusUnauthorized) }, Options{})
			for range 2 {
				var err error
				if operation == "tags" {
					_, err = client.ListTags(t.Context(), repo)
				} else {
					_, err = client.Digest(t.Context(), repo+":one")
				}
				if !errors.Is(err, ErrUnauthorized) {
					t.Fatalf("error=%v", err)
				}
			}
			if calls.Load() != 1 {
				t.Fatalf("requests=%d", calls.Load())
			}
		})
	}
}

func TestCanceledCacheRetry(t *testing.T) {
	entered := make(chan struct{})
	var calls atomic.Int32
	client, repo := fake(t, func(w http.ResponseWriter, r *http.Request) {
		if calls.Add(1) == 1 {
			close(entered)
			<-r.Context().Done()
			return
		}
		tags(w)
	}, Options{})
	ctx, cancel := context.WithCancel(t.Context())
	done := make(chan error, 1)
	go func() { _, err := client.ListTags(ctx, repo); done <- err }()
	<-entered
	cancel()
	if err := <-done; !errors.Is(err, context.Canceled) {
		t.Fatalf("canceled error=%v", err)
	}
	got, err := client.ListTags(t.Context(), repo)
	if err != nil || len(got) != 2 || calls.Load() != 2 {
		t.Fatalf("retry tags=%v error=%v requests=%d", got, err, calls.Load())
	}
}

func TestSchemePolicy(t *testing.T) {
	for _, tc := range []struct {
		host              string
		insecure, allowed bool
	}{
		{"localhost", false, true}, {"127.0.0.2", false, true}, {"::1", false, true}, {"10.0.0.1", false, false}, {"10.0.0.1", true, true}, {"service.localhost", false, false},
	} {
		t.Run(fmt.Sprintf("%s/%t", tc.host, tc.insecure), func(t *testing.T) {
			captureLogs(t)
			server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) { tags(w) }))
			defer server.Close()
			target := mustURL(t, server.URL)
			dialer := net.Dialer{}
			rt := &http.Transport{DialContext: func(ctx context.Context, _, _ string) (net.Conn, error) {
				return dialer.DialContext(ctx, "tcp", target.Host)
			}}
			defer rt.CloseIdleConnections()
			client := New(Options{Keychain: fakeKeychain{}, Insecure: tc.insecure, Transport: rt})
			u := target
			u.Host = net.JoinHostPort(tc.host, target.Port())
			g := &guard{client: client, registry: u}
			req, _ := http.NewRequestWithContext(t.Context(), http.MethodGet, u.String(), nil)
			resp, err := g.RoundTrip(req)
			if resp != nil {
				_ = resp.Body.Close()
			}
			if (err == nil) != tc.allowed {
				t.Fatalf("allowed=%t error=%v", tc.allowed, err)
			}
		})
	}
}

func TestAuthFailures(t *testing.T) {
	for _, tc := range []string{"401", "429", "timeout", "bad-json", "no-token", "userinfo"} {
		t.Run(tc, func(t *testing.T) {
			captureLogs(t)
			var base string
			var tokenCalls atomic.Int32
			server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				if r.URL.Path == "/v2/" {
					realm := base + "/token"
					if tc == "userinfo" {
						realm = strings.Replace(base, "http://", "http://user:"+secret+"@", 1) + "/token"
					}
					w.Header().Set("WWW-Authenticate", `Bearer realm="`+realm+`"`)
					w.WriteHeader(401)
					return
				}
				tokenCalls.Add(1)
				switch tc {
				case "401":
					w.WriteHeader(401)
				case "429":
					w.Header().Set("Retry-After", "7")
					w.WriteHeader(429)
				case "timeout":
					<-r.Context().Done()
					return
				case "bad-json":
					_, _ = io.WriteString(w, secret)
					return
				case "no-token":
					_, _ = io.WriteString(w, `{"detail":"`+secret+`"}`)
					return
				}
				_, _ = io.WriteString(w, "Authorization: Basic "+secret)
			}))
			defer server.Close()
			base = server.URL
			_, err := New(Options{Keychain: fakeKeychain{}, Timeout: 40 * time.Millisecond}).ListTags(t.Context(), strings.TrimPrefix(base, "http://")+"/app")
			if err == nil || strings.Contains(err.Error(), secret) {
				t.Fatalf("unsafe or missing error")
			}
			kind := map[string]error{"401": ErrUnauthorized, "429": ErrRateLimited, "timeout": ErrTimeout, "userinfo": ErrInvalid}[tc]
			if kind != nil && !errors.Is(err, kind) {
				t.Fatalf("error=%v", err)
			}
			if tc == "429" {
				var typed *Error
				if !errors.As(err, &typed) || typed.RetryAfter != 7*time.Second || tokenCalls.Load() != 1 {
					t.Fatalf("rate limit was lost or retried: %v calls=%d", err, tokenCalls.Load())
				}
			}
			if tc == "userinfo" && tokenCalls.Load() != 0 {
				t.Fatal("userinfo reached token endpoint")
			}
		})
	}
}

func TestMalformedResponses(t *testing.T) {
	for _, tc := range []string{"missing-tags", "trailing-json", "large-body", "bad-link", "different-path", "comma-link"} {
		t.Run(tc, func(t *testing.T) {
			client, repo := fake(t, func(w http.ResponseWriter, r *http.Request) {
				switch tc {
				case "missing-tags":
					_, _ = io.WriteString(w, `{"error":"missing"}`)
				case "trailing-json":
					_, _ = io.WriteString(w, `{"tags":[]} invalid`)
				case "large-body":
					_, _ = io.WriteString(w, `{"tags":["`+strings.Repeat("a", 8<<20)+`"]}`)
				case "bad-link":
					w.Header().Set("Link", `broken; rel="next"`)
					tags(w)
				case "different-path":
					w.Header().Set("Link", `</v2/other/tags/list>; rel="next"`)
					tags(w)
				case "comma-link":
					if r.URL.RawQuery == "n=1000" {
						w.Header().Set("Link", `</v2/app/tags/list?last=a,b>; rel="next", </ignored>; rel="prev"`)
					}
					tags(w)
				}
			}, Options{})
			got, err := client.ListTags(t.Context(), repo)
			if tc == "comma-link" {
				if err != nil || len(got) != 4 {
					t.Fatalf("tags=%v error=%v", got, err)
				}
			} else if !errors.Is(err, ErrInvalid) {
				t.Fatalf("error=%v", err)
			}
		})
	}
}

func TestRetryAfter(t *testing.T) {
	future := time.Now().Add(time.Minute).UTC().Truncate(time.Second)
	got := retryAfter(future.Format(http.TimeFormat))
	if got < 58*time.Second || got > time.Minute {
		t.Fatalf("duration=%v", got)
	}
	for _, value := range []string{"-2", "garbage", "99999999999999999", time.Now().Add(-time.Hour).Format(http.TimeFormat)} {
		if retryAfter(value) != 0 {
			t.Fatalf("accepted %q", value)
		}
	}
}

func TestRequestBoundaries(t *testing.T) {
	for _, tc := range []string{"pagination", "registry-redirect", "userinfo", "foreign-request"} {
		t.Run(tc, func(t *testing.T) {
			var otherCalls atomic.Int32
			other := httptest.NewServer(http.HandlerFunc(func(http.ResponseWriter, *http.Request) { otherCalls.Add(1) }))
			defer other.Close()
			client, repo := fake(t, func(w http.ResponseWriter, r *http.Request) {
				if tc == "registry-redirect" {
					http.Redirect(w, r, other.URL+"/tags", http.StatusFound)
					return
				}
				w.Header().Set("Link", "<"+other.URL+`/v2/app/tags/list>; rel="next"`)
				tags(w)
			}, Options{})
			var err error
			switch tc {
			case "userinfo":
				_, err = client.Digest(t.Context(), "https://user:"+secret+"@"+repo)
			case "foreign-request":
				g := &guard{client: client, registry: mustURL(t, "https://registry.example")}
				target := other.URL
				req, _ := http.NewRequestWithContext(t.Context(), http.MethodGet, target, nil)
				_, err = g.RoundTrip(req)
			default:
				_, err = client.ListTags(t.Context(), repo)
			}
			if err == nil || otherCalls.Load() != 0 {
				t.Fatalf("error=%v foreign calls=%d", err, otherCalls.Load())
			}
			if tc == "registry-redirect" && !errors.Is(err, ErrNetwork) {
				t.Fatalf("redirect error=%v", err)
			}
		})
	}
}

func mustURL(t *testing.T, value string) url.URL {
	t.Helper()
	u, err := url.Parse(value)
	if err != nil {
		t.Fatal(err)
	}
	return *u
}
