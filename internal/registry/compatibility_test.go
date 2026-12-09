package registry

import (
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/google/go-containerregistry/pkg/authn"
)

func TestHandshakeErrors(t *testing.T) {
	for _, status := range []int{403, 404, 429} {
		for _, tls := range []bool{false, true} {
			t.Run(fmt.Sprintf("%d/TLS=%t", status, tls), func(t *testing.T) {
				captureLogs(t)
				var calls atomic.Int32
				handler := http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
					calls.Add(1)
					w.Header().Set("Retry-After", "9")
					w.WriteHeader(status)
					_, _ = io.WriteString(w, secret)
				})
				var server *httptest.Server
				if tls {
					server = httptest.NewTLSServer(handler)
				} else {
					server = httptest.NewServer(handler)
				}
				defer server.Close()
				client := New(Options{Keychain: fakeKeychain{}, Transport: server.Client().Transport})
				_, err := client.ListTags(t.Context(), strings.TrimPrefix(strings.TrimPrefix(server.URL, "http://"), "https://")+"/app")
				kind := map[int]error{403: ErrUnauthorized, 404: ErrNotFound, 429: ErrRateLimited}[status]
				var typed *Error
				if !errors.Is(err, kind) || !errors.As(err, &typed) || typed.StatusCode != status {
					t.Fatalf("status=%d error=%v", status, err)
				}
				if status == 429 && (typed.RetryAfter != 9e9 || calls.Load() != 1) {
					t.Fatalf("retry interval=%v calls=%d", typed.RetryAfter, calls.Load())
				}
				if strings.Contains(err.Error(), secret) {
					t.Fatal("error contains secret")
				}
			})
		}
	}
}

func TestPreissuedRegistryToken(t *testing.T) {
	captureLogs(t)
	var base string
	var exchanges atomic.Int32
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path == "/v2/" {
			w.Header().Set("WWW-Authenticate", `Bearer realm="`+base+`/token"`)
			w.WriteHeader(401)
			return
		}
		if r.URL.Path == "/token" {
			exchanges.Add(1)
			w.WriteHeader(401)
			return
		}
		if r.Header.Get("Authorization") != "Bearer "+secret {
			w.WriteHeader(401)
			return
		}
		if r.Method == http.MethodHead {
			w.Header().Set("Docker-Content-Digest", digestValue)
		} else {
			tags(w)
		}
	}))
	defer server.Close()
	base = server.URL
	client := New(Options{Keychain: fakeKeychain{auth: authn.FromConfig(authn.AuthConfig{RegistryToken: secret})}})
	repo := strings.TrimPrefix(base, "http://") + "/app"
	got, err := client.ListTags(t.Context(), repo)
	if err != nil || len(got) != 2 {
		t.Fatalf("tags=%v error=%v", got, err)
	}
	digest, err := client.Digest(t.Context(), repo+":one")
	if err != nil || digest != digestValue {
		t.Fatalf("digest=%s error=%v", digest, err)
	}
	if exchanges.Load() != 0 {
		t.Fatalf("token exchanges=%d", exchanges.Load())
	}
}

func TestLinkRelations(t *testing.T) {
	for _, relation := range []string{`rel="Next"`, `REL="next"`, `rel = "next"`, `ReL = "prev NEXT"`, `title="a\";b"; rel="next"`} {
		t.Run(relation, func(t *testing.T) {
			client, repo := fake(t, func(w http.ResponseWriter, r *http.Request) {
				if r.URL.Query().Get("last") == "" {
					w.Header().Set("Link", `</v2/app/tags/list?last=one>; `+relation+`, </ignored>; rel="prev"`)
				}
				tags(w)
			}, Options{})
			got, err := client.ListTags(t.Context(), repo)
			if err != nil || len(got) != 4 {
				t.Fatalf("tags=%v error=%v", got, err)
			}
		})
	}
}

func TestManifestValidation(t *testing.T) {
	index := `{"schemaVersion":2,"mediaType":"application/vnd.oci.image.index.v1+json","manifests":[]}`
	for _, tc := range []struct {
		name, body, contentType string
		header, valid           bool
	}{
		{"html", "<html>maintenance</html>", "text/html", false, false},
		{"html-with-digest", "<html>maintenance</html>", "text/html", true, false},
		{"json-error", `{"error":"maintenance"}`, "application/json", false, false},
		{"missing-config", `{"schemaVersion":2,"mediaType":"application/vnd.oci.image.manifest.v1+json","layers":[]}`, "application/json", false, false},
		{"invalid-descriptor", strings.Replace(manifestBody, digestValue, "invalid", 1), "application/json", false, false},
		{"null-manifests", strings.Replace(index, "[]", "null", 1), "application/json", false, false},
		{"mismatched-type", index, "application/vnd.oci.image.manifest.v1+json", false, false},
		{"manifest", manifestBody, "application/vnd.oci.image.manifest.v1+json", false, true},
		{"index", index, "application/vnd.oci.image.index.v1+json", false, true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			client, repo := fake(t, func(w http.ResponseWriter, r *http.Request) {
				if r.Method == http.MethodHead {
					w.WriteHeader(http.StatusMethodNotAllowed)
					return
				}
				if tc.header {
					w.Header().Set("Docker-Content-Digest", digestValue)
				}
				w.Header().Set("Content-Type", tc.contentType)
				_, _ = io.WriteString(w, tc.body)
			}, Options{})
			got, err := client.Digest(t.Context(), repo+":one")
			if !tc.valid {
				if !errors.Is(err, ErrInvalid) || got != "" {
					t.Fatalf("digest=%s error=%v", got, err)
				}
				return
			}
			hash := sha256.Sum256([]byte(tc.body))
			if err != nil || got != "sha256:"+hex.EncodeToString(hash[:]) {
				t.Fatalf("digest=%s error=%v", got, err)
			}
		})
	}
}

func TestSlowTLSDiscovery(t *testing.T) {
	server := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		// The library starts the plaintext probe after its own delay, so the TLS answer must arrive later still.
		time.Sleep(650 * time.Millisecond)
		w.Header().Set("Retry-After", "9")
		w.WriteHeader(http.StatusTooManyRequests)
	}))
	defer server.Close()
	client := New(Options{Keychain: fakeKeychain{}, Transport: server.Client().Transport})
	_, err := client.ListTags(t.Context(), strings.TrimPrefix(server.URL, "https://")+"/app")
	var status *Error
	if !errors.As(err, &status) || !errors.Is(err, ErrRateLimited) || status.RetryAfter != 9*time.Second {
		t.Fatalf("slow TLS rate limit lost during discovery: %v", err)
	}
}

func TestPlaintextDiscoveryTimeout(t *testing.T) {
	server := httptest.NewServer(http.HandlerFunc(func(_ http.ResponseWriter, req *http.Request) {
		<-req.Context().Done()
	}))
	defer server.Close()
	client := New(Options{Keychain: fakeKeychain{}, Transport: server.Client().Transport, Timeout: 100 * time.Millisecond})
	_, err := client.ListTags(t.Context(), strings.TrimPrefix(server.URL, "http://")+"/app")
	if !errors.Is(err, ErrTimeout) {
		t.Fatalf("plaintext registry timeout lost during discovery: %v", err)
	}
}

type valueKeychain struct{ config authn.AuthConfig }

func (k valueKeychain) Resolve(authn.Resource) (authn.Authenticator, error) {
	return authn.FromConfig(k.config), nil
}

func TestClientFormatting(t *testing.T) {
	client := New(Options{Keychain: valueKeychain{authn.AuthConfig{Username: "tester", Password: secret}}})
	for _, verb := range []string{"%v", "%+v", "%#v", "%s", "%d"} {
		if got := fmt.Sprintf(verb, client); strings.Contains(got, secret) || !strings.Contains(got, "registry.Client") {
			t.Fatalf("%s formats the client as %q", verb, got)
		}
	}
}

type refusingTransport struct{ t *testing.T }

func (r refusingTransport) RoundTrip(req *http.Request) (*http.Response, error) {
	r.t.Errorf("request sent for a rejected name: %s", req.URL)
	return nil, errors.New("refused")
}

func TestRepositoryDotComponents(t *testing.T) {
	client := New(Options{Keychain: fakeKeychain{}, Transport: refusingTransport{t}})
	for _, repository := range []string{"registry.example/team/../app", "registry.example/./app", "registry.example/app/..", "./app", "../app"} {
		if _, err := client.ListTags(t.Context(), repository); !errors.Is(err, ErrInvalid) {
			t.Fatalf("ListTags(%q) error = %v", repository, err)
		}
		if _, err := client.Digest(t.Context(), repository+":1"); !errors.Is(err, ErrInvalid) {
			t.Fatalf("Digest(%q) error = %v", repository, err)
		}
		if _, err := client.Digest(t.Context(), repository+"@"+digestValue); !errors.Is(err, ErrInvalid) {
			t.Fatalf("Digest(%q by digest) error = %v", repository, err)
		}
	}
}

type countingTransport struct {
	inner http.RoundTripper
	read  *atomic.Int64
}

type countingBody struct {
	io.ReadCloser
	read *atomic.Int64
}

func (b countingBody) Read(p []byte) (int, error) {
	n, err := b.ReadCloser.Read(p)
	b.read.Add(int64(n))
	return n, err
}

func (c countingTransport) RoundTrip(req *http.Request) (*http.Response, error) {
	resp, err := c.inner.RoundTrip(req)
	if resp != nil && req.URL.Path == "/v2/" {
		resp.Body = countingBody{resp.Body, c.read}
	}
	return resp, err
}

func TestDiscoveryBodyLimit(t *testing.T) {
	captureLogs(t)
	server := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path == "/v2/" {
			_, _ = w.Write(make([]byte, 4<<20))
			return
		}
		tags(w)
	}))
	defer server.Close()
	var read atomic.Int64
	client := New(Options{Keychain: fakeKeychain{}, Transport: countingTransport{server.Client().Transport, &read}})
	got, err := client.ListTags(t.Context(), strings.TrimPrefix(server.URL, "https://")+"/app")
	if err != nil || len(got) != 2 {
		t.Fatalf("tags=%v error=%v", got, err)
	}
	if read.Load() > maxDiscoveryBody+32<<10 {
		t.Fatalf("discovery read %d bytes", read.Load())
	}
}
