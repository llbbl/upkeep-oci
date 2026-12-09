package imageref

import (
	"reflect"
	"strings"
	"testing"
)

func TestParse(t *testing.T) {
	digest := "sha256:" + strings.Repeat("a", 64)
	tests := []struct {
		input, registry, repository, tag, digest, familiar string
	}{
		{"node", "docker.io", "library/node", "", "", "node"},
		{"node:22-alpine3.20", "docker.io", "library/node", "22-alpine3.20", "", "node:22-alpine3.20"},
		{"postgres:17.5-bookworm", "docker.io", "library/postgres", "17.5-bookworm", "", "postgres:17.5-bookworm"},
		{"python:3.13-slim", "docker.io", "library/python", "3.13-slim", "", "python:3.13-slim"},
		{"qdrant/qdrant:v1.18.1", "docker.io", "qdrant/qdrant", "v1.18.1", "", "qdrant/qdrant:v1.18.1"},
		{"nginx:1.27", "docker.io", "library/nginx", "1.27", "", "nginx:1.27"},
		{"redis:8", "docker.io", "library/redis", "8", "", "redis:8"},
		{"ubuntu:24.04", "docker.io", "library/ubuntu", "24.04", "", "ubuntu:24.04"},
		{"app:2024.11.1", "docker.io", "library/app", "2024.11.1", "", "app:2024.11.1"},
		{"app:1.2.3.4", "docker.io", "library/app", "1.2.3.4", "", "app:1.2.3.4"},
		{"app:latest", "docker.io", "library/app", "latest", "", "app:latest"},
		{"app:1.2-rc1", "docker.io", "library/app", "1.2-rc1", "", "app:1.2-rc1"},
		{"ghcr.io/owner/app:1.2@" + digest, "ghcr.io", "owner/app", "1.2", digest, "ghcr.io/owner/app:1.2@" + digest},
		{"node@" + digest, "docker.io", "library/node", "", digest, "node@" + digest},
		{"localhost:5000/app:dev", "localhost:5000", "app", "dev", "", "localhost:5000/app:dev"},
		{"localhost/app", "localhost", "app", "", "", "localhost/app"},
		{"registry.example.com:8443/team/app", "registry.example.com:8443", "team/app", "", "", "registry.example.com:8443/team/app"},
		{"docker.io/node:22", "docker.io", "library/node", "22", "", "node:22"},
		{"index.docker.io/library/node:22", "docker.io", "library/node", "22", "", "node:22"},
		{"GHCR.IO/owner/app:Dev", "ghcr.io", "owner/app", "Dev", "", "ghcr.io/owner/app:Dev"},
		{"team/my__app--name:1", "docker.io", "team/my__app--name", "1", "", "team/my__app--name:1"},
	}
	for _, tt := range tests {
		t.Run(tt.input, func(t *testing.T) {
			got, err := Parse(tt.input)
			want := Reference{tt.registry, tt.repository, tt.tag, tt.digest}
			if err != nil || got != want {
				t.Fatalf("Parse(%q) = %+v, %v; want %+v", tt.input, got, err, want)
			}
			if got.Familiar() != tt.familiar {
				t.Errorf("Familiar() = %q; want %q", got.Familiar(), tt.familiar)
			}
			normalized := tt.registry + "/" + tt.repository
			if tt.tag != "" {
				normalized += ":" + tt.tag
			}
			if tt.digest != "" {
				normalized += "@" + tt.digest
			}
			if got.String() != normalized {
				t.Errorf("String() = %q; want %q", got.String(), normalized)
			}
			for _, form := range []string{got.String(), got.Familiar()} {
				again, err := Parse(form)
				if err != nil || again != got {
					t.Errorf("round trip %q = %+v, %v; want %+v", form, again, err, got)
				}
			}
		})
	}
}

func TestParseRejectsInvalid(t *testing.T) {
	tests := []struct{ input, reason string }{
		{"", "empty"}, {"node:22 ", "whitespace"}, {"node\t", "whitespace"},
		{"node\u00a0", "whitespace"}, {"Node:22", "upper-case"}, {"ghcr.io/Owner/app", "upper-case"},
		{"node@sha256:abc", "digest"}, {"node@sha256:" + strings.Repeat("g", 64), "digest"},
		{"node@sha256:" + strings.Repeat("a", 65), "digest"}, {"node@sha256", "digest"},
		{"node@", "digest"}, {"node@sha256:" + strings.Repeat("a", 64) + "@sha256:abc", "digest"},
		{"node@:" + strings.Repeat("a", 64), "digest"}, {"node@sha256:" + strings.Repeat("A", 64), "digest"},
		{"node:", "tag"}, {"node:bad!", "tag"}, {"node:" + strings.Repeat("x", 129), "tag"},
		{"ghcr.io/", "empty"}, {"/node", "repository"}, {"team//app", "repository"},
		{"https://ghcr.io/app", "registry"}, {"ghcr.io:bad/app", "registry"},
		{"team/app/", "repository"}, {"team/.app", "repository"}, {"team/a...b", "repository"},
	}
	for _, tt := range tests {
		t.Run(tt.input, func(t *testing.T) {
			_, err := Parse(tt.input)
			if err == nil || !strings.Contains(err.Error(), tt.reason) {
				t.Fatalf("Parse(%q) error = %v; want reason %q", tt.input, err, tt.reason)
			}
		})
	}
}

func TestDigestAlgorithms(t *testing.T) {
	for _, tt := range []struct {
		algorithm string
		length    int
	}{
		{"sha256", 64}, {"sha384", 96}, {"sha512", 128}, {"custom-v1", 32},
	} {
		t.Run(tt.algorithm, func(t *testing.T) {
			for _, length := range []int{tt.length, tt.length - 1} {
				_, err := Parse("node@" + tt.algorithm + ":" + strings.Repeat("b", length))
				if (err == nil) != (length == tt.length) {
					t.Fatalf("algorithm %s length %d: %v", tt.algorithm, length, err)
				}
			}
		})
	}
}

func FuzzParse(f *testing.F) {
	for _, seed := range []string{"node", "node:22-alpine3.20", "localhost:5000/app:dev", "ghcr.io/app:1.2@sha256:" + strings.Repeat("a", 64), "", "bad\nref", "team//App"} {
		f.Add(seed)
	}
	f.Fuzz(func(t *testing.T, raw string) {
		ref, err := Parse(raw)
		if err != nil {
			return
		}
		again, err := Parse(ref.String())
		if err != nil || !reflect.DeepEqual(ref, again) {
			t.Fatalf("round trip %q: %+v -> %+v, %v", raw, ref, again, err)
		}
	})
}
