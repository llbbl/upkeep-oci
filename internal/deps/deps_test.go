package deps

import (
	"context"
	"errors"
	"fmt"
	"reflect"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/llbbl/upkeep-oci/internal/imageref"
	"github.com/llbbl/upkeep-oci/internal/output"
	"github.com/llbbl/upkeep-oci/internal/registry"
)

type fakeRegistry struct {
	mu          sync.Mutex
	tags        map[string][]string
	digests     map[string]string
	errors      map[string]error
	listCalls   []string
	digestCalls []string
}

func (f *fakeRegistry) ListTags(_ context.Context, repository string) ([]string, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.listCalls = append(f.listCalls, repository)
	return f.tags[repository], f.errors[repository]
}

func (f *fakeRegistry) Digest(_ context.Context, reference string) (string, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.digestCalls = append(f.digestCalls, reference)
	return f.digests[reference], f.errors[reference]
}

func reference(image string) Reference {
	return Reference{Image: image, Raw: image, Resolved: true, Locations: []output.Location{{File: "Dockerfile", Line: 1}}}
}

func TestCredentialHelperUnavailable(t *testing.T) {
	dir := t.TempDir()
	for _, key := range []string{"HOME", "DOCKER_CONFIG", "REGISTRY_AUTH_FILE", "XDG_RUNTIME_DIR", "XDG_CONFIG_HOME"} {
		t.Setenv(key, dir)
	}
	t.Setenv("DOCKER_AUTH_CONFIG", "")
	detail := `docker-credential-example: unavailable\u001b`
	failure := &registry.Error{Kind: registry.ErrCredentialHelper, Detail: detail}
	client := &fakeRegistry{errors: map[string]error{"docker.io/library/app": fmt.Errorf("wrapped: %w", failure)}}
	report := Check(t.Context(), []Reference{reference("app:1")}, client)
	if report.Complete || len(report.Unavailable) != 1 || report.Unavailable[0].Reason != "registry_credential_helper" || report.Unavailable[0].Detail != "list tags: "+detail {
		t.Fatalf("helper unavailable=%+v", report.Unavailable)
	}
}

func TestFreshness(t *testing.T) {
	for _, tc := range []struct {
		name, current, candidate, latest string
		kind                             imageref.Classification
	}{
		{"current", "1.2.3", "1.2.3", "1.2.3", ""},
		{"patch", "1.2.3", "1.2.4", "1.2.4", imageref.Patch},
		{"minor", "1.2.3", "1.3.0", "1.3.0", imageref.Minor},
		{"major", "1.2.3", "2.0.0", "2.0.0", imageref.Major},
		{"family", "v1.2.3-alpine3.20", "v1.3.0-alpine3.21", "v1.3.0-alpine3.21", imageref.Minor},
		{"variant", "1.2-alpine3.20", "1.2-alpine3.21", "1.2-alpine3.21", imageref.Variant},
		{"invalid candidate", "1.2.3", "9.0.0\x1b[2J", "1.2.3", ""},
	} {
		t.Run(tc.name, func(t *testing.T) {
			client := &fakeRegistry{tags: map[string][]string{"docker.io/library/app": {tc.candidate, "99.0.0-bookworm"}}}
			report := Check(t.Context(), []Reference{reference("app:" + tc.current)}, client)
			if !report.Complete || report.Summary.Total != 1 || report.Summary.Checked != 1 || len(report.Images) != 1 {
				t.Fatalf("report=%+v", report)
			}
			image := report.Images[0]
			if image.Image != "app" || image.Current != tc.current || image.Latest != tc.latest || image.UpdateType != tc.kind {
				t.Fatalf("image=%+v", image)
			}
			want := Summary{Total: 1, Checked: 1}
			switch tc.kind {
			case imageref.Major:
				want.Major = 1
			case imageref.Minor:
				want.Minor = 1
			case imageref.Patch:
				want.Patch = 1
			case imageref.Variant:
				want.Variant = 1
			}
			if tc.kind != "" {
				want.Outdated = 1
			}
			if report.Summary != want {
				t.Fatalf("summary=%+v want=%+v", report.Summary, want)
			}
			if tc.name == "family" || tc.name == "variant" {
				if image.VariantVersionChange == nil || *image.VariantVersionChange != (VariantChange{From: "3.20", To: "3.21"}) {
					t.Fatalf("variant change=%+v", image.VariantVersionChange)
				}
			}
		})
	}
}

func TestDigest(t *testing.T) {
	pinned := "sha256:" + strings.Repeat("a", 64)
	for _, drift := range []bool{false, true} {
		t.Run(fmt.Sprint(drift), func(t *testing.T) {
			latest := pinned
			if drift {
				latest = "sha256:" + strings.Repeat("b", 64)
			}
			client := &fakeRegistry{digests: map[string]string{"docker.io/library/app:1.2": latest}}
			source := reference("app:1.2@" + pinned)
			report := Check(t.Context(), []Reference{source}, client)
			if !report.Complete || report.Summary.Checked != 1 || len(client.digestCalls) != 1 || client.digestCalls[0] != "docker.io/library/app:1.2" {
				t.Fatalf("report=%+v calls=%v", report, client.digestCalls)
			}
			if !drift && len(report.DigestDrift) != 0 {
				t.Fatalf("unexpected drift=%+v", report.DigestDrift)
			}
			if drift {
				want := []DigestDrift{{Image: source.Image, Current: pinned, Latest: latest, Locations: source.Locations}}
				if !reflect.DeepEqual(report.DigestDrift, want) {
					t.Fatalf("drift=%+v want=%+v", report.DigestDrift, want)
				}
			}
		})
	}
}

func TestSkipped(t *testing.T) {
	client := &fakeRegistry{}
	missing := reference("app:${VERSION}")
	missing.Resolved, missing.UnresolvedVariables = false, []string{"VERSION"}
	report := Check(t.Context(), []Reference{reference("app:latest"), reference("app"), reference("app@sha256:" + strings.Repeat("a", 64)), missing}, client)
	if !report.Complete || report.Summary.Total != 4 || report.Summary.Checked != 0 || len(report.Unversioned) != 3 || len(report.Unresolved) != 1 || len(client.listCalls)+len(client.digestCalls) != 0 {
		t.Fatalf("report=%+v calls=%v %v", report, client.listCalls, client.digestCalls)
	}
	if !strings.Contains(report.Unresolved[0].Reason, "VERSION") || report.Unresolved[0].Locations[0].Line != 1 || report.Unversioned[0].Reason == "" {
		t.Fatalf("skips=%+v %+v", report.Unresolved, report.Unversioned)
	}
}

func TestEmptyImageExpressions(t *testing.T) {
	client := &fakeRegistry{}
	a, b := reference(""), reference("")
	a.Raw, b.Raw = "${IMAGE:-}", "${OTHER:-}"
	a.Resolved, b.Resolved = false, false
	b.Locations = []output.Location{{File: "compose.yaml", Line: 5}}
	report := Check(t.Context(), []Reference{a, b}, client)
	if !report.Complete || report.Summary.Total != 2 || len(report.Unresolved) != 2 || len(client.listCalls)+len(client.digestCalls) != 0 {
		t.Fatalf("report=%+v calls=%v %v", report, client.listCalls, client.digestCalls)
	}
	for i, raw := range []string{a.Raw, b.Raw} {
		if report.Unresolved[i].Image != raw || !strings.Contains(report.Unresolved[i].Reason, "empty image name") {
			t.Fatalf("unresolved=%+v", report.Unresolved)
		}
	}
}

func TestDigestAlgorithmMismatch(t *testing.T) {
	for _, tagsFail := range []bool{false, true} {
		t.Run(fmt.Sprint(tagsFail), func(t *testing.T) {
			client := &fakeRegistry{digests: map[string]string{"docker.io/library/app:1": "sha256:" + strings.Repeat("b", 64)}, errors: map[string]error{}}
			if tagsFail {
				client.errors["docker.io/library/app"] = registry.ErrNotFound
			}
			report := Check(t.Context(), []Reference{reference("app:1@sha512:" + strings.Repeat("a", 128))}, client)
			checked, gaps := 1, 1
			if tagsFail {
				checked, gaps = 0, 2
			}
			if report.Complete || len(report.DigestDrift) != 0 || len(report.Unavailable) != gaps || report.Unavailable[0].Reason != "digest_algorithm_mismatch" || report.Summary.Checked != checked || len(report.Images) != checked {
				t.Fatalf("report=%+v", report)
			}
		})
	}
}

func TestRegistryFailures(t *testing.T) {
	for _, all := range []bool{false, true} {
		t.Run(fmt.Sprint(all), func(t *testing.T) {
			client := &fakeRegistry{errors: map[string]error{"docker.io/library/app": registry.ErrTimeout}}
			if all {
				client.errors["docker.io/library/other"] = registry.ErrUnauthorized
			}
			report := Check(t.Context(), []Reference{reference("app:1"), reference("other:1")}, client)
			checked, gaps := 1, 1
			if all {
				checked, gaps = 0, 2
			}
			if report.Complete || report.Summary.Checked != checked || len(report.Images) != checked || len(report.Unavailable) != gaps || report.Unavailable[0].What != "app:1" || report.Unavailable[0].Reason != "registry_timeout" {
				t.Fatalf("report=%+v", report)
			}
		})
	}
}

func TestPartialDigestChecks(t *testing.T) {
	for _, failure := range []string{"docker.io/library/app", "docker.io/library/app:1"} {
		t.Run(failure, func(t *testing.T) {
			client := &fakeRegistry{tags: map[string][]string{"docker.io/library/app": {"2"}}, digests: map[string]string{"docker.io/library/app:1": "sha256:" + strings.Repeat("b", 64)}, errors: map[string]error{failure: registry.ErrNotFound}}
			report := Check(t.Context(), []Reference{reference("app:1@sha256:" + strings.Repeat("a", 64))}, client)
			if report.Complete || report.Summary.Checked != 1 || len(report.Unavailable) != 1 || report.Unavailable[0].Reason != "registry_not_found" {
				t.Fatalf("report=%+v", report)
			}
			if failure == "docker.io/library/app" && (len(report.Images) != 0 || len(report.DigestDrift) != 1) {
				t.Fatalf("lost digest measurement: %+v", report)
			}
			if failure == "docker.io/library/app:1" && (len(report.Images) != 1 || report.Images[0].Latest != "2" || len(report.DigestDrift) != 0) {
				t.Fatalf("lost tags measurement: %+v", report)
			}
		})
	}
}

func TestRegistryFailureKinds(t *testing.T) {
	for _, tc := range []struct {
		err    error
		reason string
	}{
		{registry.ErrNotFound, "registry_not_found"}, {registry.ErrUnauthorized, "registry_unauthorized"},
		{registry.ErrRateLimited, "registry_rate_limited"}, {registry.ErrTimeout, "registry_timeout"},
		{registry.ErrNetwork, "registry_network"}, {registry.ErrInvalid, "registry_invalid"},
		{registry.ErrPageLimit, "registry_page_limit"}, {context.Canceled, "registry_canceled"},
		{errors.New("secret diagnostic"), "registry_failed"},
	} {
		t.Run(tc.reason, func(t *testing.T) {
			client := &fakeRegistry{errors: map[string]error{"docker.io/library/app": fmt.Errorf("wrapped: %w", tc.err)}}
			report := Check(t.Context(), []Reference{reference("app:1")}, client)
			if len(report.Unavailable) != 1 || report.Unavailable[0].Reason != tc.reason || strings.Contains(report.Unavailable[0].Detail, "secret") {
				t.Fatalf("report=%+v", report)
			}
		})
	}
}

func TestImageLimit(t *testing.T) {
	client := &fakeRegistry{}
	refs := []Reference{}
	for i := 0; i < MaxImages+2; i++ {
		refs = append(refs, reference(fmt.Sprintf("app%03d:1", i)))
	}
	refs = append(refs, refs[0], reference("unversioned:latest"))
	report := Check(t.Context(), refs, client)
	if report.Complete || report.Summary.Total != 503 || report.Summary.Checked != 500 || len(client.listCalls) != 500 || len(report.Unavailable) != 2 || report.Unavailable[0].Reason != "image_limit" || report.Unavailable[0].What != "app500:1" {
		t.Fatalf("report=%+v calls=%d", report.Summary, len(client.listCalls))
	}
}

func TestDistinctImages(t *testing.T) {
	client := &fakeRegistry{}
	a, b, c := reference("app:1"), reference("docker.io/library/app:1"), reference("index.docker.io/library/app:1")
	b.Raw, b.Locations = "app:${VERSION}", []output.Location{{File: "compose.yaml", Line: 8}}
	c.Locations = append(c.Locations, output.Location{File: "Dockerfile", Line: 4})
	report := Check(t.Context(), []Reference{c, b, a, a}, client)
	want := []output.Location{{File: "Dockerfile", Line: 1}, {File: "Dockerfile", Line: 4}, {File: "compose.yaml", Line: 8}}
	if report.Summary.Total != 1 || report.Summary.Checked != 1 || len(client.listCalls) != 1 || len(report.Images) != 1 || !reflect.DeepEqual(report.Images[0].Locations, want) {
		t.Fatalf("report=%+v calls=%v", report, client.listCalls)
	}
}

func TestStatefulNote(t *testing.T) {
	for _, image := range []string{"postgres", "mysql", "mariadb", "mongo", "redis", "valkey", "rabbitmq", "kafka", "elasticsearch", "opensearch", "clickhouse", "cassandra", "qdrant", "weaviate", "milvus", "etcd", "minio", "stateless", "postgres-proxy"} {
		for _, candidate := range []string{"1.1", "2.0"} {
			t.Run(image+"/"+candidate, func(t *testing.T) {
				client := &fakeRegistry{tags: map[string][]string{"example.test/vendor/" + image: {candidate}}}
				report := Check(t.Context(), []Reference{reference("example.test/vendor/" + image + ":1.0")}, client)
				note := report.Images[0].Note
				want := candidate == "2.0" && image != "stateless" && image != "postgres-proxy"
				if (note != "") != want || (want && (!strings.Contains(note, "release notes") || !strings.Contains(note, "backup"))) {
					t.Fatalf("note=%q want=%v", note, want)
				}
			})
		}
	}
}

func TestInputGaps(t *testing.T) {
	gap := output.Unavailable{What: "Dockerfile.bad", Reason: "parse_failed", Detail: "bad source"}
	report := Check(t.Context(), []Reference{reference("invalid:1\x1b"), reference("app:1")}, &fakeRegistry{}, gap)
	if report.Complete || report.Summary.Checked != 1 || len(report.Unavailable) != 2 || report.Unavailable[0] != gap || report.Unavailable[1].Reason != "invalid_reference" {
		t.Fatalf("report=%+v", report)
	}
}

func TestGate(t *testing.T) {
	for _, threshold := range []string{"", "major", "minor", "patch"} {
		for _, kind := range []imageref.Classification{"", imageref.Major, imageref.Minor, imageref.Patch, imageref.Variant} {
			t.Run(threshold+"/"+string(kind), func(t *testing.T) {
				report := Report{Summary: Summary{}}
				switch kind {
				case imageref.Major:
					report.Summary.Major = 1
				case imageref.Minor:
					report.Summary.Minor = 1
				case imageref.Patch:
					report.Summary.Patch = 1
				case imageref.Variant:
					report.Summary.Variant = 1
				}
				want := threshold != "" && (kind == imageref.Major || threshold != "major" && kind == imageref.Minor || threshold == "patch" && kind == imageref.Patch)
				if report.Rejects(threshold) != want {
					t.Fatalf("rejects=%v want=%v", report.Rejects(threshold), want)
				}
			})
		}
	}
}

func TestUnresolvedSpellingsOfOneImage(t *testing.T) {
	a, b := reference("alpine:3.20"), reference("alpine:3.20")
	a.Raw, b.Raw = "$BASE", "alpine:3.20"
	b.Locations = []output.Location{{File: "Dockerfile", Line: 3}}
	for _, ref := range []*Reference{&a, &b} {
		ref.Resolved, ref.UnresolvedVariables = false, []string{"PLATFORM"}
	}
	other := b
	other.UnresolvedVariables, other.Locations = []string{"TARGET"}, []output.Location{{File: "Dockerfile", Line: 5}}
	report := Check(t.Context(), []Reference{a, b, other}, &fakeRegistry{})
	want := []output.Location{{File: "Dockerfile", Line: 1}, {File: "Dockerfile", Line: 3}}
	if report.Summary.Total != 2 || len(report.Unresolved) != 2 || report.Unresolved[0].Image != "alpine:3.20" || !reflect.DeepEqual(report.Unresolved[0].Locations, want) {
		t.Fatalf("report=%+v", report)
	}
}

type countingRegistry struct {
	mu            sync.Mutex
	running, peak int
	release       chan struct{}
}

func (c *countingRegistry) ListTags(context.Context, string) ([]string, error) {
	c.mu.Lock()
	c.running++
	c.peak = max(c.peak, c.running)
	c.mu.Unlock()
	<-c.release
	c.mu.Lock()
	c.running--
	c.mu.Unlock()
	return []string{"2.0"}, nil
}

func (c *countingRegistry) Digest(context.Context, string) (string, error) { return "", nil }

func TestConcurrencyLimit(t *testing.T) {
	client := &countingRegistry{release: make(chan struct{})}
	refs := make([]Reference, 0, 4*MaxConcurrent)
	for i := range 4 * MaxConcurrent {
		refs = append(refs, reference(fmt.Sprintf("example.test/app%d:1.0", i)))
	}
	done := make(chan Report)
	go func() { done <- Check(t.Context(), refs, client) }()
	// Every started lookup blocks, so the peak is reached before any is released.
	for deadline := time.Now().Add(5 * time.Second); time.Now().Before(deadline); time.Sleep(time.Millisecond) {
		client.mu.Lock()
		running := client.running
		client.mu.Unlock()
		if running >= MaxConcurrent {
			break
		}
	}
	time.Sleep(50 * time.Millisecond)
	close(client.release)
	report := <-done
	if client.peak != MaxConcurrent || report.Summary.Checked != len(refs) || len(report.Images) != len(refs) {
		t.Fatalf("peak=%d checked=%d images=%d", client.peak, report.Summary.Checked, len(report.Images))
	}
}
