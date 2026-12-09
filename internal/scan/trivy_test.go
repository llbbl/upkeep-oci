//go:build unix

package scan

import (
	"context"
	"encoding/json"
	"errors"
	"os"
	"path/filepath"
	"reflect"
	"slices"
	"strconv"
	"strings"
	"syscall"
	"testing"
	"time"

	"github.com/llbbl/upkeep-oci/internal/output"
)

func fakeTrivy(t *testing.T) string {
	t.Helper()
	dir := t.TempDir()
	for _, name := range []string{"trivy", "report.json"} {
		data, err := os.ReadFile(filepath.Join("testdata", name))
		if err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(filepath.Join(dir, name), data, 0700); err != nil {
			t.Fatal(err)
		}
	}
	t.Setenv("PATH", dir)
	return dir
}

func scanner(t *testing.T, options Options) *Trivy {
	t.Helper()
	s, failure := NewTrivy(context.Background(), options)
	if failure != nil {
		t.Fatal(failure)
	}
	t.Cleanup(func() { _ = s.Close() })
	return s
}

func read(t *testing.T, path string) string {
	t.Helper()
	b, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	return string(b)
}

func TestTrivyFindings(t *testing.T) {
	fakeTrivy(t)
	s := scanner(t, Options{})
	got, failure := s.Scan(context.Background(), "alpine:3")
	if failure != nil || len(got) != 5 {
		t.Fatalf("findings=%+v failure=%v", got, failure)
	}
	for i, severity := range []output.Severity{output.Critical, output.High, output.Moderate, output.Low, output.Info} {
		f := got[i]
		if f.Severity != severity || f.Image != "docker.io/library/alpine:3" || f.InstalledVersion != "1.0" || f.Title == "" || f.AdvisoryID == "" {
			t.Fatalf("finding=%+v want severity=%s", f, severity)
		}
		if f.FixAvailable != (i != 1 && i != 4) || (f.FixAvailable && f.FixedVersion != "1.1") {
			t.Fatalf("fix=%+v", f)
		}
	}
	got, failure = s.Scan(context.Background(), "empty:1")
	if failure != nil || got == nil || len(got) != 0 {
		t.Fatalf("empty=%+v failure=%v", got, failure)
	}
}

func TestTrivyCapability(t *testing.T) {
	for _, mode := range []string{"missing", "unsupported", "supported", "no-separator"} {
		t.Run(mode, func(t *testing.T) {
			dir := fakeTrivy(t)
			if mode == "missing" {
				t.Setenv("PATH", t.TempDir())
			}
			if mode == "unsupported" || mode == "no-separator" {
				if err := os.WriteFile(filepath.Join(dir, mode), nil, 0600); err != nil {
					t.Fatal(err)
				}
			}
			s, failure := NewTrivy(context.Background(), Options{})
			defer func() { _ = s.Close() }()
			switch mode {
			case "missing":
				if failure == nil || failure.Kind != "scanner_missing" {
					t.Fatalf("failure=%v", failure)
				}
			case "unsupported":
				if failure == nil || failure.Kind != "scanner_unsupported" || s.Capability.Available {
					t.Fatalf("failure=%v capability=%+v", failure, s.Capability)
				}
			default:
				if failure != nil || !s.Capability.Available || s.Capability.Version != "Trivy fixture version 1" || s.Capability.ArgumentSeparator != (mode == "supported") {
					t.Fatalf("failure=%v capability=%+v", failure, s.Capability)
				}
				if _, failure := s.Scan(context.Background(), "empty:1"); failure != nil {
					t.Fatal(failure)
				}
			}
		})
	}
}

func TestTrivyIsolation(t *testing.T) {
	dir := fakeTrivy(t)
	repository := t.TempDir()
	t.Setenv("TRIVY_CONFIG", filepath.Join(repository, "evil.yaml"))
	t.Setenv("TRIVY_SEVERITY", "CRITICAL")
	t.Setenv("HTTPS_PROXY", "http://proxy.invalid:3128")
	docker := t.TempDir()
	t.Setenv("DOCKER_CONFIG", docker)
	home := t.TempDir()
	t.Setenv("HOME", home)
	s := scanner(t, Options{Repository: repository})
	if err := os.WriteFile(filepath.Join(dir, "calls"), nil, 0600); err != nil {
		t.Fatal(err)
	}
	if _, failure := s.Scan(context.Background(), "alpine:3"); failure != nil {
		t.Fatal(failure)
	}
	want := []string{"image", "--format", "json", "--scanners", "vuln", "--image-src", "remote", "--config", os.DevNull, "--ignorefile", os.DevNull, "--quiet", "--timeout", "10m0s", "--", "docker.io/library/alpine:3", "END"}
	if got := strings.Split(strings.TrimSpace(read(t, filepath.Join(dir, "calls"))), "\n"); !reflect.DeepEqual(got, want) {
		t.Fatalf("args=%q want=%q", got, want)
	}
	cwd := strings.TrimSpace(read(t, filepath.Join(dir, "cwd")))
	if cwd == repository || strings.HasPrefix(cwd, repository+"/") || cwd == "" {
		t.Fatalf("cwd=%q", cwd)
	}
	env := read(t, filepath.Join(dir, "environment"))
	for _, forbidden := range []string{repository, "TRIVY_"} {
		if strings.Contains(env, forbidden) {
			t.Fatalf("environment leaked %q", forbidden)
		}
	}
	for _, kept := range []string{"HTTPS_PROXY=http://proxy.invalid:3128", "HOME=" + home, "DOCKER_CONFIG=" + docker} {
		if !slices.Contains(strings.Fields(env), kept) {
			t.Fatalf("environment lost %q", kept)
		}
	}
}

func TestTrivyRejectsReferences(t *testing.T) {
	dir := fakeTrivy(t)
	s := scanner(t, Options{})
	before := read(t, filepath.Join(dir, "calls"))
	for _, image := range []string{"alpine:3;touch-x", "-alpine:3", "alpine :3"} {
		_, failure := s.Scan(context.Background(), image)
		if failure == nil || failure.Kind != "invalid_reference" {
			t.Fatalf("image=%q failure=%v", image, failure)
		}
	}
	if after := read(t, filepath.Join(dir, "calls")); after != before {
		t.Fatal("invalid input started a process")
	}
}

func TestTrivyFailures(t *testing.T) {
	fakeTrivy(t)
	s := scanner(t, Options{OutputLimit: 4096})
	for _, test := range []struct{ image, kind string }{{"fail:1", "scanner_failed"}, {"long-error:1", "scanner_failed"}, {"bad:1", "scanner_invalid_json"}, {"shape:1", "scanner_invalid_json"}, {"large:1", "output_too_large"}} {
		t.Run(test.image, func(t *testing.T) {
			_, failure := s.Scan(context.Background(), test.image)
			if failure == nil || failure.Kind != test.kind || strings.ContainsRune(failure.Detail, '\x1b') {
				t.Fatalf("failure=%v", failure)
			}
			if test.image == "long-error:1" && (!strings.Contains(failure.Detail, `TAIL\u001b`) || len(failure.Detail) > 2100) {
				t.Fatalf("stderr tail=%q", failure.Detail)
			}
		})
	}
}

func TestTrivyCancellation(t *testing.T) {
	for _, interrupted := range []bool{false, true} {
		t.Run(strconv.FormatBool(interrupted), func(t *testing.T) {
			dir := fakeTrivy(t)
			s := scanner(t, Options{Timeout: 100 * time.Millisecond})
			ctx, cancel := context.WithCancel(context.Background())
			defer cancel()
			if interrupted {
				s.timeout = time.Minute
				time.AfterFunc(100*time.Millisecond, cancel)
			}
			start := time.Now()
			_, failure := s.Scan(ctx, "hang:1")
			kind := "scanner_timeout"
			if interrupted {
				kind = "scanner_interrupted"
			}
			if failure == nil || failure.Kind != kind || time.Since(start) > 3*time.Second {
				t.Fatalf("failure=%v elapsed=%s", failure, time.Since(start))
			}
			pid, err := strconv.Atoi(strings.TrimSpace(read(t, filepath.Join(dir, "child"))))
			if err != nil {
				t.Fatal(err)
			}
			t.Cleanup(func() { _ = syscall.Kill(pid, syscall.SIGKILL) })
			deadline := time.Now().Add(2 * time.Second)
			for time.Now().Before(deadline) && syscall.Kill(pid, 0) == nil {
				time.Sleep(10 * time.Millisecond)
			}
			if err := syscall.Kill(pid, 0); !errors.Is(err, syscall.ESRCH) {
				t.Fatalf("child %d still exists: %v", pid, err)
			}
		})
	}
}

func TestTrivyInvalidDocuments(t *testing.T) {
	dir := fakeTrivy(t)
	s := scanner(t, Options{})
	for _, data := range []string{"null", "[]", `{"SchemaVersion":2}`, `{"SchemaVersion":2,"ArtifactName":"x","Results":[{"Vulnerabilities":[{"VulnerabilityID":"X","PkgName":"p","Severity":"NEW"}]}]}`, `{"SchemaVersion":2,"ArtifactName":"x","Results":[{"Vulnerabilities":[{"Severity":"HIGH"}]}]}`} {
		if !json.Valid([]byte(data)) {
			t.Fatal("invalid test fixture")
		}
		if err := os.WriteFile(filepath.Join(dir, "report.json"), []byte(data), 0600); err != nil {
			t.Fatal(err)
		}
		_, failure := s.Scan(context.Background(), "alpine:3")
		if failure == nil || failure.Kind != "scanner_invalid_json" {
			t.Fatalf("document=%s failure=%v", data, failure)
		}
	}
}

func TestTrivyWorkingDirectoryInsideRepository(t *testing.T) {
	root, err := filepath.EvalSymlinks("/tmp")
	if err != nil {
		t.Skip(err)
	}
	// The fake scanner must sit outside the root, or it is refused before the working directory is checked.
	cache, err := os.UserCacheDir()
	if err != nil {
		t.Skip(err)
	}
	dir, err := os.MkdirTemp(cache, "upkeep-oci-test-")
	if err != nil {
		t.Skip(err)
	}
	t.Cleanup(func() { _ = os.RemoveAll(dir) })
	if within(root, dir) {
		t.Skip("the user cache directory is under /tmp")
	}
	data, err := os.ReadFile(filepath.Join("testdata", "trivy"))
	if err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(dir, "trivy"), data, 0700); err != nil {
		t.Fatal(err)
	}
	t.Setenv("PATH", dir)
	s, failure := NewTrivy(context.Background(), Options{Repository: root})
	t.Cleanup(func() { _ = s.Close() })
	if failure == nil || failure.Kind != "scanner_unavailable" || !strings.Contains(failure.Detail, "working directory") {
		t.Fatalf("failure=%v", failure)
	}
	if _, err := os.Stat(filepath.Join(dir, "calls")); err == nil {
		t.Fatal("the scanner was started")
	}
}

func TestTrivyRedactsCredentials(t *testing.T) {
	fakeTrivy(t)
	s := scanner(t, Options{})
	_, failure := s.Scan(context.Background(), "proxy:1")
	if failure == nil || failure.Kind != "scanner_failed" || strings.Contains(failure.Detail, "secret") || !strings.Contains(failure.Detail, "http://[redacted]@proxy.invalid:3128 refused") {
		t.Fatalf("failure=%v", failure)
	}
	// Whether the start of the text is treated as the inside of a URL depends on stderr having been cut.
	if _, failure := s.Scan(context.Background(), "address:1"); failure == nil || !strings.Contains(failure.Detail, "maintainer@example.invalid rejected") {
		t.Fatalf("failure=%v", failure)
	}
	if _, failure := s.Scan(context.Background(), "long-proxy:1"); failure == nil || strings.Contains(failure.Detail, "secret") || !strings.Contains(failure.Detail, ": [redacted]@proxy.invalid refused") {
		t.Fatalf("failure=%v", failure)
	}
	digest := "sha256:" + strings.Repeat("ab", 32)
	for _, test := range []struct {
		text string
		cut  bool
		want string
	}{
		{"cret@proxy.invalid:3128 refused", true, "[redacted]@proxy.invalid:3128 refused"},
		{"cret@proxy.invalid:3128 refused", false, "cret@proxy.invalid:3128 refused"},
		{"get https://token@registry.test/v2/ x", false, "get https://[redacted]@registry.test/v2/ x"},
		{"alpine@" + digest + " not found", false, "alpine@" + digest + " not found"},
		{"lpine@" + digest + " not found", true, "lpine@" + digest + " not found"},
		{"pull docker://alpine@" + digest, false, "pull docker://alpine@" + digest},
		{"pull docker://alpine@sha384:" + strings.Repeat("ab", 48), false, "pull docker://alpine@sha384:" + strings.Repeat("ab", 48)},
		{"pull docker://alpine@sha512:" + strings.Repeat("ab", 64), false, "pull docker://alpine@sha512:" + strings.Repeat("ab", 64)},
		{"pull docker://user@sha256:short", false, "pull docker://[redacted]@sha256:short"},
		{"pull registry.test/app@" + digest, true, "pull registry.test/app@" + digest},
		{"no credentials here", true, "no credentials here"},
	} {
		if got := redact(test.text, test.cut); got != test.want {
			t.Errorf("redact(%q, %t)=%q want %q", test.text, test.cut, got, test.want)
		}
	}
}

func TestNormalizeShapes(t *testing.T) {
	entry := `{"VulnerabilityID":"X","PkgName":"p","Severity":"LOW"}`
	for document, want := range map[string]int{
		`{"SchemaVersion":2,"ArtifactName":"x"}`:                                                                                     0,
		`{"SchemaVersion":2,"ArtifactName":"x","Results":null}`:                                                                      0,
		`{"SchemaVersion":2,"ArtifactName":"x","Results":[null,{"Target":"t"},{"Vulnerabilities":null}]}`:                            0,
		`{"Metadata":{"OS":{"Family":"alpine"},"Layers":[[1],[2]]},"SchemaVersion":2,"ArtifactName":"x"}`:                            0,
		`{"Results":[{"Packages":[{"Name":"p"}],"Vulnerabilities":[` + entry + `]}],"SchemaVersion":2,"ArtifactName":"x"}`:           1,
		`{"SchemaVersion":2,"ArtifactName":"x","Results":[{"Vulnerabilities":[` + entry + `]},{"Vulnerabilities":[` + entry + `]}]}`: 1,
	} {
		findings, failure := normalize(strings.NewReader(document), "x")
		if failure != nil || len(findings) != want {
			t.Errorf("document=%s findings=%d failure=%v", document, len(findings), failure)
		}
	}
	for _, document := range []string{
		`{"SchemaVersion":2,"ArtifactName":"x"} {}`,
		`{"SchemaVersion":2,"ArtifactName":"x"`,
		`{"SchemaVersion":2,"ArtifactName":"x","Results":[{"Vulnerabilities":[` + entry,
		`{"SchemaVersion":2,"ArtifactName":"x","Results":{}}`,
		`{"SchemaVersion":2,"ArtifactName":"x","Results":[{"Vulnerabilities":{}}]}`,
		`{"SchemaVersion":"2","ArtifactName":"x"}`,
		``,
	} {
		if _, failure := normalize(strings.NewReader(document), "x"); failure == nil || failure.Kind != "scanner_invalid_json" {
			t.Errorf("document=%s failure=%v", document, failure)
		}
	}
}

func TestNormalizeFindingLimit(t *testing.T) {
	entry := func(id, severity, title string) string {
		return `{"VulnerabilityID":"` + id + `","PkgName":"p","Severity":"` + severity + `","Title":"` + title + `"}`
	}
	small := Finding{AdvisoryID: "A", Image: "x", Package: "p", Severity: output.Low}
	// One finding padded so that, with the small one, the image is exactly at the limit.
	pad := strings.Repeat("t", MaxFindingBytes-2*small.Size())
	document := func(entries ...string) string {
		return `{"SchemaVersion":2,"ArtifactName":"x","Results":[{"Vulnerabilities":[` + strings.Join(entries, ",") + `]}]}`
	}
	findings, failure := normalize(strings.NewReader(document(entry("A", "LOW", ""), entry("B", "LOW", pad))), "x")
	if size := findings[0].Size() + findings[len(findings)-1].Size(); failure != nil || len(findings) != 2 || size != MaxFindingBytes {
		t.Fatalf("findings=%d size=%d failure=%v", len(findings), size, failure)
	}
	for name, entries := range map[string][]string{
		"one byte more":      {entry("A", "LOW", "x"), entry("B", "LOW", pad)},
		"larger replacement": {entry("A", "LOW", ""), entry("B", "LOW", pad), entry("A", "HIGH", "xx")},
		"another finding":    {entry("A", "LOW", ""), entry("B", "LOW", pad), entry("C", "LOW", "")},
	} {
		if _, failure := normalize(strings.NewReader(document(entries...)), "x"); failure == nil || failure.Kind != "finding_limit" {
			t.Errorf("%s: failure=%v", name, failure)
		}
	}
	// A repeated entry of lower severity adds nothing.
	if _, failure := normalize(strings.NewReader(document(entry("A", "HIGH", ""), entry("B", "LOW", pad[1:]), entry("A", "LOW", "xxxx"))), "x"); failure != nil {
		t.Errorf("repeat: failure=%v", failure)
	}
	// A replacement with a shorter title frees room: the image is at the limit before it and under after.
	findings, failure = normalize(strings.NewReader(document(entry("A", "LOW", "xxxxxxxx"), entry("B", "LOW", pad[8:]), entry("A", "HIGH", ""))), "x")
	if failure != nil || len(findings) != 2 || findings[0].Severity != output.High {
		t.Errorf("shorter replacement: findings=%d failure=%v", len(findings), failure)
	}
}

func TestFindingSize(t *testing.T) {
	finding := Finding{AdvisoryID: "CVE-1", Image: "a:1", Package: "p", InstalledVersion: "1", FixedVersion: "2", FixAvailable: true, Severity: output.High, Title: "t"}
	// The report text of this finding, plus the comma or bracket that follows it in the list.
	written := `{"advisory_id":"CVE-1","image":"a:1","package":"p","installed_version":"1","fixed_version":"2","fix_available":true,"severity":"high","title":"t"}`
	if data, err := json.Marshal(finding); err != nil || string(data) != written || finding.Size() != len(written)+1 {
		t.Fatalf("size=%d json=%s err=%v", finding.Size(), data, err)
	}
}
