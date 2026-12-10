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
				if failure != nil || !s.Capability.Available || s.Capability.Version != "Version: 0.77.0" || s.Capability.ArgumentSeparator != (mode == "supported") {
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
	for _, test := range []struct {
		image   string
		secrets []string
		want    string
	}{
		{"proxy:1", []string{"secret"}, "http://[redacted]@proxy.invalid:3128 refused"},
		{"address:1", nil, "maintainer@example.invalid rejected"},
		{"long-proxy:1", []string{"secret", "part@", "proxy.invalid"}, "exit status 7: [redacted]"},
		{"long-token:1", []string{"SYNTHETIC_VALUE_", "token="}, "exit status 7: [redacted]\\u000anext line"},
		{"multi-proxy:1", []string{"user", "p@ss", "ss@"}, "http://[redacted]@proxy.invalid:3128 refused"},
		{"authorization:1", []string{"abc.def-123", "dXNlcjpwYXNz"}, "Authorization: [redacted]"},
		{"parameters:1", []string{"abc123", "hunter2", "xyz", "scope=pull"}, "https://auth.test/token?service=x&token=[redacted]"},
		{"digest-names:1", []string{"abc123", "xyz", "stable"}, "image registry.test/token:[redacted] registry.test/authorization:[redacted]"},
	} {
		t.Run(test.image, func(t *testing.T) {
			_, failure := s.Scan(context.Background(), test.image)
			if failure == nil || failure.Kind != "scanner_failed" || !strings.Contains(failure.Detail, test.want) {
				t.Fatalf("failure=%v", failure)
			}
			for _, secret := range test.secrets {
				if strings.Contains(failure.Detail, secret) {
					t.Errorf("failure detail contains %q: %s", secret, failure.Detail)
				}
			}
		})
	}
}

func TestRedact(t *testing.T) {
	digest := "sha256:" + strings.Repeat("ab", 32)
	unit := "authorization:stable@" + digest + " "
	manyImages := strings.Repeat(unit, 2048/len(unit))
	manyImages += strings.Repeat("x", 2048-len(manyImages))
	tests := []struct {
		name string
		text string
		cut  bool
		want string
	}{
		{"cut partial line", "RETVALUE refused\nnext line", true, "[redacted]\nnext line"},
		{"uncut partial line", "RETVALUE refused\nnext line", false, "RETVALUE refused\nnext line"},
		{"cut no line break", "RETVALUE refused", true, "[redacted]"},
		{"uncut no line break", "RETVALUE refused", false, "RETVALUE refused"},
		{"cut LF first", "\nnext line", true, "\nnext line"},
		{"uncut LF first", "\nnext line", false, "\nnext line"},
		{"cut CRLF first", "\r\nnext line", true, "\r\nnext line"},
		{"uncut CRLF first", "\r\nnext line", false, "\r\nnext line"},
		{"cut CR boundary", "RETVALUE refused\rnext line", true, "[redacted]\rnext line"},
		{"uncut CR boundary", "RETVALUE refused\rnext line", false, "RETVALUE refused\rnext line"},
		{"cut CRLF boundary", "RETVALUE refused\r\nnext line", true, "[redacted]\r\nnext line"},
		{"uncut CRLF boundary", "RETVALUE refused\r\nnext line", false, "RETVALUE refused\r\nnext line"},
		{"cut overlapping ranges", "token=abc123 Authorization: Custom secret\nnext line", true, "[redacted]\nnext line"},
		{"cut userinfo", "cret@proxy.invalid:3128 refused", true, "[redacted]"},
		{"uncut address", "cret@proxy.invalid:3128 refused", false, "cret@proxy.invalid:3128 refused"},
		{"URL token", "get https://token@registry.test/v2/ x", false, "get https://[redacted]@registry.test/v2/ x"},
		{"digest", "alpine@" + digest + " not found", false, "alpine@" + digest + " not found"},
		{"cut digest", "lpine@" + digest + " not found", true, "[redacted]"},
		{"docker digest", "pull docker://alpine@" + digest, false, "pull docker://alpine@" + digest},
		{"docker sha384", "pull docker://alpine@sha384:" + strings.Repeat("ab", 48), false, "pull docker://alpine@sha384:" + strings.Repeat("ab", 48)},
		{"docker sha512", "pull docker://alpine@sha512:" + strings.Repeat("ab", 64), false, "pull docker://alpine@sha512:" + strings.Repeat("ab", 64)},
		{"short digest", "pull docker://user@sha256:short", false, "pull docker://[redacted]@sha256:short"},
		{"cut registry digest", "pull registry.test/app@" + digest, true, "[redacted]"},
		{"plain cut text", "no credentials here", true, "[redacted]"},
		{"password with at", "proxy http://user:p@ss@proxy.invalid:3128 refused", false, "proxy http://[redacted]@proxy.invalid:3128 refused"},
		{"cut password with at", "p@ss@proxy.invalid:3128 refused", true, "[redacted]"},
		{"maintainer address", "maintainer@example.invalid rejected", false, "maintainer@example.invalid rejected"},
		{"userinfo and digest", "docker://user:pw@registry.test/app@" + digest, false, "docker://[redacted]@registry.test/app@" + digest},
		{"userinfo before digest authority", "docker://user:pw@alpine@" + digest, false, "docker://[redacted]@" + digest},
		{"multiple URLs", "https://u:p@ss@one.test/v2/ http://u:pw@two.test/", false, "https://[redacted]@one.test/v2/ http://[redacted]@two.test/"},
		{"authorization image", "image registry.test/authorization:stable@" + digest + " unavailable", false, "image registry.test/authorization:[redacted]"},
		{"bare authorization image", "authorization:stable@" + digest + " unavailable Authorization: Bearer abc123", false, "authorization:[redacted]"},
		{"bare parameter image", "token:stable@" + digest + " token=abc123", false, "token:[redacted] token=[redacted]"},
		{"image as compact value", "token:registry.test/team/app@" + digest + " refused", false, "token:[redacted] refused"},
		{"field inside a value", "token:stable@" + digest + ";password: hunter2 refused", false, "token:[redacted] [redacted] refused"},
		{"header after scheme", "server requested Bearer\nAuthorization: Custom abc123", false, "server requested Bearer\n[redacted] [redacted]"},
		{"scheme inside header", "Authorization: Custom Bearer\nabc123 refused", false, "Authorization: [redacted]\n[redacted] refused"},
		{"value inside header", "Authorization: Custom token=abc def\nrefused", false, "Authorization: [redacted]\nrefused"},
		{"empty header", "Authorization:\nrefused", false, "Authorization:\nrefused"},
		{"vertical tab after scheme", "Basic\vabc123 refused", false, "Basic\v[redacted] refused"},
		{"no-break space after scheme", "Bearer\u00a0abc123 refused", false, "Bearer\u00a0[redacted] refused"},
		{"NUL after scheme", "Bearer\x00abc123 refused", false, "Bearer\x00[redacted] refused"},
		{"vertical tab before quote", "password=\v\"first second\" refused", false, "password=\v\"[redacted]\" refused"},
		{"no-break space around equals", "token\u00a0=\u00a0abc123 refused", false, "token\u00a0=\u00a0[redacted] refused"},
		{"value ends at vertical tab", "token=abc123\vrefused", false, "token=[redacted]\vrefused"},
		{"value ends at DEL", "token=abc123\x7frefused", false, "token=[redacted]\x7frefused"},
		{"value ends at line separator", "token=abc123\u2028refused", false, "token=[redacted]\u2028refused"},
		{"invalid bytes stay in the value", "token=abc\xff123 refused", false, "token=[redacted] refused"},
		{"adjacent values", "password:token:abc123 token=def456", false, "password:[redacted] token=[redacted]"},
		{"image as secret value", "token=registry.test/app@" + digest, false, "token=[redacted]"},
		{"image as auth value", "Authorization: Custom registry.test/app@" + digest, false, "Authorization: [redacted]"},
		{"empty secret", `token="" basic `, false, `token="" basic `},
		{"nested parameter markers", "token=abc:password=hunter2", false, "token=[redacted]"},
		{"nested authorization markers", "Authorization: Custom Authorization: abc123", false, "Authorization: [redacted]"},
		{"authorization", "GET https://registry.test/v2/ 401 Authorization: Bearer abc.def-123", false, "GET https://registry.test/v2/ 401 Authorization: [redacted]"},
		{"custom authorization", "aUtHoRiZaTiOn: Custom abc.def-123 more secret\nrefused", false, "aUtHoRiZaTiOn: [redacted]\nrefused"},
		{"bearer", "bEaReR\tabc.def-123 denied", false, "bEaReR\t[redacted] denied"},
		{"basic", "basic dXNlcjpwYXNz", false, "basic [redacted]"},
		{"query", "https://auth.test/token?service=x&token=abc123&scope=pull", false, "https://auth.test/token?service=x&token=[redacted]"},
		{"quoted password", `password: "hunter2"`, false, `password: "[redacted]"`},
		{"client secret", "client_secret=xyz", false, "client_secret=[redacted]"},
		{"quoted key", `"PASSWORD" : 'hunter2', service=x`, false, `"PASSWORD" : '[redacted]', service=x`},
		{"parameter boundaries", "token=abc123&scope=pull password=hunter2,more secret=xyz next", false, "token=[redacted] password=[redacted] secret=[redacted] next"},
		{"quoted value with spaces", `password: "my secret pass" refused`, false, `password: "[redacted]" refused`},
		{"escaped quote", `{"password":"ab\"cd ef","user":"x"}`, false, `{"password":"[redacted]","user":"x"}`},
		{"single quotes", "secret='a b' next", false, "secret='[redacted]' next"},
		{"unclosed quote", "token=\"abc def\nrefused", false, "token=\"[redacted]\nrefused"},
		{"prefixed name", "GITHUB_TOKEN=abc123 registry-password: hunter2", false, "GITHUB_TOKEN=[redacted] registry-password: [redacted]"},
		{"api key forms", "apiKey=abc api_key=def", false, "apiKey=[redacted] api_key=[redacted]"},
		{"URL and parameter overlap", "redirect://token=abc@def refused", false, "redirect://[redacted] refused"},
		{"cut tail and parameter", "en=abc@proxy.invalid token=def", true, "[redacted]"},
		{"tokenizer prose", "tokenizer failed", false, "tokenizer failed"},
		{"password prose", "the password was rejected", false, "the password was rejected"},
		{"long plain", strings.Repeat("x", 2048), false, strings.Repeat("x", 2048)},
		{"long userinfo", "https://" + strings.Repeat("@", 2030) + "proxy.test", false, "https://[redacted]@proxy.test"},
		{"long cut userinfo", strings.Repeat("@", 2047) + "x", true, "[redacted]"},
		{"long key near misses", strings.Repeat("token ", 341) + "xx", false, strings.Repeat("token ", 341) + "xx"},
		{"long pinned headers", manyImages, false, "authorization:[redacted]"},
	}
	for _, name := range []string{"token", "access_token", "refresh_token", "id_token", "password", "passwd", "secret", "client_secret", "api_key", "apikey"} {
		tests = append(tests, struct {
			name string
			text string
			cut  bool
			want string
		}{"parameter " + name, strings.ToUpper(name) + " = abc123", false, strings.ToUpper(name) + " = [redacted]"})
		tests = append(tests, struct {
			name string
			text string
			cut  bool
			want string
		}{"pinned " + name, "registry.test/" + name + ":stable@" + digest + " " + name + "=abc123", false, "registry.test/" + name + ":[redacted] " + name + "=[redacted]"})
	}
	for _, test := range tests {
		t.Run(test.name, func(t *testing.T) {
			if got := redact(test.text, test.cut); got != test.want {
				t.Errorf("redact(%q, %t)=%q want %q", test.text, test.cut, got, test.want)
			}
		})
	}
}

func BenchmarkRedact(b *testing.B) {
	unit := "authorization:stable@sha256:" + strings.Repeat("ab", 32) + " "
	manyImages := strings.Repeat(unit, 2048/len(unit))
	manyImages += strings.Repeat("x", 2048-len(manyImages))
	for name, text := range map[string]string{
		"plain":    strings.Repeat("x", 2048),
		"userinfo": "https://" + strings.Repeat("@", 2030) + "proxy.test",
		"cut":      strings.Repeat("@", 2047) + "x",
		"keys":     strings.Repeat("token ", 341) + "xx",
		"pinned":   manyImages,
	} {
		b.Run(name, func(b *testing.B) {
			for b.Loop() {
				redact(text, name == "cut")
			}
			if b.Elapsed()/time.Duration(b.N) >= time.Millisecond {
				b.Fatal("redacting 2 KiB exceeded one millisecond per call")
			}
		})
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
