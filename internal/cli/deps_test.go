package cli

import (
	"bytes"
	"context"
	"crypto/sha256"
	"crypto/sha512"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"sync/atomic"
	"testing"

	"github.com/google/go-containerregistry/pkg/authn"
	"github.com/llbbl/upkeep-oci/internal/deps"
	"github.com/llbbl/upkeep-oci/internal/golden"
	"github.com/llbbl/upkeep-oci/internal/output"
	"github.com/llbbl/upkeep-oci/internal/registry"
)

type anonymousKeychain struct{}

func (anonymousKeychain) Resolve(authn.Resource) (authn.Authenticator, error) {
	return authn.Anonymous, nil
}

type noQueryRegistry struct{ t *testing.T }

func (r noQueryRegistry) ListTags(context.Context, string) ([]string, error) {
	r.t.Error("unexpected registry tag query")
	return nil, registry.ErrInvalid
}

func (r noQueryRegistry) Digest(context.Context, string) (string, error) {
	r.t.Error("unexpected registry digest query")
	return "", registry.ErrInvalid
}

func noDepsRegistry(t *testing.T) func() deps.Registry {
	return func() deps.Registry { return noQueryRegistry{t: t} }
}

func depsRegistry(t *testing.T, handler http.HandlerFunc) (string, func() deps.Registry) {
	t.Helper()
	server := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path == "/v2/" {
			w.WriteHeader(http.StatusOK)
			return
		}
		handler(w, r)
	}))
	t.Cleanup(server.Close)
	return strings.TrimPrefix(server.URL, "https://"), func() deps.Registry {
		return registry.New(registry.Options{Transport: server.Client().Transport, Keychain: anonymousKeychain{}})
	}
}

func runDeps(newRegistry func() deps.Registry, args ...string) (int, string, string) {
	var stdout, stderr bytes.Buffer
	status := runWithServices(append([]string{"deps"}, args...), output.New(&stdout, &stderr), fakeTools, newRegistry)
	return status, stdout.String(), stderr.String()
}

func decodeDeps(t *testing.T, text string) deps.Report {
	t.Helper()
	var report deps.Report
	decoder := json.NewDecoder(strings.NewReader(text))
	if err := decoder.Decode(&report); err != nil {
		t.Fatalf("invalid report %q: %v", text, err)
	}
	var extra any
	if err := decoder.Decode(&extra); err != io.EOF {
		t.Fatalf("stdout has trailing content: %v", err)
	}
	return report
}

func writeDepsSource(t *testing.T, name, content string) {
	t.Helper()
	if err := os.WriteFile(name, []byte(content), 0600); err != nil {
		t.Fatal(err)
	}
}

func TestDepsGolden(t *testing.T) {
	for _, mode := range []string{"json", "human"} {
		t.Run(mode, func(t *testing.T) {
			var listings, digests atomic.Int32
			host, client := depsRegistry(t, func(w http.ResponseWriter, r *http.Request) {
				if strings.Contains(r.URL.Path, "/manifests/") {
					digests.Add(1)
					w.Header().Set("Docker-Content-Digest", "sha256:"+strings.Repeat("b", 64))
					return
				}
				listings.Add(1)
				tags := map[string][]string{
					"postgres": {"1.0", "2.0"}, "patch": {"1.0.1"}, "minor": {"1.1"},
					"variant": {"1-alpine3.21", "99-bookworm"}, "current": {"1", "9\x1b[2J"},
				}
				repo := strings.TrimSuffix(strings.TrimPrefix(r.URL.Path, "/v2/"), "/tags/list")
				_ = json.NewEncoder(w).Encode(map[string]any{"tags": tags[repo]})
			})
			goldenPath, err := filepath.Abs(filepath.Join("testdata", "deps-"+mode+".golden"))
			if err != nil {
				t.Fatal(err)
			}
			fixtures := map[string][]byte{}
			for _, file := range []string{"Dockerfile", "compose.yaml"} {
				data, err := os.ReadFile(filepath.Join("testdata", "deps-repository", file))
				if err != nil {
					t.Fatal(err)
				}
				fixtures[file] = data
			}
			t.Chdir(tempDetectDir(t))
			for file, data := range fixtures {
				writeDepsSource(t, file, strings.ReplaceAll(string(data), "__REGISTRY__", host))
			}
			args := []string{}
			if mode == "json" {
				args = append(args, "--json")
			}
			status, stdout, stderr := runDeps(client, args...)
			if status != 0 || stderr != "" || listings.Load() != 5 || digests.Load() != 1 {
				t.Fatalf("status=%d stdout=%q stderr=%q listings=%d digests=%d", status, stdout, stderr, listings.Load(), digests.Load())
			}
			if mode == "json" {
				report := decodeDeps(t, stdout)
				if report.SchemaVersion != 1 || !report.Complete || report.Summary != (deps.Summary{Total: 8, Checked: 5, Outdated: 4, Major: 1, Minor: 1, Patch: 1, Variant: 1}) {
					t.Fatalf("report=%+v", report)
				}
			}
			golden.Compare(t, goldenPath, []byte(strings.ReplaceAll(stdout, host, "registry.test")))
		})
	}
}

func TestDepsGate(t *testing.T) {
	for _, threshold := range []string{"", "major", "minor", "patch"} {
		for _, candidate := range []string{"1.0.0", "1.0.1", "1.1.0", "2.0.0"} {
			t.Run(threshold+"/"+candidate, func(t *testing.T) {
				host, client := depsRegistry(t, func(w http.ResponseWriter, _ *http.Request) {
					_ = json.NewEncoder(w).Encode(map[string]any{"tags": []string{candidate}})
				})
				t.Chdir(tempDetectDir(t))
				writeDepsSource(t, "Dockerfile", "FROM "+host+"/app:1.0.0\n")
				args := []string{"--json"}
				if threshold != "" {
					args = append(args, "--fail-on-outdated", threshold)
				}
				status, stdout, stderr := runDeps(client, args...)
				report := decodeDeps(t, stdout)
				want := threshold != "" && (candidate == "2.0.0" || threshold != "major" && candidate == "1.1.0" || threshold == "patch" && candidate == "1.0.1")
				if want {
					if status != 1 || decodeDocument(t, stderr)["code"] != "command_failed" {
						t.Fatalf("status=%d stderr=%q", status, stderr)
					}
				} else if status != 0 || stderr != "" {
					t.Fatalf("status=%d stderr=%q", status, stderr)
				}
				_, ungated, _ := runDeps(client, "--json")
				if stdout != ungated || !report.Complete || len(report.Images) != 1 || report.Images[0].Latest != candidate {
					t.Fatalf("gate changed report: %q vs %q", stdout, ungated)
				}
			})
		}
	}
}

func TestDepsInvalidArguments(t *testing.T) {
	t.Chdir(tempDetectDir(t))
	for _, args := range [][]string{
		{"--fail-on-outdated", "variant", "--json"}, {"--fail-on-outdated=", "--json"},
		{"--fail-on-outdated", "MAJOR", "--json"}, {"--fail-on-outdated", "high", "--json"},
		{"absent", "--json"}, {"--file", "absent", "--json"}, {"--file=", "--json"},
		{"--file", "../outside", "--json"}, {".", "extra", "--json"},
	} {
		status, stdout, stderr := runDeps(func() deps.Registry { t.Fatal("registry constructed for rejected arguments"); return nil }, args...)
		value := decodeDocument(t, stderr)
		if status != 2 || stdout != "" || value["code"] != "invalid_arguments" || !strings.Contains(value["message"], "Usage:") {
			t.Fatalf("args=%v status=%d stdout=%q stderr=%q", args, status, stdout, stderr)
		}
	}
}

func TestDepsFailures(t *testing.T) {
	for _, mode := range []string{"json", "human"} {
		for _, partial := range []bool{false, true} {
			t.Run(mode+"/"+map[bool]string{false: "all", true: "partial"}[partial], func(t *testing.T) {
				host, client := depsRegistry(t, func(w http.ResponseWriter, r *http.Request) {
					if strings.Contains(r.URL.Path, "/good/") {
						_, _ = io.WriteString(w, `{"tags":["2"]}`)
						return
					}
					w.WriteHeader(http.StatusUnauthorized)
				})
				t.Chdir(tempDetectDir(t))
				content := "FROM " + host + "/bad:1\n"
				if partial {
					content += "FROM " + host + "/good:1\n"
				}
				writeDepsSource(t, "Dockerfile", content)
				args := []string{}
				if mode == "json" {
					args = append(args, "--json")
				}
				if !partial {
					args = append(args, "--verbose")
				}
				status, stdout, stderr := runDeps(client, args...)
				if partial {
					if status != 0 || stderr != "" {
						t.Fatalf("status=%d stderr=%q", status, stderr)
					}
				} else if status != 1 || !strings.Contains(stderr, "no image freshness measurements") {
					t.Fatalf("status=%d stderr=%q", status, stderr)
				}
				if mode == "json" {
					report := decodeDeps(t, stdout)
					if report.Complete || len(report.Unavailable) != 1 || report.Unavailable[0].Reason != "registry_unauthorized" || report.Summary.Checked != map[bool]int{false: 0, true: 1}[partial] {
						t.Fatalf("report=%+v", report)
					}
					if !partial && decodeDocument(t, stderr)["code"] != "command_failed" {
						t.Fatalf("stderr=%q", stderr)
					}
				} else if !strings.Contains(stdout, "Unavailable:") || !strings.Contains(stdout, "registry_unauthorized") {
					t.Fatalf("stdout=%q", stdout)
				}
			})
		}
	}
}

func TestDepsEmptyAndSkipped(t *testing.T) {
	t.Chdir(tempDetectDir(t))
	for _, content := range []string{"", "ARG VERSION\nFROM app:${VERSION}\nFROM app:latest\n"} {
		if content != "" {
			writeDepsSource(t, "Dockerfile", content)
		}
		status, stdout, stderr := runDeps(noDepsRegistry(t), "--json")
		report := decodeDeps(t, stdout)
		if status != 0 || stderr != "" || !report.Complete || report.Summary.Checked != 0 || !strings.Contains(stdout, `"images":[]`) || !strings.Contains(stdout, `"digest_drift":[]`) || !strings.Contains(stdout, `"unavailable":[]`) {
			t.Fatalf("status=%d stdout=%q stderr=%q", status, stdout, stderr)
		}
	}
}

func TestDepsEmptyImageExpressions(t *testing.T) {
	t.Chdir(tempDetectDir(t))
	writeDepsSource(t, "Dockerfile", "FROM scratch\n")
	writeDepsSource(t, "compose.yaml", "services:\n  one:\n    image: ${IMAGE:-}\n    build: .\n  two:\n    image: ${OTHER:-}\n    build: .\n")
	status, stdout, stderr := runDeps(noDepsRegistry(t), "--json")
	report := decodeDeps(t, stdout)
	if status != 0 || stderr != "" || !report.Complete || report.Summary.Total != 2 || len(report.Unresolved) != 2 {
		t.Fatalf("status=%d report=%+v stderr=%q", status, report, stderr)
	}
	for i, expression := range []string{"${IMAGE:-}", "${OTHER:-}"} {
		if report.Unresolved[i].Image != expression || !strings.Contains(report.Unresolved[i].Reason, "empty image name") || report.Unresolved[i].Locations[0].File != "compose.yaml" {
			t.Fatalf("unresolved=%+v", report.Unresolved)
		}
	}
}

func TestDepsDigestAlgorithmMismatch(t *testing.T) {
	manifest := []byte(`{"schemaVersion":2}`)
	pinned, current := fmt.Sprintf("sha512:%x", sha512.Sum512(manifest)), fmt.Sprintf("sha256:%x", sha256.Sum256(manifest))
	host, client := depsRegistry(t, func(w http.ResponseWriter, r *http.Request) {
		if strings.Contains(r.URL.Path, "/manifests/") {
			w.Header().Set("Docker-Content-Digest", current)
			return
		}
		_, _ = io.WriteString(w, `{"tags":["1"]}`)
	})
	t.Chdir(tempDetectDir(t))
	writeDepsSource(t, "Dockerfile", "FROM "+host+"/app:1@"+pinned+"\n")
	status, stdout, stderr := runDeps(client, "--json")
	report := decodeDeps(t, stdout)
	if status != 0 || stderr != "" || report.Complete || report.Summary.Checked != 1 || len(report.Images) != 1 || len(report.DigestDrift) != 0 || len(report.Unavailable) != 1 || report.Unavailable[0].Reason != "digest_algorithm_mismatch" {
		t.Fatalf("status=%d report=%+v stderr=%q", status, report, stderr)
	}
}

func TestDepsExplicitAndGaps(t *testing.T) {
	host, client := depsRegistry(t, func(w http.ResponseWriter, _ *http.Request) { _, _ = io.WriteString(w, `{"tags":["1"]}`) })
	t.Chdir(tempDetectDir(t))
	writeDepsSource(t, "recipe", "FROM "+host+"/app:1\n")
	writeDepsSource(t, "Dockerfile.bad", "FROM\n")
	for _, args := range [][]string{{"--file", "recipe"}, {"recipe"}, {"--file", "recipe", "--file", "Dockerfile.bad"}} {
		status, stdout, stderr := runDeps(client, append(args, "--json")...)
		report := decodeDeps(t, stdout)
		if status != 0 || stderr != "" || report.Summary.Checked != 1 || report.Images[0].Locations[0] != (output.Location{File: "recipe", Line: 1}) {
			t.Fatalf("status=%d report=%+v stderr=%q", status, report, stderr)
		}
		if len(args) == 4 && (report.Complete || len(report.Unavailable) != 1 || report.Unavailable[0].Reason != "parse_failed") {
			t.Fatalf("report=%+v", report)
		}
	}
	outside := filepath.Join(tempDetectDir(t), "outside")
	writeDepsSource(t, outside, "FROM private:1\n")
	if err := os.Symlink(outside, "Dockerfile.link"); err != nil {
		t.Fatal(err)
	}
	status, stdout, stderr := runDeps(client, "--file", "recipe", "--file", "Dockerfile.link", "--json")
	report := decodeDeps(t, stdout)
	if status != 0 || stderr != "" || report.Complete || len(report.Unavailable) != 1 || report.Unavailable[0].Reason != "outside_root" {
		t.Fatalf("status=%d report=%+v stderr=%q", status, report, stderr)
	}
}

func TestDepsRunFailure(t *testing.T) {
	t.Chdir(tempDetectDir(t))
	outside := filepath.Join(tempDetectDir(t), "ignore")
	writeDepsSource(t, outside, "*\n")
	if err := os.Symlink(outside, ".gitignore"); err != nil {
		t.Fatal(err)
	}
	status, stdout, stderr := runDeps(noDepsRegistry(t), "--json")
	if status != 1 || stdout != "" || decodeDocument(t, stderr)["code"] != "command_failed" {
		t.Fatalf("status=%d stdout=%q stderr=%q", status, stdout, stderr)
	}
}

type depsShortWriter struct{}

func (depsShortWriter) Write(p []byte) (int, error) { return len(p) - 1, nil }

func TestDepsWriteFailure(t *testing.T) {
	for _, mode := range []string{"json", "human"} {
		for _, w := range []io.Writer{failingWriter{}, depsShortWriter{}} {
			args := []string{"deps", tempDetectDir(t)}
			if mode == "json" {
				args = append(args, "--json")
			}
			var stderr bytes.Buffer
			status := runWithServices(args, output.New(w, &stderr), fakeTools, noDepsRegistry(t))
			if status != 1 || (!strings.Contains(stderr.String(), "write failed") && !strings.Contains(stderr.String(), "short write")) {
				t.Fatalf("status=%d stderr=%q", status, stderr.String())
			}
		}
	}
}

func TestDepsFlagJSONBoundary(t *testing.T) {
	t.Chdir(tempDetectDir(t))
	for _, flag := range []string{"--file", "--fail-on-outdated"} {
		for _, prefix := range [][]string{nil, {"--unknown"}} {
			status, stdout, stderr := runDeps(noDepsRegistry(t), append(append([]string{}, prefix...), flag, "--json")...)
			if status != 2 || stdout != "" || strings.HasPrefix(stderr, "{") {
				t.Fatalf("status=%d stdout=%q stderr=%q", status, stdout, stderr)
			}
		}
	}
}

func TestDepsPrintable(t *testing.T) {
	unsafe := "tag\x1b[2J\t\u202e"
	report := deps.Report{
		ReportHeader: output.NewReportHeader(false, output.Unavailable{What: unsafe, Reason: unsafe, Detail: unsafe}),
		Images:       []deps.Image{{Image: unsafe, Current: unsafe, Latest: unsafe, UpdateType: "major", Note: unsafe, VariantVersionChange: &deps.VariantChange{From: unsafe, To: unsafe}}},
		DigestDrift:  []deps.DigestDrift{{Image: unsafe, Current: unsafe, Latest: unsafe}},
		Unversioned:  []deps.Skipped{{Image: unsafe, Reason: unsafe}}, Unresolved: []deps.Skipped{{Image: unsafe, Reason: unsafe}},
	}
	var stdout bytes.Buffer
	if err := writeDeps(&stdout, report); err != nil {
		t.Fatal(err)
	}
	if strings.ContainsAny(stdout.String(), "\x1b\t\u202e") || strings.Count(stdout.String(), `\u001b`) != 16 {
		t.Fatalf("unsafe output=%q", stdout.String())
	}
	t.Chdir(tempDetectDir(t))
	writeDepsSource(t, "Dockerfile", "FROM app:1\x1b[2J\n")
	status, human, stderr := runDeps(noDepsRegistry(t))
	if status != 1 || strings.ContainsRune(human+stderr, '\x1b') || !strings.Contains(human, `\u001b`) {
		t.Fatalf("status=%d stdout=%q stderr=%q", status, human, stderr)
	}
}

func TestDepsUnresolvedSpellingsOfOneImage(t *testing.T) {
	t.Chdir(tempDetectDir(t))
	writeDepsSource(t, "Dockerfile", "ARG BASE=alpine:3.20\nFROM --platform=$PLATFORM $BASE AS first\nFROM --platform=$PLATFORM alpine:3.20 AS second\n")
	status, stdout, stderr := runDeps(noDepsRegistry(t), "--json")
	report := decodeDeps(t, stdout)
	if status != 0 || stderr != "" || report.Summary.Total != 1 || len(report.Unresolved) != 1 || report.Unresolved[0].Image != "alpine:3.20" || len(report.Unresolved[0].Locations) != 2 {
		t.Fatalf("status=%d report=%+v stderr=%q", status, report, stderr)
	}
}

func TestDepsCredentialHelpers(t *testing.T) {
	if os.Getenv("UPKEEP_TEST_HELPER_CHILD") == "1" {
		status := runWithServices([]string{"deps", "--json"}, output.New(os.Stdout, os.Stderr), fakeTools,
			func() deps.Registry { return registry.New(registry.Options{}) })
		os.Exit(status)
	}
	documentation, err := os.ReadFile("../../docs/commands.md")
	if err != nil || strings.Contains(string(documentation), "helpers write their own messages directly to stderr") || !strings.Contains(string(documentation), "Credential helper failures appear as `registry_credential_helper`") {
		t.Fatal("credential helper documentation is missing or still describes stderr leakage")
	}
	const helperSecret = "synthetic-helper-secret-34"
	for _, scenario := range []string{"success", "failure", "partial-failure", "not-found", "invalid-stdout"} {
		t.Run(scenario, func(t *testing.T) {
			dir := t.TempDir()
			for _, key := range []string{"HOME", "DOCKER_CONFIG", "REGISTRY_AUTH_FILE", "XDG_RUNTIME_DIR", "XDG_CONFIG_HOME"} {
				t.Setenv(key, filepath.Join(dir, key))
			}
			t.Setenv("DOCKER_AUTH_CONFIG", "")
			t.Setenv("PATH", dir)
			t.Setenv("UPKEEP_TEST_HELPER_CHILD", "1")
			var authenticated, anonymous atomic.Int32
			server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				if r.URL.Path == "/v2/" {
					w.Header().Set("WWW-Authenticate", `Basic realm="test"`)
					w.WriteHeader(http.StatusUnauthorized)
					return
				}
				user, password, ok := r.BasicAuth()
				if ok && user == "tester" && password == helperSecret {
					authenticated.Add(1)
				} else if r.Header.Get("Authorization") == "" {
					anonymous.Add(1)
				} else {
					t.Error("registry received unexpected credentials")
				}
				_, _ = io.WriteString(w, `{"tags":["1","2"]}`)
			}))
			defer server.Close()
			host := strings.TrimPrefix(server.URL, "http://")
			if err := os.MkdirAll(os.Getenv("DOCKER_CONFIG"), 0700); err != nil {
				t.Fatal(err)
			}
			writeDepsSource(t, filepath.Join(os.Getenv("DOCKER_CONFIG"), "config.json"), `{"credHelpers":{"`+host+`":"noisy"}}`)
			script := "#!/bin/sh\nprintf '%s' '" + strings.Repeat("x", 3000) + "message' >&2\nprintf '\\033\\t' >&2\n"
			switch scenario {
			case "success":
				script += `printf '%s' '{"Username":"tester","Secret":"` + helperSecret + `"}'`
			case "not-found":
				script += `printf '%s' 'credentials not found in native keychain'; exit 1`
			default:
				script += `printf '%s' '` + helperSecret + `'`
				if scenario != "invalid-stdout" {
					script += "; exit 1"
				}
			}
			if err := os.WriteFile(filepath.Join(dir, "docker-credential-noisy"), []byte(script), 0700); err != nil {
				t.Fatal(err)
			}
			content := "FROM " + host + "/app:1\n"
			if scenario == "partial-failure" {
				content += "FROM " + strings.Replace(host, "127.0.0.1", "localhost", 1) + "/good:1\n"
			}
			writeDepsSource(t, filepath.Join(dir, "Dockerfile"), content)
			executable, err := os.Executable()
			if err != nil {
				t.Fatal(err)
			}
			cmd := exec.CommandContext(t.Context(), executable, "-test.run=^TestDepsCredentialHelpers$")
			cmd.Dir = dir
			var stdout, stderr bytes.Buffer
			cmd.Stdout, cmd.Stderr = &stdout, &stderr
			err = cmd.Run()
			failed := scenario == "failure" || scenario == "partial-failure" || scenario == "invalid-stdout"
			wantStatus := 0
			if failed && scenario != "partial-failure" {
				wantStatus = 1
			}
			if cmd.ProcessState == nil || cmd.ProcessState.ExitCode() != wantStatus || (wantStatus == 0 && err != nil) {
				t.Fatalf("child returned wrong status: %v", err)
			}
			if strings.Contains(stdout.String()+stderr.String(), helperSecret) {
				t.Fatal("helper secret leaked to command output")
			}
			if wantStatus == 0 {
				if stderr.Len() != 0 {
					t.Fatal("helper output reached stderr")
				}
			} else if decodeDocument(t, stderr.String())["code"] != "command_failed" {
				t.Fatal("stderr is not the usual error object")
			}
			report := decodeDeps(t, stdout.String())
			if failed {
				if report.Complete || len(report.Unavailable) != 1 || report.Unavailable[0].Reason != "registry_credential_helper" {
					t.Fatalf("missing helper failure: %+v", report.Unavailable)
				}
				detail := report.Unavailable[0].Detail
				prefix := "list tags: docker-credential-noisy: "
				wantTail := strings.Repeat("x", 2048-len("message\x1b\t")) + `message\u001b\u0009`
				if detail != prefix+wantTail || strings.ContainsAny(detail, "\x1b\t") {
					t.Fatal("helper detail is not the escaped 2 KiB tail")
				}
			} else if !report.Complete || report.Summary.Checked != 1 {
				t.Fatal("helper success or not-found resolution failed")
			}
			if scenario == "success" && authenticated.Load() != 1 {
				t.Fatal("helper credentials did not reach the registry")
			}
			if scenario == "not-found" && (anonymous.Load() != 1 || authenticated.Load() != 0) {
				t.Fatal("not-found resolution was not anonymous")
			}
			if scenario == "partial-failure" && (anonymous.Load() != 1 || authenticated.Load() != 0 || report.Summary.Checked != 1) {
				t.Fatal("unmapped registry did not remain anonymous")
			}
		})
	}
}
