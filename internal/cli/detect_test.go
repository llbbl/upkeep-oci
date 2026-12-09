package cli

import (
	"bytes"
	"encoding/json"
	"io"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/llbbl/upkeep-oci/internal/discover"
	"github.com/llbbl/upkeep-oci/internal/golden"
	"github.com/llbbl/upkeep-oci/internal/output"
	"github.com/llbbl/upkeep-oci/internal/tools"
)

func tempDetectDir(t *testing.T) string {
	t.Helper()
	path, err := filepath.EvalSymlinks(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	return path
}

func fakeTools() tools.Result {
	return tools.Result{Docker: tools.Tool{Present: true, Version: "Docker version 29.0.0"}, Trivy: tools.Tool{Present: true}}
}

func runDetect(args ...string) (int, string, string) {
	var stdout, stderr bytes.Buffer
	status := runWithTools(append([]string{"detect"}, args...), output.New(&stdout, &stderr), fakeTools)
	return status, stdout.String(), stderr.String()
}

func decodeDetect(t *testing.T, text string) detectReport {
	t.Helper()
	var report detectReport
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

func TestDetectGolden(t *testing.T) {
	for _, mode := range []string{"json", "human"} {
		t.Run(mode, func(t *testing.T) {
			t.Chdir(filepath.Join("testdata", "repository"))
			var flags []string
			if mode == "json" {
				flags = []string{"--json"}
			}
			status, stdout, stderr := runDetect(flags...)
			if status != 0 || stderr != "" {
				t.Fatalf("status=%d stderr=%q", status, stderr)
			}
			if mode == "json" {
				report := decodeDetect(t, stdout)
				if !report.Complete || len(report.Files) != 3 || len(report.Images) != 5 {
					t.Fatalf("report=%+v", report)
				}
			}
			golden.Compare(t, filepath.Join("..", "detect-"+mode+".golden"), []byte(stdout))
		})
	}
}

func TestDetectEmpty(t *testing.T) {
	t.Chdir(tempDetectDir(t))
	status, stdout, stderr := runDetect("--json")
	report := decodeDetect(t, stdout)
	if status != 0 || stderr != "" || !report.Complete || report.SchemaVersion != 1 || len(report.Files) != 0 || len(report.Images) != 0 || !strings.Contains(stdout, `"files":[]`) || !strings.Contains(stdout, `"images":[]`) || !strings.Contains(stdout, `"unavailable":[]`) {
		t.Fatalf("status=%d stdout=%q stderr=%q", status, stdout, stderr)
	}
}

func TestDetectPartial(t *testing.T) {
	t.Chdir(tempDetectDir(t))
	for name, content := range map[string]string{"Dockerfile": "FROM alpine:3\n", "Dockerfile.bad": "FROM\n", "compose.bad.yaml": "services: [\n"} {
		if err := os.WriteFile(name, []byte(content), 0600); err != nil {
			t.Fatal(err)
		}
	}
	status, stdout, stderr := runDetect("--json")
	report := decodeDetect(t, stdout)
	if status != 0 || stderr != "" || report.Complete || len(report.Images) != 1 || report.Images[0].Image != "alpine:3" || len(report.Unavailable) != 2 {
		t.Fatalf("status=%d report=%+v stderr=%q", status, report, stderr)
	}
	for _, gap := range report.Unavailable {
		if gap.Reason != "parse_failed" || (gap.What != "Dockerfile.bad" && gap.What != "compose.bad.yaml") {
			t.Fatalf("gap=%+v", gap)
		}
	}
}

func TestDetectInvalidArguments(t *testing.T) {
	t.Chdir(tempDetectDir(t))
	for _, args := range [][]string{{"absent", "--json"}, {"--file", "missing", "--json"}, {"--file=", "--json"}, {"--file", "../outside", "--json"}, {".", "extra", "--json"}} {
		status, stdout, stderr := runDetect(args...)
		value := decodeDocument(t, stderr)
		if status != 2 || stdout != "" || value["code"] != "invalid_arguments" {
			t.Fatalf("args=%v status=%d stdout=%q stderr=%q", args, status, stdout, stderr)
		}
	}
}

func TestDetectExplicit(t *testing.T) {
	t.Chdir(filepath.Join("testdata", "repository"))
	status, stdout, stderr := runDetect("--file", "Dockerfile", "--file", "app/release.recipe", "--json")
	report := decodeDetect(t, stdout)
	if status != 0 || stderr != "" || len(report.Files) != 2 || len(report.Images) != 3 {
		t.Fatalf("status=%d report=%+v stderr=%q", status, report, stderr)
	}
	status, stdout, stderr = runDetect("Dockerfile", "--json")
	report = decodeDetect(t, stdout)
	if status != 0 || stderr != "" || len(report.Files) != 1 || len(report.Images) != 3 {
		t.Fatalf("status=%d report=%+v stderr=%q", status, report, stderr)
	}
}

func TestDetectUnsafeFiles(t *testing.T) {
	t.Chdir(tempDetectDir(t))
	outside := filepath.Join(tempDetectDir(t), "secret")
	if err := os.WriteFile(outside, []byte("FROM secret\n"), 0600); err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink(outside, "Dockerfile.link"); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile("Containerfile", []byte(strings.Repeat("x", discover.MaxFileSize+1)), 0600); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile("Dockerfile", []byte("FROM alpine:3\n"), 0600); err != nil {
		t.Fatal(err)
	}
	status, stdout, stderr := runDetect("--json")
	report := decodeDetect(t, stdout)
	if status != 0 || stderr != "" || report.Complete || len(report.Unavailable) != 2 || len(report.Images) != 1 || report.Unavailable[0].Reason != "file_too_large" || report.Unavailable[1].Reason != "outside_root" {
		t.Fatalf("status=%d report=%+v stderr=%q", status, report, stderr)
	}
}

func TestDetectRunFailure(t *testing.T) {
	root := tempDetectDir(t)
	outside := filepath.Join(tempDetectDir(t), "ignore")
	if err := os.WriteFile(outside, []byte("*\n"), 0600); err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink(outside, filepath.Join(root, ".gitignore")); err != nil {
		t.Fatal(err)
	}
	status, stdout, stderr := runDetect(root, "--json", "--verbose")
	value := decodeDocument(t, stderr)
	if status != 1 || stdout != "" || value["code"] != "command_failed" {
		t.Fatalf("status=%d stdout=%q stderr=%q", status, stdout, stderr)
	}
}

func TestDetectWriteFailure(t *testing.T) {
	for _, mode := range []string{"json", "human"} {
		t.Run(mode, func(t *testing.T) {
			args := []string{"detect", tempDetectDir(t)}
			if mode == "json" {
				args = append(args, "--json")
			}
			var stderr bytes.Buffer
			status := runWithTools(args, output.New(failingWriter{}, &stderr), fakeTools)
			if status != 1 || !strings.Contains(stderr.String(), "write failed") {
				t.Fatalf("status=%d stderr=%q", status, stderr.String())
			}
		})
	}
}

func TestDetectFileJSONBoundary(t *testing.T) {
	t.Chdir(tempDetectDir(t))
	for _, args := range [][]string{{"--file", "--json"}, {"--unknown", "--file", "--json"}} {
		status, stdout, stderr := runDetect(args...)
		if status != 2 || stdout != "" || strings.HasPrefix(stderr, "{") {
			t.Fatalf("status=%d stdout=%q stderr=%q", status, stdout, stderr)
		}
	}
}

func TestUnknownFileFlagJSON(t *testing.T) {
	for _, command := range []string{"version", "deps", "lint", "audit", ""} {
		t.Run(command, func(t *testing.T) {
			args := []string{"--file", "--json"}
			if command != "" {
				args = append([]string{command}, args...)
			}
			status, stdout, stderr := run(args...)
			value := decodeDocument(t, stderr)
			if status != 2 || stdout != "" || value["code"] != "invalid_arguments" {
				t.Fatalf("status=%d stdout=%q stderr=%q", status, stdout, stderr)
			}
		})
	}
}

func TestDetectLiteralPaths(t *testing.T) {
	t.Chdir(tempDetectDir(t))
	if err := os.WriteFile("Dockerfile", []byte("FROM alpine\n"), 0600); err != nil {
		t.Fatal(err)
	}
	for _, args := range [][]string{{"--file", "missing/../Dockerfile", "--json"}, {"Dockerfile/child", "--json"}, {"missing/../", "--json"}} {
		status, stdout, stderr := runDetect(args...)
		value := decodeDocument(t, stderr)
		if status != 2 || stdout != "" || value["code"] != "invalid_arguments" {
			t.Fatalf("args=%v status=%d stdout=%q stderr=%q", args, status, stdout, stderr)
		}
	}
}

func TestDetectEscapesTerminalControls(t *testing.T) {
	t.Chdir(tempDetectDir(t))
	tab, esc := string(rune(9)), string(rune(27))
	if err := os.WriteFile("Dockerfile.build"+tab+"stage"+esc+"[2J", []byte("FROM alpine"+esc+"[31m:3\n"), 0600); err != nil {
		t.Fatal(err)
	}
	status, stdout, stderr := runDetect()
	if status != 0 || stderr != "" || strings.ContainsAny(stdout, tab+esc) || strings.Count(stdout, "\\u001b") < 3 || !strings.Contains(stdout, "\\u0009") {
		t.Fatalf("status=%d stdout=%q stderr=%q", status, stdout, stderr)
	}
	status, stdout, _ = runDetect("--json")
	report := decodeDetect(t, stdout)
	if status != 0 || len(report.Files) != 1 || !strings.Contains(report.Files[0].Path, tab) {
		t.Fatalf("status=%d report=%+v", status, report)
	}
}

func TestDetectLocationsFromLinkedWorkdir(t *testing.T) {
	root := tempDetectDir(t)
	for name, image := range map[string]string{"checkouts/api": "alpine:3", "checkouts/api-v2": "redis:7"} {
		if err := os.MkdirAll(filepath.Join(root, name), 0700); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(filepath.Join(root, name, "Dockerfile"), []byte("FROM "+image+"\n"), 0600); err != nil {
			t.Fatal(err)
		}
	}
	if err := os.Mkdir(filepath.Join(root, "workspace"), 0700); err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink("../checkouts/api-v2", filepath.Join(root, "workspace", "api")); err != nil {
		t.Fatal(err)
	}
	t.Chdir(filepath.Join(root, "workspace", "api"))
	t.Setenv("PWD", filepath.Join(root, "workspace", "api"))
	for _, tc := range []struct {
		args            []string
		image, location string
	}{
		{[]string{filepath.Join(root, "checkouts", "api")}, "alpine:3", "../api/Dockerfile"},
		{[]string{"../api"}, "alpine:3", "../api/Dockerfile"},
		{[]string{".."}, "", ""},
		{nil, "redis:7", "Dockerfile"},
		{[]string{"--file", "api-v2/Dockerfile", ".."}, "redis:7", "Dockerfile"},
	} {
		status, stdout, stderr := runDetect(append(tc.args, "--json")...)
		if status != 0 {
			t.Fatalf("args=%v status=%d stderr=%q", tc.args, status, stderr)
		}
		report := decodeDetect(t, stdout)
		if tc.image == "" {
			if status != 0 || len(report.Images) != 2 || report.Images[0].Locations[0].File != "../api/Dockerfile" || report.Images[1].Locations[0].File != "Dockerfile" {
				t.Fatalf("args=%v status=%d report=%+v stderr=%q", tc.args, status, report, stderr)
			}
			continue
		}
		if status != 0 || len(report.Images) != 1 || report.Images[0].Image != tc.image || report.Images[0].Locations[0].File != tc.location {
			t.Fatalf("args=%v status=%d report=%+v stderr=%q", tc.args, status, report, stderr)
		}
		data, err := os.ReadFile(report.Images[0].Locations[0].File)
		if err != nil || string(data) != "FROM "+tc.image+"\n" {
			t.Fatalf("args=%v location reads %q, %v", tc.args, data, err)
		}
	}
}
