package cli

import (
	"bytes"
	"encoding/json"
	"io"
	"os"
	"path/filepath"
	"reflect"
	"strings"
	"testing"

	"github.com/llbbl/upkeep-oci/internal/golden"
	"github.com/llbbl/upkeep-oci/internal/lint"
	"github.com/llbbl/upkeep-oci/internal/output"
	"github.com/llbbl/upkeep-oci/internal/tools"
)

func runLint(args ...string) (int, string, string) {
	var stdout, stderr bytes.Buffer
	status := runWithTools(append([]string{"lint"}, args...), output.New(&stdout, &stderr), func() tools.Result { panic("lint must not probe tools") })
	return status, stdout.String(), stderr.String()
}

func decodeLint(t *testing.T, text string) lint.Report {
	t.Helper()
	var report lint.Report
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

func writeLintFixture(t *testing.T, name, content string) {
	t.Helper()
	if err := os.WriteFile(name, []byte(content), 0600); err != nil {
		t.Fatal(err)
	}
}

func TestLintGolden(t *testing.T) {
	for _, mode := range []string{"json", "human"} {
		t.Run(mode, func(t *testing.T) {
			t.Chdir(filepath.Join("testdata", "repository"))
			var args []string
			if mode == "json" {
				args = append(args, "--json")
			}
			status, stdout, stderr := runLint(args...)
			if status != 0 || stderr != "" {
				t.Fatalf("status=%d stderr=%q", status, stderr)
			}
			golden.Compare(t, filepath.Join("..", "lint-"+mode+".golden"), []byte(stdout))
		})
	}
}

func TestLintNoFindings(t *testing.T) {
	t.Chdir(tempDetectDir(t))
	for _, content := range []string{"", "FROM scratch\nUSER app\n"} {
		if content != "" {
			writeLintFixture(t, "Dockerfile", content)
		}
		status, stdout, stderr := runLint("--json")
		report := decodeLint(t, stdout)
		if status != 0 || stderr != "" || !report.Complete || report.SchemaVersion != 1 || report.Summary != (lint.Summary{}) || len(report.Findings) != 0 || !strings.Contains(stdout, `"findings":[]`) || !strings.Contains(stdout, `"unavailable":[]`) {
			t.Fatalf("status=%d report=%+v stderr=%q", status, report, stderr)
		}
	}
}

func TestLintPartialAndUnavailable(t *testing.T) {
	t.Chdir(tempDetectDir(t))
	writeLintFixture(t, "Dockerfile.bad", "FROM\n")
	writeLintFixture(t, "compose.bad.yaml", "services: [\n")
	status, stdout, stderr := runLint("--json", "--verbose")
	report := decodeLint(t, stdout)
	if status != 1 || report.Complete || len(report.Unavailable) != 2 || decodeDocument(t, stderr)["code"] != "command_failed" {
		t.Fatalf("status=%d report=%+v stderr=%q", status, report, stderr)
	}
	writeLintFixture(t, "Dockerfile", "FROM alpine\n")
	status, stdout, stderr = runLint("--json")
	report = decodeLint(t, stdout)
	if status != 0 || stderr != "" || report.Complete || len(report.Unavailable) != 2 || report.Summary.High != 1 || report.Summary.Total != 2 {
		t.Fatalf("status=%d report=%+v stderr=%q", status, report, stderr)
	}
	for _, gap := range report.Unavailable {
		if gap.Reason != "parse_failed" {
			t.Fatalf("gap=%+v", gap)
		}
	}
}

func TestLintGate(t *testing.T) {
	t.Chdir(tempDetectDir(t))
	for _, threshold := range []string{"critical", "high", "moderate", "low", "info"} {
		t.Run(threshold, func(t *testing.T) {
			for _, content := range []string{"FROM scratch\nUSER app\n", "FROM alpine:latest\n"} {
				writeLintFixture(t, "Dockerfile", content)
				_, baseline, _ := runLint("--json")
				status, stdout, stderr := runLint("--json", "--fail-on", threshold, "--verbose")
				report := decodeLint(t, stdout)
				wantReject := strings.Contains(content, "latest") && threshold != "critical"
				if (status == 1) != wantReject || (status != 0 && status != 1) || stdout != baseline || report.Summary.Total != len(report.Findings) {
					t.Fatalf("status=%d report=%+v stderr=%q", status, report, stderr)
				}
				if wantReject && decodeDocument(t, stderr)["code"] != "command_failed" {
					t.Fatalf("stderr=%q", stderr)
				}
			}
		})
	}
	for _, value := range []string{"medium", "HIGH", "unknown", ""} {
		status, stdout, stderr := runLint("--fail-on="+value, "--json")
		if status != 2 || stdout != "" || decodeDocument(t, stderr)["code"] != "invalid_arguments" {
			t.Fatalf("value=%q status=%d stdout=%q stderr=%q", value, status, stdout, stderr)
		}
	}
}

func TestLintGateAfterLimit(t *testing.T) {
	t.Chdir(tempDetectDir(t))
	writeLintFixture(t, "Dockerfile", "FROM scratch\nUSER app\n"+strings.Repeat("RUN pip install wheel\n", lint.MaxFindingsPerFile)+"ADD https://example.test/app /app\n")
	status, stdout, stderr := runLint("--json", "--fail-on", "moderate")
	report := decodeLint(t, stdout)
	if status != 1 || report.Complete || report.Summary.Total != lint.MaxFindingsPerFile || report.Summary.Moderate != 0 || len(report.Unavailable) != 1 || decodeDocument(t, stderr)["code"] != "command_failed" {
		t.Fatalf("status=%d summary=%+v unavailable=%+v stderr=%q", status, report.Summary, report.Unavailable, stderr)
	}
}

func TestLintFilesAndArguments(t *testing.T) {
	t.Chdir(tempDetectDir(t))
	writeLintFixture(t, "Dockerfile", "FROM scratch\nUSER app\n")
	writeLintFixture(t, "release.recipe", "FROM alpine\n")
	for _, args := range [][]string{{"Dockerfile"}, {"--file", "Dockerfile"}, {"--file", "release.recipe"}} {
		status, stdout, stderr := runLint(append(args, "--json")...)
		report := decodeLint(t, stdout)
		want := 0
		if args[len(args)-1] == "release.recipe" {
			want = 2
		}
		if status != 0 || stderr != "" || report.Summary.Total != want {
			t.Fatalf("args=%v status=%d report=%+v stderr=%q", args, status, report, stderr)
		}
	}
	for _, args := range [][]string{{"missing"}, {"--file", "missing"}, {"--file="}, {".", "extra"}, {"--file", "../outside"}} {
		status, stdout, stderr := runLint(append(args, "--json")...)
		if status != 2 || stdout != "" || decodeDocument(t, stderr)["code"] != "invalid_arguments" {
			t.Fatalf("args=%v status=%d stdout=%q stderr=%q", args, status, stdout, stderr)
		}
	}
	for _, flag := range []string{"--file", "--fail-on"} {
		status, stdout, stderr := runLint("--unknown", flag, "--json")
		if status != 2 || stdout != "" || strings.HasPrefix(stderr, "{") {
			t.Fatalf("flag=%s status=%d stdout=%q stderr=%q", flag, status, stdout, stderr)
		}
	}
}

func TestLintTerminalSafety(t *testing.T) {
	t.Chdir(tempDetectDir(t))
	writeLintFixture(t, "Dockerfile.\x1b[2J", "FROM alpine\x1b[31m:latest\n")
	status, stdout, stderr := runLint()
	if status != 0 || stderr != "" || strings.ContainsRune(stdout, '\x1b') || !strings.Contains(stdout, `\u001b`) {
		t.Fatalf("status=%d stdout=%q stderr=%q", status, stdout, stderr)
	}
}

func TestLintWriteFailure(t *testing.T) {
	for _, mode := range []string{"json", "human", "short"} {
		t.Run(mode, func(t *testing.T) {
			args := []string{"lint", tempDetectDir(t)}
			if mode == "json" {
				args = append(args, "--json")
			}
			var stderr bytes.Buffer
			var writer io.Writer = failingWriter{}
			if mode == "short" {
				writer = lintShortWriter{}
			}
			status := runWithTools(args, output.New(writer, &stderr), fakeTools)
			if status != 1 || (!strings.Contains(stderr.String(), "write failed") && !strings.Contains(stderr.String(), "short write")) {
				t.Fatalf("status=%d stderr=%q", status, stderr.String())
			}
		})
	}
}

type lintShortWriter struct{}

func (lintShortWriter) Write(data []byte) (int, error) { return len(data) - 1, nil }

func TestLintSafeReadsAndLocations(t *testing.T) {
	root := tempDetectDir(t)
	t.Chdir(root)
	writeLintFixture(t, "Dockerfile", "FROM scratch\nUSER app\n")
	if err := os.Mkdir("app", 0700); err != nil {
		t.Fatal(err)
	}
	writeLintFixture(t, "app/Dockerfile", "# upkeep-oci:ignore OCI003\nFROM alpine\n")
	outside := filepath.Join(tempDetectDir(t), "source")
	writeLintFixture(t, outside, "FROM secret\n")
	if err := os.Symlink(outside, "Dockerfile.link"); err != nil {
		t.Fatal(err)
	}
	status, stdout, stderr := runLint("--json")
	report := decodeLint(t, stdout)
	if status != 0 || stderr != "" || report.Complete || len(report.Unavailable) != 1 || report.Unavailable[0].Reason != "outside_root" || report.Summary.Total != 1 || report.Summary.Suppressed != 1 || !reflect.DeepEqual(report.Findings[0].Location, output.Location{File: "app/Dockerfile", Line: 2}) {
		t.Fatalf("status=%d report=%+v stderr=%q", status, report, stderr)
	}
	status, stdout, stderr = runLint("app", "--json")
	report = decodeLint(t, stdout)
	if status != 0 || stderr != "" || !report.Complete || report.Findings[0].File != "app/Dockerfile" || report.Summary.Suppressed != 1 {
		t.Fatalf("status=%d report=%+v stderr=%q", status, report, stderr)
	}
}
