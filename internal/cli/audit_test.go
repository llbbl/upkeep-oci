package cli

import (
	"bytes"
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/llbbl/upkeep-oci/internal/golden"
	"github.com/llbbl/upkeep-oci/internal/output"
)

func auditFake(t *testing.T) string {
	t.Helper()
	dir := t.TempDir()
	for _, name := range []string{"trivy", "report.json"} {
		data, err := os.ReadFile(filepath.Join("..", "scan", "testdata", name))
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

func auditRepository(t *testing.T, source string) {
	t.Helper()
	t.Chdir(tempDetectDir(t))
	if err := os.WriteFile("Dockerfile", []byte(source), 0600); err != nil {
		t.Fatal(err)
	}
}

func decodeAudit(t *testing.T, text string) auditReport {
	t.Helper()
	var report auditReport
	if err := json.Unmarshal([]byte(text), &report); err != nil {
		t.Fatalf("invalid report %q: %v", text, err)
	}
	return report
}

func TestAuditGolden(t *testing.T) {
	for _, mode := range []string{"json", "human"} {
		t.Run(mode, func(t *testing.T) {
			auditFake(t)
			t.Chdir(filepath.Join("testdata", "repository"))
			args := []string{"audit"}
			if mode == "json" {
				args = append(args, "--json")
			}
			status, stdout, stderr := run(args...)
			if status != 0 || stderr != "" {
				t.Fatalf("status=%d stderr=%q", status, stderr)
			}
			if mode == "json" {
				report := decodeAudit(t, stdout)
				if report.Complete || report.Summary.Total != 20 || len(report.Images) != 4 || len(report.Skipped) != 1 || len(report.Images[0].Locations) != 3 {
					t.Fatalf("report=%+v", report)
				}
			} else if strings.ContainsRune(stdout, '\x1b') || !strings.Contains(stdout, `Title\u001b[31m`) || !strings.Contains(stdout, `odd\u001b[2J`) {
				t.Fatalf("unsafe or missing title: %q", stdout)
			}
			golden.Compare(t, filepath.Join("..", "audit-"+mode+".golden"), []byte(stdout))
		})
	}
}

func TestAuditPartialAndNothingMeasured(t *testing.T) {
	for _, test := range []struct {
		name, source, reason string
		status, scanned      int
	}{
		{"partial", "FROM fail:1\nFROM registry.example/empty:1\n", "scanner_failed", 0, 1},
		{"failure", "FROM fail:1\n", "scanner_failed", 1, 0},
		{"bad-json", "FROM bad:1\n", "scanner_invalid_json", 1, 0},
		{"unresolved", "ARG BASE\nFROM ${BASE}\n", "", 1, 0},
		{"missing", "FROM empty:1\n", "scanner_missing", 1, 0},
		{"unsupported", "FROM empty:1\n", "scanner_unsupported", 1, 0},
		{"parse", "FROM\n", "parse_failed", 1, 0},
	} {
		t.Run(test.name, func(t *testing.T) {
			dir := auditFake(t)
			if test.name == "missing" {
				t.Setenv("PATH", t.TempDir())
			}
			if test.name == "unsupported" {
				if err := os.WriteFile(filepath.Join(dir, "unsupported"), nil, 0600); err != nil {
					t.Fatal(err)
				}
			}
			auditRepository(t, test.source)
			status, stdout, stderr := run("audit", "--json", "--verbose")
			r := decodeAudit(t, stdout)
			count := 0
			for _, image := range r.Images {
				if image.Scanned {
					count++
				}
			}
			if status != test.status || r.Complete || count != test.scanned {
				t.Fatalf("status=%d report=%+v stderr=%s", status, r, stderr)
			}
			if test.reason != "" && (len(r.Unavailable) != 1 || r.Unavailable[0].Reason != test.reason) {
				t.Fatalf("gaps=%+v", r.Unavailable)
			}
			if test.status == 1 {
				diagnostic := decodeDocument(t, stderr)
				if len(diagnostic) != 2 || diagnostic["code"] != "command_failed" {
					t.Fatalf("stderr=%s", stderr)
				}
			}
			if test.name == "unresolved" {
				if len(r.Skipped) != 1 || len(r.Skipped[0].Locations) != 1 {
					t.Fatalf("skipped=%+v", r.Skipped)
				}
				if _, err := os.Stat(filepath.Join(dir, "calls")); !os.IsNotExist(err) {
					t.Fatal("unresolved input started scanner")
				}
			}
		})
	}
}

func TestAuditEmptyAndExplicit(t *testing.T) {
	auditFake(t)
	auditRepository(t, "FROM empty:1\n")
	for _, args := range [][]string{{"audit", "--json"}, {"audit", "Dockerfile", "--json"}, {"audit", ".", "--file", "Dockerfile", "--json"}} {
		status, stdout, stderr := run(args...)
		r := decodeAudit(t, stdout)
		if status != 0 || stderr != "" || !r.Complete || len(r.Images) != 1 || !r.Images[0].Scanned || r.Summary.Total != 0 {
			t.Fatalf("status=%d report=%+v stderr=%s", status, r, stderr)
		}
	}
	if err := os.Remove("Dockerfile"); err != nil {
		t.Fatal(err)
	}
	t.Setenv("PATH", t.TempDir())
	status, stdout, stderr := run("audit", "--json")
	r := decodeAudit(t, stdout)
	if status != 0 || stderr != "" || !r.Complete || len(r.Images) != 0 || len(r.Unavailable) != 0 || len(r.Findings) != 0 {
		t.Fatalf("status=%d report=%+v stderr=%s", status, r, stderr)
	}
}

func TestAuditGate(t *testing.T) {
	dir := auditFake(t)
	auditRepository(t, "FROM alpine:3\n")
	severities := []string{"info", "low", "moderate", "high", "critical"}
	scannerSeverities := []string{"UNKNOWN", "LOW", "MEDIUM", "HIGH", "CRITICAL"}
	for i, threshold := range severities {
		for j, finding := range scannerSeverities {
			t.Run(threshold+"/"+finding, func(t *testing.T) {
				data := fmt.Sprintf(`{"SchemaVersion":2,"ArtifactName":"fixture","Results":[{"Vulnerabilities":[{"VulnerabilityID":"CVE-X","PkgName":"p","Severity":%q}]}]}`, finding)
				if err := os.WriteFile(filepath.Join(dir, "report.json"), []byte(data), 0600); err != nil {
					t.Fatal(err)
				}
				status, stdout, stderr := run("audit", "--json", "--fail-on", threshold)
				r := decodeAudit(t, stdout)
				want := 0
				if j >= i {
					want = 1
				}
				if status != want || r.Summary.Total != 1 {
					t.Fatalf("status=%d want=%d report=%+v stderr=%s", status, want, r, stderr)
				}
				if want == 1 && decodeDocument(t, stderr)["code"] != "command_failed" {
					t.Fatal(stderr)
				}
			})
		}
		status, stdout, stderr := run("audit", "Dockerfile", "--json", "--fail-on", threshold, "--file", "Dockerfile")
		if status != 2 || stdout != "" || decodeDocument(t, stderr)["code"] != "invalid_arguments" {
			t.Fatalf("status=%d stdout=%s stderr=%s", status, stdout, stderr)
		}
	}
	if err := os.WriteFile("Dockerfile", []byte("FROM empty:1\n"), 0600); err != nil {
		t.Fatal(err)
	}
	for _, threshold := range severities {
		status, stdout, stderr := run("audit", "--json", "--fail-on", threshold)
		if status != 0 || stderr != "" || decodeAudit(t, stdout).Summary.Total != 0 {
			t.Fatalf("status=%d stdout=%s stderr=%s", status, stdout, stderr)
		}
	}
}

func TestAuditInvalidArguments(t *testing.T) {
	dir := auditFake(t)
	auditRepository(t, "FROM empty:1\n")
	for _, args := range [][]string{{"--fail-on", "medium"}, {"--fail-on=HIGH"}, {"--fail-on="}, {"--file="}, {"--file", "missing"}, {"--file", "../escape"}, {"absent"}, {".", "extra"}, {"--fail-on", "--json"}} {
		status, stdout, stderr := run(append([]string{"audit", "--json"}, args...)...)
		if status != 2 || stdout != "" || decodeDocument(t, stderr)["code"] != "invalid_arguments" {
			t.Fatalf("args=%q status=%d stdout=%s stderr=%s", args, status, stdout, stderr)
		}
	}
	if _, err := os.Stat(filepath.Join(dir, "calls")); !os.IsNotExist(err) {
		t.Fatal("invalid arguments started scanner")
	}
}

func TestAuditImageLimit(t *testing.T) {
	dir := auditFake(t)
	var source strings.Builder
	for i := range 102 {
		fmt.Fprintf(&source, "FROM registry.example/image%03d:1\n", i)
	}
	auditRepository(t, source.String())
	status, stdout, stderr := run("audit", "--json")
	r := decodeAudit(t, stdout)
	data, err := os.ReadFile(filepath.Join(dir, "scans"))
	if err != nil {
		t.Fatal(err)
	}
	if status != 0 || stderr != "" || r.Complete || len(r.Images) != 102 || len(r.Unavailable) != 2 || strings.Count(string(data), "\n") != 100 || r.Images[100].Scanned || r.Images[101].Scanned {
		t.Fatalf("status=%d report=%+v stderr=%s", status, r, stderr)
	}
	for _, gap := range r.Unavailable {
		if gap.Reason != "image_limit" {
			t.Fatalf("gap=%+v", gap)
		}
	}
}

func TestAuditInvalidReferences(t *testing.T) {
	dir := auditFake(t)
	auditRepository(t, "FROM empty:1\n")
	for _, image := range []string{"alpine:3;touch-x", "-alpine:3", "alpine :3"} {
		data := fmt.Sprintf("services:\n  app:\n    image: %q\n", image)
		if err := os.WriteFile("compose.yaml", []byte(data), 0600); err != nil {
			t.Fatal(err)
		}
		status, stdout, stderr := run("audit", "--file", "compose.yaml", "--json")
		r := decodeAudit(t, stdout)
		if status != 1 || r.Complete || len(r.Unavailable) != 1 || r.Unavailable[0].Reason != "invalid_reference" {
			t.Fatalf("image=%q status=%d report=%+v stderr=%s", image, status, r, stderr)
		}
	}
	if _, err := os.Stat(filepath.Join(dir, "calls")); !os.IsNotExist(err) {
		t.Fatal("invalid references started scanner")
	}
}

func TestAuditWriteFailures(t *testing.T) {
	auditFake(t)
	auditRepository(t, "FROM empty:1\n")
	for _, jsonMode := range []bool{false, true} {
		args := []string{"audit"}
		if jsonMode {
			args = append(args, "--json")
		}
		var stderr bytes.Buffer
		status := Run(args, output.New(failingWriter{}, &stderr))
		if status != 1 {
			t.Fatalf("status=%d stderr=%s", status, stderr.String())
		}
		if jsonMode {
			if value := decodeDocument(t, stderr.String()); value["code"] != "command_failed" || value["message"] != "write failed" {
				t.Fatalf("stderr=%s", stderr.String())
			}
		} else if stderr.String() != "write failed\n" {
			t.Fatalf("stderr=%s", stderr.String())
		}
	}
}

func TestAuditFlagJSONBoundary(t *testing.T) {
	auditFake(t)
	auditRepository(t, "FROM empty:1\n")
	for _, flag := range []string{"--file", "--fail-on"} {
		for _, prefix := range [][]string{{"audit"}, {"audit", "--unknown"}} {
			status, stdout, stderr := run(append(prefix, flag, "--json")...)
			if status != 2 || stdout != "" || strings.HasPrefix(stderr, "{") || !strings.Contains(stderr, "Usage:") {
				t.Fatalf("status=%d stdout=%s stderr=%s", status, stdout, stderr)
			}
		}
	}
}
