package cli

import (
	"bytes"
	"io"
	"net/http"
	"strings"
	"testing"

	"github.com/llbbl/upkeep-oci/internal/lint"
	"github.com/llbbl/upkeep-oci/internal/output"
)

type gateErrorWriter struct {
	bytes.Buffer
	stdout  *bytes.Buffer
	reports []string
}

func (w *gateErrorWriter) Write(p []byte) (int, error) {
	w.reports = append(w.reports, w.stdout.String())
	return w.Buffer.Write(p)
}

func checkGateResult(t *testing.T, jsonMode bool, wantStatus int, wantMessage string, command func(*output.Output) int) string {
	t.Helper()
	var stdout bytes.Buffer
	stderr := &gateErrorWriter{stdout: &stdout}
	status := command(output.New(&stdout, stderr))
	if status != wantStatus || stdout.Len() == 0 {
		t.Fatalf("status=%d want=%d stdout=%q stderr=%q", status, wantStatus, stdout.String(), stderr.String())
	}
	if wantMessage == "" {
		if stderr.Len() != 0 {
			t.Fatalf("unexpected stderr=%q", stderr.String())
		}
		return stdout.String()
	}
	for _, report := range stderr.reports {
		if report != stdout.String() {
			t.Fatal("diagnostic written before the full report")
		}
	}
	if jsonMode {
		diagnostic := decodeDocument(t, stderr.String())
		if len(diagnostic) != 2 || diagnostic["code"] != "command_failed" || diagnostic["message"] != wantMessage {
			t.Fatalf("stderr=%q", stderr.String())
		}
	} else if stderr.String() != wantMessage+"\n" {
		t.Fatalf("stderr=%q", stderr.String())
	}
	return stdout.String()
}

func TestAuditGateCompleteness(t *testing.T) {
	for _, mode := range []string{"json", "human"} {
		for _, test := range []struct {
			name, source, message string
			gated, complete       bool
			status, images, gaps  int
		}{
			{"partial-gated", "FROM empty:1\nFROM fail:1\n", "audit report is incomplete; --fail-on high could not be evaluated", true, false, 1, 2, 1},
			{"partial-ungated", "FROM empty:1\nFROM fail:1\n", "", false, false, 0, 2, 1},
			{"unresolved-gated", "ARG BASE\nFROM ${BASE}\nFROM empty:1\n", "audit report is incomplete; --fail-on high could not be evaluated", true, false, 1, 1, 1},
			{"complete-clean", "FROM empty:1\n", "", true, true, 0, 1, 0},
			{"complete-finding", "FROM alpine:3\n", "audit rejected by --fail-on high", true, true, 1, 1, 0},
			{"partial-finding", "FROM alpine:3\nFROM fail:1\n", "audit rejected by --fail-on high", true, false, 1, 2, 1},
			{"nothing-measured", "FROM fail:1\n", "no images could be scanned; see the audit report", true, false, 1, 1, 1},
		} {
			t.Run(mode+"/"+test.name, func(t *testing.T) {
				auditFake(t)
				auditRepository(t, test.source)
				args := []string{"audit"}
				if mode == "json" {
					args = append(args, "--json")
				}
				_, baseline, _ := run(args...)
				if test.gated {
					args = append(args, "--fail-on", "high")
				}
				stdout := checkGateResult(t, mode == "json", test.status, test.message, func(out *output.Output) int {
					return Run(args, out)
				})
				if stdout != baseline {
					t.Fatal("gate changed the full report")
				}
				if mode == "json" {
					report := decodeAudit(t, stdout)
					if report.Complete != test.complete || len(report.Images) != test.images || len(report.Unavailable) != test.gaps {
						t.Fatalf("report=%+v", report)
					}
				}
			})
		}
	}
}

func TestLintGateCompleteness(t *testing.T) {
	const clean = "FROM scratch\nUSER app\n"
	for _, mode := range []string{"json", "human"} {
		for _, test := range []struct {
			name, source, message string
			gated, badFile        bool
			status, skipped       int
		}{
			{"partial-gated", clean, "lint report is incomplete; --fail-on high could not be evaluated", true, true, 1, 0},
			{"partial-ungated", clean, "", false, true, 0, 0},
			{"partial-finding", "FROM alpine:latest\nUSER app\n", "lint findings meet --fail-on high", true, true, 1, 0},
			{"limit-low", clean + strings.Repeat("RUN pip install wheel\n", lint.MaxFindingsPerFile+1), "", true, false, 0, 0},
			{"unresolved", "ARG BASE\nFROM ${BASE}\nUSER app\n", "", true, false, 0, 1},
		} {
			t.Run(mode+"/"+test.name, func(t *testing.T) {
				t.Chdir(tempDetectDir(t))
				writeLintFixture(t, "Dockerfile", test.source)
				if test.badFile {
					writeLintFixture(t, "Dockerfile.bad", "FROM\n")
				}
				var args []string
				if mode == "json" {
					args = append(args, "--json")
				}
				_, baseline, _ := runLint(args...)
				if test.gated {
					args = append(args, "--fail-on", "high")
				}
				stdout := checkGateResult(t, mode == "json", test.status, test.message, func(out *output.Output) int {
					return runWithTools(append([]string{"lint"}, args...), out, fakeTools)
				})
				if stdout != baseline {
					t.Fatal("gate changed the full report")
				}
				if mode == "json" {
					report := decodeLint(t, stdout)
					wantGaps := 0
					if test.badFile || test.name == "limit-low" {
						wantGaps = 1
					}
					if report.Complete != (wantGaps == 0) || len(report.Unavailable) != wantGaps || report.Summary.Skipped != test.skipped {
						t.Fatalf("report=%+v", report)
					}
					if test.name == "limit-low" && (report.Unavailable[0].Reason != "finding_limit" || report.Summary.Low != lint.MaxFindingsPerFile || report.Summary.Total != lint.MaxFindingsPerFile) {
						t.Fatalf("summary=%+v gaps=%+v", report.Summary, report.Unavailable)
					}
				}
			})
		}
	}
}

func TestDepsGatePartialCurrent(t *testing.T) {
	host, client := depsRegistry(t, func(w http.ResponseWriter, r *http.Request) {
		if strings.Contains(r.URL.Path, "/good/") {
			_, _ = io.WriteString(w, `{"tags":["1.0.0"]}`)
			return
		}
		w.WriteHeader(http.StatusUnauthorized)
	})
	t.Chdir(tempDetectDir(t))
	writeDepsSource(t, "Dockerfile", "FROM "+host+"/good:1.0.0\nFROM "+host+"/bad:1.0.0\n")
	status, stdout, stderr := runDeps(client, "--json", "--fail-on-outdated", "major")
	report := decodeDeps(t, stdout)
	if status != 0 || stderr != "" || report.Complete || report.Summary.Checked != 1 || report.Summary.Outdated != 0 || len(report.Unavailable) != 1 || report.Unavailable[0].Reason != "registry_unauthorized" || len(report.Images) != 1 || report.Images[0].Latest != "1.0.0" {
		t.Fatalf("status=%d report=%+v stderr=%q", status, report, stderr)
	}
}
