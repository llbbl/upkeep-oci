package cli

import (
	"context"
	"encoding/json"
	"os"
	"strings"
	"testing"

	"github.com/llbbl/upkeep-oci/internal/output"
	"github.com/llbbl/upkeep-oci/internal/scan"
)

func TestAuditEmptyInterpolation(t *testing.T) {
	auditFake(t)
	auditRepository(t, "FROM empty:1\n")
	if err := os.WriteFile("compose.yaml", []byte("services:\n  app:\n    image: ${EMPTY:-}\n"), 0600); err != nil {
		t.Fatal(err)
	}
	status, stdout, stderr := run("audit", "--file", "compose.yaml", "--json")
	r := decodeAudit(t, stdout)
	if status != 1 || len(r.Skipped) != 1 || len(r.Unavailable) != 1 || r.Unavailable[0].What != "${EMPTY:-}" || r.Unavailable[0].Detail == "" || decodeDocument(t, stderr)["code"] != "command_failed" {
		t.Fatalf("status=%d report=%+v stderr=%s", status, r, stderr)
	}
}

func TestAuditEmptyGateHelp(t *testing.T) {
	auditFake(t)
	for _, args := range [][]string{{"audit", "--json", "--help", "--fail-on="}, {"audit", "--json", "--fail-on=", "--help"}} {
		status, stdout, stderr := run(args...)
		if status != 2 || stdout != "" || decodeDocument(t, stderr)["code"] != "invalid_arguments" {
			t.Fatalf("status=%d stdout=%s stderr=%s", status, stdout, stderr)
		}
	}
}

func TestAuditUnprobedScanner(t *testing.T) {
	auditFake(t)
	for _, source := range []string{"", "ARG BASE\nFROM ${BASE}\n", "FROM invalid;name\n"} {
		t.Run(source, func(t *testing.T) {
			auditRepository(t, source)
			_, stdout, _ := run("audit", "--json")
			var report struct {
				Scanner map[string]any `json:"scanner"`
			}
			if err := json.Unmarshal([]byte(stdout), &report); err != nil {
				t.Fatal(err)
			}
			if report.Scanner["probed"] != false {
				t.Fatalf("scanner=%+v", report.Scanner)
			}
			_, stdout, _ = run("audit")
			if !strings.Contains(stdout, "Scanner: trivy (not probed)") {
				t.Fatalf("stdout=%s", stdout)
			}
		})
	}
}

type sizedScanner map[string]int

// Scan returns three findings per image whose sizes add up to what the test asks for.
func (s sizedScanner) Scan(_ context.Context, image string) ([]scan.Finding, *scan.Failure) {
	finding := scan.Finding{Image: image, Severity: output.Low}
	finding.Title = strings.Repeat("x", s[image]-3*finding.Size())
	plain := scan.Finding{Image: image, Severity: output.Low}
	return []scan.Finding{plain, finding, plain}, nil
}

func TestAuditFindingLimit(t *testing.T) {
	report := auditReport{Images: []auditedImage{{Image: "a:1"}, {Image: "b:1"}, {Image: "c:1"}, {Image: "d:1"}}}
	// The first two images fill the limit exactly, so neither later image fits.
	sizes := sizedScanner{"a:1": scan.MaxFindingBytes / 2, "b:1": scan.MaxFindingBytes / 2, "c:1": 600, "d:1": 600}
	gaps := scanImages(context.Background(), sizes, &report, nil)
	if len(report.Findings) != 6 || !report.Images[0].Scanned || !report.Images[1].Scanned || report.Images[2].Scanned || report.Images[3].Scanned {
		t.Fatalf("findings=%d images=%+v", len(report.Findings), report.Images)
	}
	if len(gaps) != 2 || gaps[0].What != "c:1" || gaps[0].Reason != "finding_limit" || gaps[1].What != "d:1" {
		t.Fatalf("gaps=%+v", gaps)
	}
}
