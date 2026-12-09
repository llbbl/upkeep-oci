package cli

import (
	"context"
	"errors"
	"fmt"
	"io"
	"os"
	"os/signal"
	"slices"
	"strings"
	"syscall"

	"github.com/llbbl/upkeep-oci/internal/discover"
	"github.com/llbbl/upkeep-oci/internal/output"
	"github.com/llbbl/upkeep-oci/internal/scan"
	"github.com/spf13/cobra"
)

const maxAuditImages = 100

type auditedImage struct {
	Image     string            `json:"image"`
	Scanned   bool              `json:"scanned"`
	Locations []output.Location `json:"locations"`
}

type skippedImage struct {
	Image     string            `json:"image"`
	Reason    string            `json:"reason"`
	Locations []output.Location `json:"locations"`
}

type auditReport struct {
	output.ReportHeader
	Scanner  scan.Capability        `json:"scanner"`
	Images   []auditedImage         `json:"images"`
	Skipped  []skippedImage         `json:"skipped"`
	Findings []scan.Finding         `json:"findings"`
	Summary  output.SeveritySummary `json:"summary"`
}

func auditCommand(out *output.Output) *cobra.Command {
	var files []string
	var failOn string
	cmd := &cobra.Command{
		Use: "audit [path]", Short: "Audit referenced registry images for vulnerabilities",
		Args: func(cmd *cobra.Command, args []string) error {
			if err := cobra.MaximumNArgs(1)(nil, args); err != nil {
				return err
			}
			if cmd.Flags().Changed("fail-on") && failOn == "" {
				return errors.New("--fail-on requires a severity")
			}
			if failOn != "" {
				_, err := output.ParseSeverity(failOn)
				return err
			}
			return nil
		},
		RunE: func(cmd *cobra.Command, args []string) error {
			root := "."
			if len(args) > 0 {
				root = args[0]
			}
			found, err := discover.Find(root, discover.Options{Files: files})
			if err != nil {
				return err
			}
			defer func() { _ = found.Close() }()
			ctx, stop := signal.NotifyContext(cmd.Context(), os.Interrupt, syscall.SIGTERM)
			defer stop()
			report := collectAudit(ctx, found)
			if out.JSON {
				err = out.WriteReport(report)
			} else {
				err = writeAudit(out.Stdout(), report)
			}
			if err != nil {
				return err
			}
			measured := slices.ContainsFunc(report.Images, func(image auditedImage) bool { return image.Scanned })
			if !measured && (len(report.Images) > 0 || len(report.Skipped) > 0 || len(report.Unavailable) > 0) {
				return errors.New("no images could be scanned; see the audit report")
			}
			if failOn != "" {
				threshold, _ := output.ParseSeverity(failOn)
				for _, finding := range report.Findings {
					if finding.Severity.Rank() >= threshold.Rank() {
						return fmt.Errorf("audit rejected by --fail-on %s", threshold)
					}
				}
				if !report.Complete {
					return fmt.Errorf("audit report is incomplete; --fail-on %s could not be evaluated", threshold)
				}
			}
			return nil
		},
	}
	cmd.Flags().StringArrayVar(&files, "file", nil, "Scan a file relative to path instead of walking (repeatable)")
	cmd.Flags().StringVar(&failOn, "fail-on", "", "Fail on findings at or above critical, high, moderate, low or info")
	return cmd
}

func collectAudit(ctx context.Context, found discover.Result) auditReport {
	sources := collectReferences(found)
	report := auditReport{Scanner: scan.Capability{Name: "trivy"}, Images: []auditedImage{}, Skipped: []skippedImage{}, Findings: []scan.Finding{}}
	gaps := sources.Unavailable
	indices := map[string]int{}
	for _, source := range sources.Images {
		if !source.Resolved {
			image := source.Image
			reason := "unresolved reference: " + strings.Join(source.UnresolvedVariables, ", ")
			detail := "missing variables: " + strings.Join(source.UnresolvedVariables, ", ")
			if image == "" {
				image = source.Raw
				reason, detail = "reference resolved to an empty value", "reference resolved to an empty value"
			}
			report.Skipped = append(report.Skipped, skippedImage{image, reason, source.Locations})
			gaps = append(gaps, output.Unavailable{What: image, Reason: "unresolved_reference", Detail: detail})
			continue
		}
		image, failure := scan.Reference(source.Image)
		if failure != nil {
			gaps = append(gaps, output.Unavailable{What: source.Image, Reason: failure.Kind, Detail: failure.Detail})
			continue
		}
		index, ok := indices[image]
		if !ok {
			index = len(report.Images)
			indices[image] = index
			report.Images = append(report.Images, auditedImage{Image: image, Locations: []output.Location{}})
		}
		for _, location := range source.Locations {
			if !slices.Contains(report.Images[index].Locations, location) {
				report.Images[index].Locations = append(report.Images[index].Locations, location)
			}
		}
	}
	slices.SortFunc(report.Images, func(a, b auditedImage) int { return strings.Compare(a.Image, b.Image) })
	for i := range report.Images {
		slices.SortFunc(report.Images[i].Locations, func(a, b output.Location) int {
			if n := strings.Compare(a.File, b.File); n != 0 {
				return n
			}
			return a.Line - b.Line
		})
	}
	if len(report.Images) > 0 {
		scanner, failure := scan.NewTrivy(ctx, scan.Options{Repository: found.Root})
		defer func() { _ = scanner.Close() }()
		report.Scanner = scanner.Capability
		if failure != nil {
			gaps = append(gaps, output.Unavailable{What: "vulnerability_scan", Reason: failure.Kind, Detail: failure.Detail})
		} else {
			gaps = scanImages(ctx, scanner, &report, gaps)
		}
	}
	for _, finding := range report.Findings {
		switch finding.Severity {
		case output.Critical:
			report.Summary.Critical++
		case output.High:
			report.Summary.High++
		case output.Moderate:
			report.Summary.Moderate++
		case output.Low:
			report.Summary.Low++
		case output.Info:
			report.Summary.Info++
		}
		report.Summary.Total++
	}
	report.ReportHeader = output.NewReportHeader(len(gaps) == 0 && len(report.Skipped) == 0, gaps...)
	return report
}

func scanImages(ctx context.Context, scanner scan.Scanner, report *auditReport, gaps []output.Unavailable) []output.Unavailable {
	kept := 0
	for i := range report.Images {
		image := &report.Images[i]
		if i >= maxAuditImages {
			gaps = append(gaps, output.Unavailable{What: image.Image, Reason: "image_limit", Detail: "run is limited to 100 distinct images"})
			continue
		}
		findings, failure := scanner.Scan(ctx, image.Image)
		if failure != nil {
			gaps = append(gaps, output.Unavailable{What: image.Image, Reason: failure.Kind, Detail: failure.Detail})
			continue
		}
		size := 0
		for _, finding := range findings {
			size += finding.Size()
		}
		if kept+size > scan.MaxFindingBytes {
			gaps = append(gaps, output.Unavailable{What: image.Image, Reason: "finding_limit", Detail: "run is limited to 16 MiB of findings"})
			continue
		}
		kept += size
		image.Scanned = true
		report.Findings = append(report.Findings, findings...)
	}
	return gaps
}

func writeAudit(w io.Writer, report auditReport) error {
	p := output.Printable
	var text strings.Builder
	s := report.Summary
	fmt.Fprintf(&text, "%d vulnerabilities: %d critical, %d high, %d moderate, %d low, %d info\n", s.Total, s.Critical, s.High, s.Moderate, s.Low, s.Info)
	if report.Scanner.Probed {
		fmt.Fprintf(&text, "Scanner: %s %s (available: %t, argument separator: %t)\n", p(report.Scanner.Name), p(report.Scanner.Version), report.Scanner.Available, report.Scanner.ArgumentSeparator)
	} else {
		fmt.Fprintf(&text, "Scanner: %s (not probed)\n", p(report.Scanner.Name))
	}
	for _, image := range report.Images {
		fmt.Fprintf(&text, "Image: %s (scanned: %t)\n", p(image.Image), image.Scanned)
		for _, location := range image.Locations {
			fmt.Fprintf(&text, "  %s:%d\n", p(location.File), location.Line)
		}
		for _, f := range report.Findings {
			if f.Image != image.Image {
				continue
			}
			fmt.Fprintf(&text, "  %s %s %s %s -> %s (fix available: %t): %s\n", p(string(f.Severity)), p(f.AdvisoryID), p(f.Package), p(f.InstalledVersion), p(f.FixedVersion), f.FixAvailable, p(f.Title))
		}
	}
	for _, skipped := range report.Skipped {
		fmt.Fprintf(&text, "Skipped: %s (%s)\n", p(skipped.Image), p(skipped.Reason))
		for _, location := range skipped.Locations {
			fmt.Fprintf(&text, "  %s:%d\n", p(location.File), location.Line)
		}
	}
	for _, gap := range report.Unavailable {
		fmt.Fprintf(&text, "Unavailable: %s (%s): %s\n", p(gap.What), p(gap.Reason), p(gap.Detail))
	}
	n, err := io.WriteString(w, text.String())
	if err == nil && n != text.Len() {
		return io.ErrShortWrite
	}
	return err
}
