package cli

import (
	"errors"
	"fmt"
	"io"
	"strings"

	"github.com/llbbl/upkeep-oci/internal/discover"
	"github.com/llbbl/upkeep-oci/internal/lint"
	"github.com/llbbl/upkeep-oci/internal/output"
	"github.com/spf13/cobra"
)

func lintCommand(out *output.Output) *cobra.Command {
	var files []string
	var failOn string
	cmd := &cobra.Command{
		Use: "lint [path]", Short: "Check image pinning and Dockerfile rules", Args: cobra.MaximumNArgs(1),
		RunE: func(cmd *cobra.Command, args []string) error {
			var threshold output.Severity
			if cmd.Flags().Changed("fail-on") {
				var err error
				threshold, err = output.ParseSeverity(failOn)
				if err != nil {
					return &discover.ArgumentError{Err: err}
				}
			}
			found, err := findContainerFiles(args, files)
			if err != nil {
				return err
			}
			defer func() { _ = found.Close() }()
			report, parsed := lint.Scan(found)
			if out.JSON {
				err = out.WriteReport(report)
			} else {
				err = writeLint(out.Stdout(), report)
			}
			if err != nil {
				return err
			}
			if len(found.Files) > 0 && parsed == 0 {
				return errors.New("no container files could be parsed")
			}
			if threshold != "" && report.Rejects(threshold) {
				return fmt.Errorf("lint findings meet --fail-on %s", threshold)
			}
			if threshold != "" {
				for _, gap := range report.Unavailable {
					if gap.Reason != "finding_limit" {
						return fmt.Errorf("lint report is incomplete; --fail-on %s could not be evaluated", threshold)
					}
				}
			}
			return nil
		},
	}
	cmd.Flags().StringArrayVar(&files, "file", nil, "Scan a file relative to path instead of walking (repeatable)")
	cmd.Flags().StringVar(&failOn, "fail-on", "", "Reject findings at or above critical, high, moderate, low or info")
	return cmd
}

func writeLint(w io.Writer, report lint.Report) error {
	p := output.Printable
	s := report.Summary
	var text strings.Builder
	fmt.Fprintf(&text, "%d findings: %d critical, %d high, %d moderate, %d low, %d info\n", s.Total, s.Critical, s.High, s.Moderate, s.Low, s.Info)
	file := ""
	for _, finding := range report.Findings {
		if finding.File != file {
			file = finding.File
			fmt.Fprintf(&text, "%s:\n", p(file))
		}
		fmt.Fprintf(&text, "  %d: %s [%s] %s\n", finding.Line, finding.Rule, finding.Severity, p(finding.Message))
	}
	fmt.Fprintf(&text, "Suppressed: %d; skipped unresolved references: %d\n", s.Suppressed, s.Skipped)
	for _, gap := range report.Unavailable {
		fmt.Fprintf(&text, "Unavailable: %s (%s): %s\n", p(gap.What), p(gap.Reason), p(gap.Detail))
	}
	n, err := io.WriteString(w, text.String())
	if err == nil && n != text.Len() {
		return io.ErrShortWrite
	}
	return err
}
