package cli

import (
	"fmt"
	"io"
	"strings"

	"github.com/llbbl/upkeep-oci/internal/discover"
	"github.com/llbbl/upkeep-oci/internal/output"
	"github.com/llbbl/upkeep-oci/internal/tools"
	"github.com/spf13/cobra"
)

type detectReport struct {
	output.ReportHeader
	Files  []discover.File `json:"files"`
	Images []detectedImage `json:"images"`
	Tools  tools.Result    `json:"tools"`
}

func detectCommand(out *output.Output, detectTools func() tools.Result) *cobra.Command {
	var files []string
	cmd := &cobra.Command{
		Use: "detect [path]", Short: "Find container files and image references", Args: cobra.MaximumNArgs(1),
		RunE: func(_ *cobra.Command, args []string) error {
			root := "."
			if len(args) > 0 {
				root = args[0]
			}
			found, err := discover.Find(root, discover.Options{Files: files})
			if err != nil {
				return err
			}
			defer func() { _ = found.Close() }()
			report := collectDetect(found)
			report.Tools = detectTools()
			if out.JSON {
				return out.WriteReport(report)
			}
			return writeDetect(out.Stdout(), report)
		},
	}
	cmd.Flags().StringArrayVar(&files, "file", nil, "Scan a file relative to path instead of walking (repeatable)")
	return cmd
}

func collectDetect(found discover.Result) detectReport {
	source := collectReferences(found)
	return detectReport{ReportHeader: source.ReportHeader, Files: source.Files, Images: source.Images}
}

func writeDetect(w io.Writer, report detectReport) error {
	// Names and messages come from the scanned repository, so none reaches the terminal unescaped.
	p := output.Printable
	var text strings.Builder
	fmt.Fprintf(&text, "%d container files, %d image references\n", len(report.Files), len(report.Images))
	for _, file := range report.Files {
		fmt.Fprintf(&text, "  %s (%s)\n", p(file.Path), file.Kind)
	}
	text.WriteString("Images:\n")
	for _, image := range report.Images {
		fmt.Fprintf(&text, "  %s", p(image.Image))
		if !image.Resolved {
			fmt.Fprintf(&text, " (unresolved: %s)", p(strings.Join(image.UnresolvedVariables, ", ")))
		}
		text.WriteString("\n")
		for _, location := range image.Locations {
			fmt.Fprintf(&text, "    %s:%d\n", p(location.File), location.Line)
		}
	}
	text.WriteString("Tools:\n")
	for _, tool := range []struct {
		name  string
		value tools.Tool
	}{{"docker", report.Tools.Docker}, {"trivy", report.Tools.Trivy}, {"grype", report.Tools.Grype}} {
		status := "missing"
		if tool.value.Present {
			status = "present (version unknown)"
			if tool.value.Version != "" {
				status = tool.value.Version
			}
		}
		fmt.Fprintf(&text, "  %s: %s\n", tool.name, p(status))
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
