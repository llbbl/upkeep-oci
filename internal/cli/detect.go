package cli

import (
	"bytes"
	"cmp"
	"encoding/json"
	"fmt"
	"io"
	"path/filepath"
	"slices"
	"strings"

	"github.com/llbbl/upkeep-oci/internal/discover"
	"github.com/llbbl/upkeep-oci/internal/dockerfile"
	"github.com/llbbl/upkeep-oci/internal/output"
	"github.com/llbbl/upkeep-oci/internal/tools"
	"github.com/spf13/cobra"
)

type detectedImage struct {
	Image               string            `json:"image"`
	Raw                 string            `json:"raw"`
	Resolved            bool              `json:"resolved"`
	UnresolvedVariables []string          `json:"unresolved_variables"`
	Locations           []output.Location `json:"locations"`
}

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
	report := detectReport{Files: found.Files, Images: []detectedImage{}}
	gaps := found.Unavailable
	indices := map[string]int{}
	add := func(raw, value string, resolved bool, missing []string, location output.Location) {
		image := detectedImage{Image: value, Raw: raw, Resolved: resolved, UnresolvedVariables: append([]string{}, missing...)}
		key, _ := json.Marshal(image)
		index, ok := indices[string(key)]
		if !ok {
			index = len(report.Images)
			indices[string(key)] = index
			report.Images = append(report.Images, image)
		}
		if !slices.Contains(report.Images[index].Locations, location) {
			report.Images[index].Locations = append(report.Images[index].Locations, location)
		}
	}
	for _, file := range found.Files {
		if file.Unavailable {
			continue
		}
		if file.Kind == discover.Compose {
			if file.Compose == nil {
				continue
			}
			for _, service := range file.Compose.Services {
				if ref := service.Image; ref != nil {
					add(ref.Raw, ref.Value, ref.Resolved, ref.UnresolvedVariables, ref.Location)
				}
			}
			continue
		}
		data, err := found.ReadFile(file.Path)
		if err != nil {
			gaps = append(gaps, discover.Unavailable(file.Path, err))
			continue
		}
		parsed, err := dockerfile.ParseReader(filepath.Join(found.Root, file.Path), bytes.NewReader(data))
		if err != nil {
			gaps = append(gaps, output.Unavailable{What: file.Path, Reason: "parse_failed", Detail: err.Error()})
			continue
		}
		for _, ref := range parsed.References {
			add(ref.Raw, ref.Resolved, ref.IsResolved, ref.UnresolvedVariables, ref.Location)
		}
	}
	for i := range report.Images {
		slices.SortFunc(report.Images[i].Locations, func(a, b output.Location) int {
			if n := strings.Compare(a.File, b.File); n != 0 {
				return n
			}
			return cmp.Compare(a.Line, b.Line)
		})
	}
	slices.SortFunc(report.Images, func(a, b detectedImage) int {
		if n := strings.Compare(a.Image, b.Image); n != 0 {
			return n
		}
		if n := strings.Compare(a.Raw, b.Raw); n != 0 {
			return n
		}
		return strings.Compare(strings.Join(a.UnresolvedVariables, "\x00"), strings.Join(b.UnresolvedVariables, "\x00"))
	})
	slices.SortFunc(gaps, func(a, b output.Unavailable) int {
		return strings.Compare(a.What+"\x00"+a.Reason+"\x00"+a.Detail, b.What+"\x00"+b.Reason+"\x00"+b.Detail)
	})
	gaps = slices.Compact(gaps)
	report.ReportHeader = output.NewReportHeader(len(gaps) == 0, gaps...)
	return report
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
