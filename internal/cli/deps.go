package cli

import (
	"errors"
	"fmt"
	"io"
	"strings"

	"github.com/llbbl/upkeep-oci/internal/deps"
	"github.com/llbbl/upkeep-oci/internal/discover"
	"github.com/llbbl/upkeep-oci/internal/imageref"
	"github.com/llbbl/upkeep-oci/internal/output"
	"github.com/spf13/cobra"
)

func depsCommand(out *output.Output, newRegistry func() deps.Registry) *cobra.Command {
	var files []string
	var threshold string
	cmd := &cobra.Command{
		Use: "deps [path]", Short: "Check image freshness", Args: cobra.MaximumNArgs(1),
		RunE: func(cmd *cobra.Command, args []string) error {
			if cmd.Flags().Changed("fail-on-outdated") && threshold != "major" && threshold != "minor" && threshold != "patch" {
				return &discover.ArgumentError{Err: fmt.Errorf("invalid --fail-on-outdated %q: want major, minor or patch", threshold)}
			}
			root := "."
			if len(args) > 0 {
				root = args[0]
			}
			found, err := discover.Find(root, discover.Options{Files: files})
			if err != nil {
				return err
			}
			defer func() { _ = found.Close() }()
			source := collectReferences(found)
			report := deps.Check(cmd.Context(), source.Images, newRegistry(), source.Unavailable...)
			if out.JSON {
				err = out.WriteReport(report)
			} else {
				err = writeDeps(out.Stdout(), report)
			}
			if err != nil {
				return err
			}
			if report.Summary.Checked == 0 && len(report.Unavailable) > 0 {
				return errors.New("no image freshness measurements could be completed")
			}
			if report.Rejects(threshold) {
				return fmt.Errorf("outdated images meet the %s threshold", threshold)
			}
			return nil
		},
	}
	cmd.Flags().StringArrayVar(&files, "file", nil, "Scan a file relative to path instead of walking (repeatable)")
	cmd.Flags().StringVar(&threshold, "fail-on-outdated", "", "Fail on major, minor or patch updates (opt-in)")
	return cmd
}

func writeDeps(w io.Writer, report deps.Report) error {
	p := output.Printable
	var text strings.Builder
	s := report.Summary
	fmt.Fprintf(&text, "%d images, %d checked, %d outdated (major: %d, minor: %d, patch: %d, variant: %d)\n", s.Total, s.Checked, s.Outdated, s.Major, s.Minor, s.Patch, s.Variant)
	for _, kind := range []imageref.Classification{imageref.Major, imageref.Minor, imageref.Patch, imageref.Variant} {
		heading := false
		for _, image := range report.Images {
			if image.UpdateType != kind {
				continue
			}
			if !heading {
				fmt.Fprintf(&text, "%s updates:\n", kind)
				heading = true
			}
			fmt.Fprintf(&text, "  %s: %s -> %s\n", p(image.Image), p(image.Current), p(image.Latest))
			if change := image.VariantVersionChange; change != nil {
				fmt.Fprintf(&text, "    variant version: %s -> %s\n", p(change.From), p(change.To))
			}
			if image.Note != "" {
				fmt.Fprintf(&text, "    %s\n", p(image.Note))
			}
		}
	}
	if len(report.DigestDrift) > 0 {
		text.WriteString("Digest drift:\n")
		for _, drift := range report.DigestDrift {
			fmt.Fprintf(&text, "  %s: %s -> %s\n", p(drift.Image), p(drift.Current), p(drift.Latest))
		}
	}
	for _, section := range []struct {
		name   string
		images []deps.Skipped
	}{{"Unversioned", report.Unversioned}, {"Unresolved", report.Unresolved}} {
		if len(section.images) > 0 {
			fmt.Fprintf(&text, "%s:\n", section.name)
			for _, image := range section.images {
				fmt.Fprintf(&text, "  %s (%s)\n", p(image.Image), p(image.Reason))
			}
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
