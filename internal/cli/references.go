package cli

import (
	"bytes"
	"cmp"
	"encoding/json"
	"path/filepath"
	"slices"
	"strings"

	"github.com/llbbl/upkeep-oci/internal/deps"
	"github.com/llbbl/upkeep-oci/internal/discover"
	"github.com/llbbl/upkeep-oci/internal/dockerfile"
	"github.com/llbbl/upkeep-oci/internal/output"
)

type detectedImage = deps.Reference

type references struct {
	output.ReportHeader
	Files  []discover.File
	Images []detectedImage
}

func collectReferences(found discover.Result) references {
	report := references{Files: found.Files, Images: []detectedImage{}}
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
