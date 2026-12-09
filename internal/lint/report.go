package lint

import (
	"bytes"
	"cmp"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"unicode/utf8"

	"github.com/llbbl/upkeep-oci/internal/discover"
	"github.com/llbbl/upkeep-oci/internal/dockerfile"
	"github.com/llbbl/upkeep-oci/internal/output"
)

const MaxFindingsPerFile = 1000

type Rule struct {
	ID            string
	Severity      output.Severity
	Message       string
	Documentation string
}

var rules = [...]Rule{
	{"OCI001", output.High, "Image has no tag or uses latest", "docs/rules.md#oci001"},
	{"OCI002", output.Info, "Image uses a mutable tag without a digest", "docs/rules.md#oci002"},
	{"OCI003", output.Moderate, "Final stage has no USER instruction", "docs/rules.md#oci003"},
	{"OCI004", output.Moderate, "Single-stage image installs a build toolchain", "docs/rules.md#oci004"},
	{"OCI005", output.Low, "apt-get install omits --no-install-recommends", "docs/rules.md#oci005"},
	{"OCI006", output.Low, "apt-get package lists are not removed in the same layer", "docs/rules.md#oci006"},
	{"OCI007", output.Moderate, "ADD uses a remote URL", "docs/rules.md#oci007"},
	{"OCI008", output.Low, "pip install omits --no-cache-dir", "docs/rules.md#oci008"},
	{"OCI009", output.Low, "Use npm ci with the copied lockfile", "docs/rules.md#oci009"},
	{"OCI010", output.High, "Compose image has no tag or uses latest", "docs/rules.md#oci010"},
}

func Rules() []Rule { return slices.Clone(rules[:]) }

type Finding struct {
	Rule     string          `json:"rule"`
	Severity output.Severity `json:"severity"`
	Message  string          `json:"message"`
	output.Location
}

type Summary struct {
	output.SeveritySummary
	Suppressed int `json:"suppressed"`
	Skipped    int `json:"skipped"`
}

type Report struct {
	output.ReportHeader
	Findings []Finding `json:"findings"`
	Summary  Summary   `json:"summary"`
	highest  output.Severity
}

func (r Report) Rejects(threshold output.Severity) bool {
	if r.highest != "" && r.highest.Rank() >= threshold.Rank() {
		return true
	}
	for _, finding := range r.Findings {
		if finding.Severity.Rank() >= threshold.Rank() {
			return true
		}
	}
	return false
}

type engine struct {
	report     Report
	sources    map[string][]string
	readSource func(string) ([]byte, error)
	seen       map[Finding]bool
	skipped    map[referenceKey]bool
	counts     map[string]int
	limited    map[string]bool
}

type referenceKey struct {
	output.Location
	image string
}

func Scan(found discover.Result) (Report, int) {
	wd, wdErr := os.Getwd()
	if wdErr == nil {
		wd, wdErr = filepath.EvalSymlinks(wd)
	}
	e := engine{
		report:  Report{ReportHeader: output.NewReportHeader(true, found.Unavailable...), Findings: []Finding{}},
		sources: map[string][]string{}, seen: map[Finding]bool{}, skipped: map[referenceKey]bool{},
		counts: map[string]int{}, limited: map[string]bool{},
	}
	e.readSource = func(name string) ([]byte, error) {
		if !filepath.IsAbs(name) {
			if wdErr != nil {
				return nil, wdErr
			}
			name = wd + string(filepath.Separator) + name
		}
		return found.ReadFile(name)
	}
	parsedCount := 0
	for _, file := range found.Files {
		if file.Unavailable {
			continue
		}
		if file.Kind == discover.Compose {
			if file.Compose != nil {
				parsedCount++
				e.compose(file.Compose)
			}
			continue
		}
		data, err := found.ReadFile(file.Path)
		if err != nil {
			e.gap(discover.Unavailable(file.Path, err))
			continue
		}
		parsed, err := dockerfile.ParseReader(filepath.Join(found.Root, file.Path), bytes.NewReader(data))
		if err != nil {
			e.gap(output.Unavailable{What: file.Path, Reason: "parse_failed", Detail: err.Error()})
			continue
		}
		parsedCount++
		e.sources[parsed.Stages[0].Location.File] = strings.Split(string(data), "\n")
		e.dockerfile(parsed)
	}
	slices.SortFunc(e.report.Findings, func(a, b Finding) int {
		if n := strings.Compare(a.File, b.File); n != 0 {
			return n
		}
		if n := cmp.Compare(a.Line, b.Line); n != 0 {
			return n
		}
		if n := strings.Compare(a.Rule, b.Rule); n != 0 {
			return n
		}
		return strings.Compare(a.Message, b.Message)
	})
	slices.SortFunc(e.report.Unavailable, func(a, b output.Unavailable) int {
		return strings.Compare(a.What+"\x00"+a.Reason+"\x00"+a.Detail, b.What+"\x00"+b.Reason+"\x00"+b.Detail)
	})
	e.report.Unavailable = slices.Compact(e.report.Unavailable)
	e.report.Complete = len(e.report.Unavailable) == 0
	return e.report, parsedCount
}

func (e *engine) gap(gap output.Unavailable) {
	e.report.Unavailable = append(e.report.Unavailable, gap)
}

func (e *engine) emit(index int, location output.Location, value string) {
	rule := rules[index-1]
	message := rule.Message
	if value != "" {
		if len(value) > 200 {
			value = value[:197]
			for !utf8.ValidString(value) {
				value = value[:len(value)-1]
			}
			value += "..."
		}
		message += ": " + value
	}
	finding := Finding{Rule: rule.ID, Severity: rule.Severity, Message: message, Location: location}
	if e.seen[finding] {
		return
	}
	// A file can be reached through multiple Compose roots. Count its findings only once.
	e.seen[finding] = true
	if e.suppressed(location, rule.ID) {
		e.report.Summary.Suppressed++
		return
	}
	if rule.Severity.Rank() > e.report.highest.Rank() {
		e.report.highest = rule.Severity
	}
	if e.counts[location.File] >= MaxFindingsPerFile {
		if !e.limited[location.File] {
			e.limited[location.File] = true
			e.gap(output.Unavailable{What: location.File, Reason: "finding_limit", Detail: "More than 1000 findings; the rest were not listed"})
		}
		return
	}
	e.counts[location.File]++
	e.report.Findings = append(e.report.Findings, finding)
	summary := &e.report.Summary
	summary.Total++
	switch rule.Severity {
	case output.Critical:
		summary.Critical++
	case output.High:
		summary.High++
	case output.Moderate:
		summary.Moderate++
	case output.Low:
		summary.Low++
	case output.Info:
		summary.Info++
	}
}

func (e *engine) suppressed(location output.Location, id string) bool {
	lines, ok := e.sources[location.File]
	if !ok {
		data, err := e.readSource(location.File)
		if err != nil {
			e.gap(discover.Unavailable(location.File, err))
		}
		lines = strings.Split(string(data), "\n")
		e.sources[location.File] = lines
	}
	if location.Line < 2 || location.Line > len(lines) {
		return false
	}
	comment, ok := strings.CutPrefix(strings.TrimSpace(lines[location.Line-2]), "#")
	if !ok {
		return false
	}
	comment, ok = strings.CutPrefix(strings.TrimSpace(comment), "upkeep-oci:ignore ")
	if !ok {
		return false
	}
	return slices.Contains(strings.Fields(strings.ReplaceAll(comment, ",", " ")), id)
}

func (e *engine) skip(location output.Location, image string) {
	key := referenceKey{Location: location, image: image}
	if !e.skipped[key] {
		e.skipped[key] = true
		e.report.Summary.Skipped++
	}
}
