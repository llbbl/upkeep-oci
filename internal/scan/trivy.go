package scan

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os"
	"os/exec"
	"path/filepath"
	"slices"
	"strings"
	"time"

	"github.com/llbbl/upkeep-oci/internal/output"
	"github.com/llbbl/upkeep-oci/internal/tools"
)

const (
	DefaultTimeout = 10 * time.Minute
	MaxOutput      = 64 << 20
)

type Options struct {
	Repository  string
	Timeout     time.Duration
	OutputLimit int
}

type Trivy struct {
	Capability Capability
	path, dir  string
	timeout    time.Duration
	limit      int
}

func NewTrivy(ctx context.Context, opts Options) (*Trivy, *Failure) {
	t := &Trivy{Capability: Capability{Name: "trivy", Probed: true}, timeout: opts.Timeout, limit: opts.OutputLimit}
	if t.timeout <= 0 {
		t.timeout = DefaultTimeout
	}
	if t.limit <= 0 {
		t.limit = MaxOutput
	}
	path, failure := executable(opts.Repository)
	if failure != nil {
		return t, failure
	}
	t.path = path
	var err error
	t.dir, err = os.MkdirTemp("/tmp", "upkeep-oci-scan-")
	if err != nil {
		return t, &Failure{"scanner_unavailable", err.Error()}
	}
	realDir, err := filepath.EvalSymlinks(t.dir)
	if err != nil {
		return t, &Failure{"scanner_unavailable", err.Error()}
	}
	if within(opts.Repository, filepath.Join(realDir, "scan")) {
		return t, &Failure{"scanner_unavailable", "cannot create scanner working directory outside the repository"}
	}
	version, _, failure := t.run(ctx, tools.ProbeTimeout, 4096, "--version")
	if failure == nil {
		line, _, _ := strings.Cut(string(version), "\n")
		t.Capability.Version = strings.TrimSpace(line)
	}
	help, _, failure := t.run(ctx, tools.ProbeTimeout, 64<<10, "image", "--help")
	if failure != nil {
		return t, &Failure{"scanner_unsupported", failure.Error()}
	}
	words := strings.Fields(string(help))
	for _, flag := range []string{"--format", "--scanners", "--image-src", "--config", "--ignorefile", "--quiet", "--timeout"} {
		if !slices.ContainsFunc(words, func(word string) bool {
			return word == flag || strings.HasPrefix(word, flag+"[") || strings.HasPrefix(word, flag+"=")
		}) {
			return t, &Failure{"scanner_unsupported", "Trivy image help does not advertise " + flag}
		}
	}
	for _, value := range []string{"json", "vuln", "remote"} {
		if !strings.Contains(string(help), value) {
			return t, &Failure{"scanner_unsupported", "Trivy image help does not advertise " + value}
		}
	}
	probe := append(t.arguments(), "--help", "--")
	if _, _, failure = t.run(ctx, tools.ProbeTimeout, 64<<10, probe...); failure == nil {
		t.Capability.ArgumentSeparator = true
	} else if _, _, failure = t.run(ctx, tools.ProbeTimeout, 64<<10, probe[:len(probe)-1]...); failure != nil {
		return t, &Failure{"scanner_unsupported", failure.Error()}
	}
	t.Capability.Available = true
	return t, nil
}

// executable finds Trivy as the shell would and refuses one that lives in the scanned repository. It does
// not look further along PATH for another: running a different scanner from the one the shell would run
// hides the problem, and exec.LookPath already refuses a relative or empty PATH entry.
func executable(repository string) (string, *Failure) {
	path, err := exec.LookPath("trivy")
	if errors.Is(err, exec.ErrNotFound) {
		return "", &Failure{"scanner_missing", "Trivy is not installed on PATH"}
	}
	if err != nil {
		return "", &Failure{"scanner_unavailable", err.Error()}
	}
	resolved, err := filepath.EvalSymlinks(path)
	if err != nil {
		return "", &Failure{"scanner_unavailable", err.Error()}
	}
	// Both matter: a link in the repository can point outside it, and a link outside can point in.
	if within(repository, path) || within(repository, resolved) {
		return "", &Failure{"scanner_unavailable", "Trivy on PATH is inside the scanned repository"}
	}
	return resolved, nil
}

// within reports whether path is under root. It compares directory identity, not names, so another
// spelling of the root, by letter case or through a symlink, is still the root.
func within(root, path string) bool {
	info, err := os.Stat(root)
	if root == "" || err != nil {
		return false
	}
	for dir := filepath.Dir(path); ; dir = filepath.Dir(dir) {
		if parent, err := os.Stat(dir); err == nil && os.SameFile(info, parent) {
			return true
		}
		if filepath.Dir(dir) == dir {
			return false
		}
	}
}

func (t *Trivy) Close() error {
	if t.dir == "" {
		return nil
	}
	return os.RemoveAll(t.dir)
}

func (t *Trivy) arguments() []string {
	return []string{"image", "--format", "json", "--scanners", "vuln", "--image-src", "remote", "--config", os.DevNull, "--ignorefile", os.DevNull, "--quiet", "--timeout", t.timeout.String()}
}

func (t *Trivy) Scan(ctx context.Context, image string) ([]Finding, *Failure) {
	canonical, failure := Reference(image)
	if failure != nil {
		return nil, failure
	}
	if !t.Capability.Available {
		return nil, &Failure{"scanner_unavailable", "Trivy image scan is not available"}
	}
	args := t.arguments()
	if t.Capability.ArgumentSeparator {
		args = append(args, "--")
	}
	// The report is parsed while the scanner writes it, so it is never held whole.
	reader, writer := io.Pipe()
	type result struct {
		findings []Finding
		failure  *Failure
	}
	parsed := make(chan result, 1)
	go func() {
		findings, failure := normalize(reader, canonical)
		_, _ = io.Copy(io.Discard, reader)
		parsed <- result{findings, failure}
	}()
	_, stderr, failure := t.stream(ctx, t.timeout, t.limit, writer, append(args, canonical)...)
	_ = writer.Close()
	report := <-parsed
	if failure != nil {
		return nil, failure
	}
	findings, failure := report.findings, report.failure
	if failure != nil && stderr != "" {
		failure.Detail += ": " + stderr
	}
	return findings, failure
}

// each reads the next JSON value, which must be null or open with delim, and calls visit before each
// element. Inside an object visit gets the key; it must consume exactly one value.
func each(dec *json.Decoder, delim json.Delim, visit func(key string) error) error {
	token, err := dec.Token()
	if err != nil || token == nil {
		return err
	}
	if token != json.Token(delim) {
		return fmt.Errorf("unexpected %v", token)
	}
	for dec.More() {
		key := ""
		if delim == '{' {
			token, err := dec.Token()
			if err != nil {
				return err
			}
			key, _ = token.(string)
		}
		if err := visit(key); err != nil {
			return err
		}
	}
	_, err = dec.Token()
	return err
}

// normalize reads the report one vulnerability at a time: decoding it whole held every field of
// every entry at once, several times the size of the report.
func normalize(report io.Reader, image string) ([]Finding, *Failure) {
	var schema int
	var name, kind string
	findings := []Finding{}
	indices := map[[2]string]int{}
	size := 0
	dec := json.NewDecoder(report)
	// A value that is not needed is read token by token, so a large array or object is never held whole.
	skip := func() error {
		for depth := 0; ; {
			token, err := dec.Token()
			if err != nil {
				return err
			}
			switch token {
			case json.Delim('{'), json.Delim('['):
				depth++
			case json.Delim('}'), json.Delim(']'):
				depth--
			}
			if depth == 0 {
				return nil
			}
		}
	}
	vulnerability := func(string) error {
		var v struct {
			VulnerabilityID, PkgName, InstalledVersion, FixedVersion, Severity, Title string
		}
		if err := dec.Decode(&v); err != nil {
			return err
		}
		severity := output.Info
		switch v.Severity {
		case "CRITICAL":
			severity = output.Critical
		case "HIGH":
			severity = output.High
		case "MEDIUM":
			severity = output.Moderate
		case "LOW":
			severity = output.Low
		case "UNKNOWN":
		default:
			return &Failure{"scanner_invalid_json", "unsupported Trivy severity"}
		}
		if v.VulnerabilityID == "" || v.PkgName == "" {
			return &Failure{"scanner_invalid_json", "Trivy vulnerability is missing advisory or package"}
		}
		finding := Finding{v.VulnerabilityID, image, v.PkgName, v.InstalledVersion, v.FixedVersion, strings.TrimSpace(v.FixedVersion) != "", severity, v.Title}
		key := [2]string{v.VulnerabilityID, v.PkgName}
		if index, ok := indices[key]; !ok {
			indices[key] = len(findings)
			findings = append(findings, finding)
			size += finding.Size()
		} else if severity.Rank() > findings[index].Severity.Rank() {
			size += finding.Size() - findings[index].Size()
			findings[index] = finding
		}
		if size > MaxFindingBytes {
			return &Failure{"finding_limit", "scanner reported more than 16 MiB of findings for one image"}
		}
		return nil
	}
	err := each(dec, '{', func(key string) error {
		switch key {
		case "SchemaVersion":
			return dec.Decode(&schema)
		case "ArtifactName":
			return dec.Decode(&name)
		case "ArtifactType":
			return dec.Decode(&kind)
		case "Results":
			return each(dec, '[', func(string) error {
				return each(dec, '{', func(key string) error {
					if key != "Vulnerabilities" {
						return skip()
					}
					return each(dec, '[', vulnerability)
				})
			})
		}
		return skip()
	})
	if err == nil {
		if _, trailing := dec.Token(); trailing != io.EOF {
			err = errors.New("data after the report")
		}
	}
	var failure *Failure
	if errors.As(err, &failure) {
		return nil, failure
	}
	if err != nil {
		return nil, &Failure{"scanner_invalid_json", fmt.Sprintf("invalid Trivy JSON: %v", err)}
	}
	if schema != 2 || name == "" {
		return nil, &Failure{"scanner_invalid_json", "expected a Trivy schema-2 image report"}
	}
	if kind != "" && kind != "container_image" {
		return nil, &Failure{"scanner_invalid_json", "Trivy report is not a container image scan"}
	}
	slices.SortFunc(findings, func(a, b Finding) int {
		if n := b.Severity.Rank() - a.Severity.Rank(); n != 0 {
			return n
		}
		if n := strings.Compare(a.AdvisoryID, b.AdvisoryID); n != 0 {
			return n
		}
		return strings.Compare(a.Package, b.Package)
	})
	return findings, nil
}
