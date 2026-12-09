package scan

import (
	"context"
	"encoding/json"
	"fmt"
	"strings"

	"github.com/llbbl/upkeep-oci/internal/imageref"
	"github.com/llbbl/upkeep-oci/internal/output"
)

type Finding struct {
	AdvisoryID       string          `json:"advisory_id"`
	Image            string          `json:"image"`
	Package          string          `json:"package"`
	InstalledVersion string          `json:"installed_version"`
	FixedVersion     string          `json:"fixed_version"`
	FixAvailable     bool            `json:"fix_available"`
	Severity         output.Severity `json:"severity"`
	Title            string          `json:"title"`
}

// MaxFindingBytes bounds the findings kept for one image and for one run, measured as they are
// written in the report: writing a report holds several copies of it at once.
const MaxFindingBytes = 16 << 20

// Size is the length of the finding in the JSON report.
func (f Finding) Size() int {
	data, _ := json.Marshal(f)
	return len(data) + 1
}

type Failure struct {
	Kind   string
	Detail string
}

func (f *Failure) Error() string { return f.Kind + ": " + f.Detail }

type Scanner interface {
	Scan(context.Context, string) ([]Finding, *Failure)
}

type Capability struct {
	Name              string `json:"name"`
	Version           string `json:"version"`
	Probed            bool   `json:"probed"`
	Available         bool   `json:"available"`
	ArgumentSeparator bool   `json:"argument_separator"`
}

func Reference(image string) (string, *Failure) {
	if strings.HasPrefix(image, "-") {
		return "", &Failure{"invalid_reference", "image reference begins with '-'"}
	}
	ref, err := imageref.Parse(image)
	if err != nil {
		return "", &Failure{"invalid_reference", fmt.Sprintf("invalid image reference: %v", err)}
	}
	return ref.String(), nil
}
