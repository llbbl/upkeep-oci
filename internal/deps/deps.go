package deps

import (
	"cmp"
	"context"
	"errors"
	"maps"
	"slices"
	"strings"
	"sync"

	"github.com/llbbl/upkeep-oci/internal/imageref"
	"github.com/llbbl/upkeep-oci/internal/output"
	"github.com/llbbl/upkeep-oci/internal/registry"
)

const (
	MaxImages = 500
	// MaxConcurrent bounds the images compared at once. Each comparison holds a whole tag list, so
	// starting all of them together used several hundred megabytes on a large repository.
	MaxConcurrent = 8
)

type Registry interface {
	ListTags(context.Context, string) ([]string, error)
	Digest(context.Context, string) (string, error)
}

type Reference struct {
	Image               string            `json:"image"`
	Raw                 string            `json:"raw"`
	Resolved            bool              `json:"resolved"`
	UnresolvedVariables []string          `json:"unresolved_variables"`
	Locations           []output.Location `json:"locations"`
}

type Image struct {
	Image                string                  `json:"image"`
	Current              string                  `json:"current"`
	Latest               string                  `json:"latest"`
	UpdateType           imageref.Classification `json:"update_type"`
	VariantVersionChange *VariantChange          `json:"variant_version_change,omitempty"`
	Note                 string                  `json:"note,omitempty"`
	Locations            []output.Location       `json:"locations"`
}

type VariantChange struct {
	From string `json:"from"`
	To   string `json:"to"`
}

type DigestDrift struct {
	Image     string            `json:"image"`
	Current   string            `json:"current"`
	Latest    string            `json:"latest"`
	Locations []output.Location `json:"locations"`
}

type Skipped struct {
	Image     string            `json:"image"`
	Reason    string            `json:"reason"`
	Locations []output.Location `json:"locations"`
}

type Summary struct {
	Total    int `json:"total"`
	Checked  int `json:"checked"`
	Outdated int `json:"outdated"`
	Major    int `json:"major"`
	Minor    int `json:"minor"`
	Patch    int `json:"patch"`
	Variant  int `json:"variant"`
}

type Report struct {
	output.ReportHeader
	Images      []Image       `json:"images"`
	DigestDrift []DigestDrift `json:"digest_drift"`
	Unversioned []Skipped     `json:"unversioned"`
	Unresolved  []Skipped     `json:"unresolved"`
	Summary     Summary       `json:"summary"`
}

type measurement struct {
	image   *Image
	drift   *DigestDrift
	gaps    []output.Unavailable
	checked bool
}

func Check(ctx context.Context, refs []Reference, client Registry, gaps ...output.Unavailable) Report {
	report := Report{Images: []Image{}, DigestDrift: []DigestDrift{}, Unversioned: []Skipped{}, Unresolved: []Skipped{}}
	refs = distinct(refs)
	report.Summary.Total = len(refs)
	results := make([]measurement, len(refs))
	var workers sync.WaitGroup
	slots := make(chan struct{}, MaxConcurrent)
	queries := 0
	for i, source := range refs {
		if !source.Resolved {
			image, reason := source.Image, "unresolved variables: "+strings.Join(source.UnresolvedVariables, ", ")
			if image == "" {
				image, reason = source.Raw, "image reference expanded to an empty image name"
			}
			report.Unresolved = append(report.Unresolved, Skipped{image, reason, source.Locations})
			continue
		}
		ref, err := imageref.Parse(source.Image)
		if err != nil {
			gaps = append(gaps, output.Unavailable{What: source.Image, Reason: "invalid_reference", Detail: err.Error()})
			continue
		}
		tag := imageref.ParseTag(ref.Tag)
		if tag.Unversioned {
			reason := "tag has no comparable version"
			if ref.Tag == "" {
				reason = "reference has no tag"
			}
			report.Unversioned = append(report.Unversioned, Skipped{ref.Familiar(), reason, source.Locations})
			continue
		}
		if queries >= MaxImages {
			gaps = append(gaps, output.Unavailable{What: ref.Familiar(), Reason: "image_limit", Detail: "run exceeds the 500-image query limit"})
			continue
		}
		queries++
		workers.Go(func() {
			slots <- struct{}{}
			defer func() { <-slots }()
			results[i] = checkImage(ctx, ref, source.Locations, client)
		})
	}
	workers.Wait()
	for _, result := range results {
		gaps = append(gaps, result.gaps...)
		if result.checked {
			report.Summary.Checked++
		}
		if result.image != nil {
			report.Images = append(report.Images, *result.image)
			switch result.image.UpdateType {
			case imageref.Major:
				report.Summary.Major++
			case imageref.Minor:
				report.Summary.Minor++
			case imageref.Patch:
				report.Summary.Patch++
			case imageref.Variant:
				report.Summary.Variant++
			}
		}
		if result.drift != nil {
			report.DigestDrift = append(report.DigestDrift, *result.drift)
		}
	}
	report.Summary.Outdated = report.Summary.Major + report.Summary.Minor + report.Summary.Patch + report.Summary.Variant
	slices.SortFunc(gaps, func(a, b output.Unavailable) int {
		return strings.Compare(a.What+"\x00"+a.Reason+"\x00"+a.Detail, b.What+"\x00"+b.Reason+"\x00"+b.Detail)
	})
	report.ReportHeader = output.NewReportHeader(len(gaps) == 0, slices.Compact(gaps)...)
	return report
}

func checkImage(ctx context.Context, ref imageref.Reference, locations []output.Location, client Registry) measurement {
	var result measurement
	repository := ref.Registry + "/" + ref.Repository
	tags, err := client.ListTags(ctx, repository)
	if err != nil {
		result.gaps = append(result.gaps, registryGap(ref.Familiar(), "list tags", err))
	} else {
		result.checked = true
		name := ref
		name.Tag, name.Digest = "", ""
		image := &Image{Image: name.Familiar(), Current: ref.Tag, Latest: ref.Tag, Locations: locations}
		if update, ok := imageref.Best(imageref.ParseTag(ref.Tag), tags); ok {
			image.Latest, image.UpdateType = update.Tag.Raw, update.Classification
			if change := update.VariantVersionChange; change != nil {
				image.VariantVersionChange = &VariantChange{From: change.From, To: change.To}
			}
			if update.Classification == imageref.Major && stateful(ref.Repository) {
				image.Note = "Read the release notes and take a backup before upgrading."
			}
		}
		result.image = image
	}
	if ref.Digest != "" {
		// Resolve the mutable tag, not the pinned digest, to detect a rebuild of this version.
		digest, err := client.Digest(ctx, repository+":"+ref.Tag)
		if err != nil {
			result.gaps = append(result.gaps, registryGap(ref.Familiar(), "resolve tag digest", err))
		} else {
			pinnedAlgorithm, _, _ := strings.Cut(ref.Digest, ":")
			currentAlgorithm, _, _ := strings.Cut(digest, ":")
			if pinnedAlgorithm != currentAlgorithm {
				result.gaps = append(result.gaps, output.Unavailable{What: ref.Familiar(), Reason: "digest_algorithm_mismatch", Detail: "cannot compare " + pinnedAlgorithm + " and " + currentAlgorithm + " digests"})
			} else {
				result.checked = true
				if digest != ref.Digest {
					result.drift = &DigestDrift{Image: ref.Familiar(), Current: ref.Digest, Latest: digest, Locations: locations}
				}
			}
		}
	}
	return result
}

func registryGap(image, operation string, err error) output.Unavailable {
	reason, detail := "registry_failed", "registry request failed"
	for _, kind := range []struct {
		err    error
		reason string
	}{
		{registry.ErrNotFound, "registry_not_found"}, {registry.ErrUnauthorized, "registry_unauthorized"},
		{registry.ErrRateLimited, "registry_rate_limited"}, {registry.ErrTimeout, "registry_timeout"},
		{registry.ErrNetwork, "registry_network"}, {registry.ErrInvalid, "registry_invalid"},
		{registry.ErrPageLimit, "registry_page_limit"}, {context.Canceled, "registry_canceled"},
		{registry.ErrCredentialHelper, "registry_credential_helper"},
	} {
		if errors.Is(err, kind.err) {
			reason, detail = kind.reason, kind.err.Error()
			break
		}
	}
	var failure *registry.Error
	if errors.As(err, &failure) && failure.Detail != "" {
		detail = failure.Detail
	}
	return output.Unavailable{What: image, Reason: reason, Detail: operation + ": " + detail}
}

func distinct(refs []Reference) []Reference {
	grouped := make(map[string]Reference)
	for _, ref := range refs {
		// The raw text tells apart only references that expand to no image name; otherwise two spellings
		// of one image would be listed twice.
		key := "unresolved:" + ref.Image + "\x00" + strings.Join(ref.UnresolvedVariables, "\x00")
		if ref.Image == "" {
			key = "empty:" + ref.Raw
		}
		if ref.Resolved {
			key = "resolved:" + ref.Image
			if parsed, err := imageref.Parse(ref.Image); err == nil {
				key = "resolved:" + parsed.String()
			}
		}
		previous, exists := grouped[key]
		if !exists {
			previous = ref
			previous.Locations = []output.Location{}
		}
		previous.Locations = append(previous.Locations, ref.Locations...)
		grouped[key] = previous
	}
	result := make([]Reference, 0, len(grouped))
	for _, key := range slices.Sorted(maps.Keys(grouped)) {
		ref := grouped[key]
		slices.SortFunc(ref.Locations, func(a, b output.Location) int {
			if n := strings.Compare(a.File, b.File); n != 0 {
				return n
			}
			return cmp.Compare(a.Line, b.Line)
		})
		ref.Locations = slices.Compact(ref.Locations)
		result = append(result, ref)
	}
	return result
}

func stateful(repository string) bool {
	parts := strings.Split(repository, "/")
	switch parts[len(parts)-1] {
	case "postgres", "mysql", "mariadb", "mongo", "redis", "valkey", "rabbitmq", "kafka", "elasticsearch", "opensearch", "clickhouse", "cassandra", "qdrant", "weaviate", "milvus", "etcd", "minio":
		return true
	}
	return false
}

func (r Report) Rejects(threshold string) bool {
	switch threshold {
	case "major":
		return r.Summary.Major > 0
	case "minor":
		return r.Summary.Major+r.Summary.Minor > 0
	case "patch":
		return r.Summary.Major+r.Summary.Minor+r.Summary.Patch > 0
	}
	return false
}
