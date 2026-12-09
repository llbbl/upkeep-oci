package imageref

import (
	"regexp"
	"strings"
)

type Tag struct {
	Raw            string
	Prefix         string
	Version        []string
	Variant        string
	Family         string
	VariantVersion string
	Prerelease     string
	Unversioned    bool
}

type Classification string

const (
	Major   Classification = "major"
	Minor   Classification = "minor"
	Patch   Classification = "patch"
	Variant Classification = "variant"
)

type VersionChange struct {
	From string
	To   string
}

type Update struct {
	Tag                  Tag
	Classification       Classification
	VariantVersionChange *VersionChange
}

var (
	versionPattern        = regexp.MustCompile(`^(v?)([0-9]+(?:\.[0-9]+){0,3})(?:-(.+))?$`)
	variantVersionPattern = regexp.MustCompile(`[0-9]+(?:\.[0-9]+)*$`)
	prereleasePattern     = regexp.MustCompile(`^(alpha|beta|rc|dev|nightly|preview)([0-9]*(?:\.[0-9]+)*)$`)
)

func ParseTag(raw string) Tag {
	tag := Tag{Raw: raw, Unversioned: true}
	if !tagPattern.MatchString(raw) {
		return tag
	}
	match := versionPattern.FindStringSubmatch(raw)
	if match == nil {
		return tag
	}
	tag.Prefix = match[1]
	tag.Version = strings.Split(match[2], ".")
	tag.Unversioned = false
	parts := strings.Split(match[3], "-")
	for i, part := range parts {
		if prereleasePattern.MatchString(part) {
			tag.Prerelease = part
			parts = append(parts[:i], parts[i+1:]...)
			break
		}
	}
	tag.Variant = strings.Join(parts, "-")
	tag.VariantVersion = variantVersionPattern.FindString(tag.Variant)
	tag.Family = strings.TrimSuffix(tag.Variant, tag.VariantVersion)
	if tag.Variant != "" && tag.Family == "" {
		tag.Family, tag.VariantVersion = tag.Variant, ""
	}
	return tag
}

func Best(current Tag, candidates []string) (Update, bool) {
	if current.Unversioned || len(current.Version) == 0 {
		return Update{}, false
	}
	best := current
	found := false
	for _, raw := range candidates {
		candidate := ParseTag(raw)
		if candidate.Unversioned || len(candidate.Version) != len(current.Version) ||
			candidate.Prefix != current.Prefix || candidate.Family != current.Family ||
			(candidate.VariantVersion == "") != (current.VariantVersion == "") {
			continue
		}
		mainOrder := compareNumbers(candidate.Version, current.Version)
		if candidate.Prerelease != "" && (current.Prerelease == "" || mainOrder != 0) {
			continue
		}
		if mainOrder == 0 && comparePrerelease(candidate.Prerelease, current.Prerelease) < 0 {
			continue
		}
		if compareTags(candidate, current) <= 0 {
			continue
		}
		if !found || compareTags(candidate, best) > 0 || compareTags(candidate, best) == 0 && candidate.Raw < best.Raw {
			best, found = candidate, true
		}
	}
	if !found {
		return Update{}, false
	}
	update := Update{Tag: best, Classification: classify(current, best)}
	from, to := current.VariantVersion, best.VariantVersion
	// An absent variant version and an explicit zero compare equal as numbers but are different tags.
	if (from == "") != (to == "") || compareNumbers(strings.Split(from, "."), strings.Split(to, ".")) != 0 {
		update.VariantVersionChange = &VersionChange{From: from, To: to}
	}
	return update, true
}

func classify(current, candidate Tag) Classification {
	for i := range current.Version {
		if compareNumber(current.Version[i], candidate.Version[i]) != 0 {
			switch i {
			case 0:
				return Major
			case 1:
				return Minor
			default:
				return Patch
			}
		}
	}
	if comparePrerelease(current.Prerelease, candidate.Prerelease) != 0 {
		return Patch
	}
	return Variant
}

func compareTags(a, b Tag) int {
	if order := compareNumbers(a.Version, b.Version); order != 0 {
		return order
	}
	if order := compareNumbers(strings.Split(a.VariantVersion, "."), strings.Split(b.VariantVersion, ".")); order != 0 {
		return order
	}
	return comparePrerelease(a.Prerelease, b.Prerelease)
}

func comparePrerelease(a, b string) int {
	if a == b {
		return 0
	}
	if a == "" {
		return 1
	}
	if b == "" {
		return -1
	}
	left, right := prereleasePattern.FindStringSubmatch(a), prereleasePattern.FindStringSubmatch(b)
	ranks := map[string]int{"dev": 0, "nightly": 1, "alpha": 2, "beta": 3, "preview": 4, "rc": 5}
	if order := ranks[left[1]] - ranks[right[1]]; order != 0 {
		return order
	}
	return compareNumbers(strings.Split(strings.TrimPrefix(left[2], "."), "."), strings.Split(strings.TrimPrefix(right[2], "."), "."))
}

func compareNumbers(a, b []string) int {
	for i := 0; i < len(a) || i < len(b); i++ {
		left, right := "", ""
		if i < len(a) {
			left = a[i]
		}
		if i < len(b) {
			right = b[i]
		}
		if order := compareNumber(left, right); order != 0 {
			return order
		}
	}
	return 0
}

func compareNumber(a, b string) int {
	// Comparing canonical digit strings avoids overflow even for long numeric tags.
	a, b = strings.TrimLeft(a, "0"), strings.TrimLeft(b, "0")
	if len(a) != len(b) {
		return len(a) - len(b)
	}
	return strings.Compare(a, b)
}
