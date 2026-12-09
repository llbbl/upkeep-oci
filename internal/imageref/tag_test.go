package imageref

import (
	"reflect"
	"strings"
	"testing"
)

func TestParseTag(t *testing.T) {
	tests := []struct {
		raw, prefix, version, variant, family, variantVersion, prerelease string
	}{
		{"22-alpine3.20", "", "22", "alpine3.20", "alpine", "3.20", ""},
		{"22.11-alpine3.20", "", "22.11", "alpine3.20", "alpine", "3.20", ""},
		{"17.5-bookworm", "", "17.5", "bookworm", "bookworm", "", ""},
		{"3.13-slim", "", "3.13", "slim", "slim", "", ""},
		{"v1.18.1", "v", "1.18.1", "", "", "", ""},
		{"1.27", "", "1.27", "", "", "", ""},
		{"8", "", "8", "", "", "", ""},
		{"24.04", "", "24.04", "", "", "", ""},
		{"2024.11.1", "", "2024.11.1", "", "", "", ""},
		{"1.2.3.4", "", "1.2.3.4", "", "", "", ""},
		{"1.2-slim-bookworm", "", "1.2", "slim-bookworm", "slim-bookworm", "", ""},
		{"1.2-rc1", "", "1.2", "", "", "", "rc1"},
		{"1.2-beta2-alpine3.20", "", "1.2", "alpine3.20", "alpine", "3.20", "beta2"},
		{"1.2-alpine3.20-rc.1", "", "1.2", "alpine3.20", "alpine", "3.20", "rc.1"},
	}
	for _, tt := range tests {
		t.Run(tt.raw, func(t *testing.T) {
			want := Tag{Raw: tt.raw, Prefix: tt.prefix, Version: strings.Split(tt.version, "."), Variant: tt.variant, Family: tt.family, VariantVersion: tt.variantVersion, Prerelease: tt.prerelease}
			if got := ParseTag(tt.raw); !reflect.DeepEqual(got, want) {
				t.Fatalf("ParseTag(%q) = %+v; want %+v", tt.raw, got, want)
			}
		})
	}
}

func TestUnversioned(t *testing.T) {
	for _, raw := range []string{"latest", "stable", "bookworm", "lts", "edge", "deadbeef", "123abcd", strings.Repeat("a", 64), "", "v", "1.2.3.4.5", "1..2", "1.2_foo", "1.2-", "1.2 bad", "1.2@sha256:abc"} {
		t.Run(raw, func(t *testing.T) {
			got := ParseTag(raw)
			if !got.Unversioned || got.Raw != raw || len(got.Version) != 0 {
				t.Fatalf("ParseTag(%q) = %+v; want unversioned", raw, got)
			}
			if _, ok := Best(got, []string{"2.3", "24", "99.99.99"}); ok {
				t.Fatal("unversioned tag offered an update")
			}
		})
	}
	if _, ok := Best(Tag{}, []string{"1"}); ok {
		t.Fatal("zero tag offered an update")
	}
}

type bestCase struct {
	name, current string
	candidates    []string
	want          string
	kind          Classification
	change        *VersionChange
}

func checkBest(t *testing.T, cases []bestCase) {
	t.Helper()
	for _, tt := range cases {
		t.Run(tt.name, func(t *testing.T) {
			got, ok := Best(ParseTag(tt.current), tt.candidates)
			if ok != (tt.want != "") {
				t.Fatalf("Best(%q, %q) = %+v, %v; want %q", tt.current, tt.candidates, got, ok, tt.want)
			}
			if !ok {
				if !reflect.DeepEqual(got, Update{}) {
					t.Fatalf("no update returned nonzero result: %+v", got)
				}
				return
			}
			if !reflect.DeepEqual(got.Tag, ParseTag(tt.want)) || got.Classification != tt.kind || !reflect.DeepEqual(got.VariantVersionChange, tt.change) {
				t.Fatalf("Best = %+v (change %+v); want %q, %s, %+v", got, got.VariantVersionChange, tt.want, tt.kind, tt.change)
			}
		})
	}
}

func TestBestPrecision(t *testing.T) {
	checkBest(t, []bestCase{
		{"one", "22", []string{"25.1.0", "24", "24.1"}, "24", Major, nil},
		{"two", "22.11", []string{"24.1.0", "24", "22.12"}, "22.12", Minor, nil},
		{"two major", "22.11", []string{"24.1", "24.1.0"}, "24.1", Major, nil},
		{"three", "1.2.3", []string{"2", "2.1", "1.2.4", "2.1.1.1"}, "1.2.4", Patch, nil},
		{"four", "1.2.3.4", []string{"1.2.4", "1.2.3.5"}, "1.2.3.5", Patch, nil},
		{"different only", "22", []string{"24.1", "24.1.0", "24.1.0.0"}, "", "", nil},
	})
}

func TestBestFamily(t *testing.T) {
	checkBest(t, []bestCase{
		{"alpine", "22-alpine3.20", []string{"25-bookworm", "24-alpine3.21", "26-slim"}, "24-alpine3.21", Major, &VersionChange{"3.20", "3.21"}},
		{"named", "17.5-bookworm", []string{"18.1-slim-bookworm", "17.6-bookworm"}, "17.6-bookworm", Minor, nil},
		{"empty", "1.2", []string{"9.9-alpine", "1.3"}, "1.3", Minor, nil},
		{"different", "17.5-bookworm", []string{"18.1-slim-bookworm", "19.1-alpine", "20.1"}, "", "", nil},
		{"empty negative", "1.2", []string{"9.9-bookworm"}, "", "", nil},
	})
}

func TestBestPrefix(t *testing.T) {
	checkBest(t, []bestCase{
		{"v", "v1.18.1", []string{"2.0.0", "v1.19.0"}, "v1.19.0", Minor, nil},
		{"bare", "1.18.1", []string{"v2.0.0", "1.19.0"}, "1.19.0", Minor, nil},
		{"v negative", "v1.18.1", []string{"2.0.0"}, "", "", nil},
		{"bare negative", "1.18.1", []string{"v2.0.0"}, "", "", nil},
	})
}

func TestBestNumeric(t *testing.T) {
	checkBest(t, []bestCase{
		{"numeric", "1.9", []string{"1.10", "1.8", "1.11"}, "1.11", Minor, nil},
		{"lexically larger", "1.10", []string{"1.9"}, "", "", nil},
		{"calendar", "24.04", []string{"24.10", "24.09"}, "24.10", Minor, nil},
		{"calendar three", "2024.11.1", []string{"2024.12.1", "2024.9.9"}, "2024.12.1", Minor, nil},
		{"leading zeros equal", "1.09", []string{"1.9", "01.009"}, "", "", nil},
		{"overflow", "1.999999999999999999999999", []string{"1.1000000000000000000000000"}, "1.1000000000000000000000000", Minor, nil},
		{"tie deterministic", "1.9", []string{"1.010", "1.10"}, "1.010", Minor, nil},
		{"tie reversed", "1.9", []string{"1.10", "1.010"}, "1.010", Minor, nil},
	})
}

func TestBestPrerelease(t *testing.T) {
	checkBest(t, []bestCase{
		{"stable ignores rc", "1.2", []string{"1.4-rc1", "1.3"}, "1.3", Minor, nil},
		{"stable excludes all markers", "1.2", []string{"1.3-rc1", "1.3-beta2", "1.3-alpha", "1.3-dev", "1.3-nightly", "1.3-preview"}, "", "", nil},
		{"newer rc", "1.2-rc9", []string{"1.2-rc10", "1.2-rc2", "1.3-rc1"}, "1.2-rc10", Patch, nil},
		{"promotion", "1.2-rc1", []string{"1.2"}, "1.2", Patch, nil},
		{"new stable", "1.2-beta2", []string{"1.3", "1.4-rc1"}, "1.3", Minor, nil},
		{"channel order", "1.2-alpha", []string{"1.2-beta2", "1.2-rc1", "1.2-dev"}, "1.2-rc1", Patch, nil},
		{"variant prerelease", "1.2-rc1-alpine3.20", []string{"1.2-rc2-alpine3.20"}, "1.2-rc2-alpine3.20", Patch, nil},
		{"stable variant excludes prerelease", "1.2-alpine3.20", []string{"1.3-alpine3.21-rc1"}, "", "", nil},
		{"older prerelease", "1.2-rc10", []string{"1.2-rc2", "1.2-beta20", "1.1", "1.3-rc11"}, "", "", nil},
		{"older prerelease higher variant", "1.2-rc2-alpine3.20", []string{"1.2-rc1-alpine3.21"}, "", "", nil},
		{"dotted rc", "1.2-rc.9", []string{"1.2-rc.10"}, "1.2-rc.10", Patch, nil},
		{"equivalent rc", "1.2-rc.1", []string{"1.2-rc1"}, "", "", nil},
	})
}

func TestBestVariantVersion(t *testing.T) {
	checkBest(t, []bestCase{
		{"main classification unchanged", "22-alpine3.20", []string{"24-alpine3.21"}, "24-alpine3.21", Major, &VersionChange{"3.20", "3.21"}},
		{"unchanged", "22-alpine3.20", []string{"24-alpine3.20"}, "24-alpine3.20", Major, nil},
		{"variant only", "22-alpine3.20", []string{"22-alpine3.21"}, "22-alpine3.21", Variant, &VersionChange{"3.20", "3.21"}},
		{"highest variant", "22-alpine3.9", []string{"22-alpine3.10", "22-alpine3.11", "22-alpine3.8"}, "22-alpine3.11", Variant, &VersionChange{"3.9", "3.11"}},
		{"main first then variant", "22-alpine3.20", []string{"22-alpine3.99", "24-alpine3.21", "24-alpine3.22", "24-alpine3.9"}, "24-alpine3.22", Major, &VersionChange{"3.20", "3.22"}},
		{"new main lower variant", "22-alpine3.20", []string{"24-alpine3.19"}, "24-alpine3.19", Major, &VersionChange{"3.20", "3.19"}},
		{"version introduced", "22-alpine", []string{"22-alpine3.20"}, "", "", nil},
		{"older variant", "22-alpine3.20", []string{"22-alpine3.19", "22-alpine3.9", "22-alpine3.020", "22-alpine"}, "", "", nil},
		{"unversioned family unchanged", "22-alpine", []string{"22-alpine", "22-bookworm"}, "", "", nil},
	})
}

func TestBestVariantVersionPresence(t *testing.T) {
	checkBest(t, []bestCase{
		{"unversioned prefers unversioned", "1.22-alpine", []string{"1.27-alpine", "1.27-alpine3.25", "1.27"}, "1.27-alpine", Minor, nil},
		{"unversioned rejects versioned", "1.22-alpine", []string{"1.27-alpine3.25"}, "", "", nil},
		{"versioned prefers versioned", "1.22-alpine3.19", []string{"1.27-alpine", "1.27-alpine3.25"}, "1.27-alpine3.25", Minor, &VersionChange{"3.19", "3.25"}},
		{"versioned rejects unversioned", "1.22-alpine3.19", []string{"1.27-alpine"}, "", "", nil},
		{"bookworm unaffected", "17.5-bookworm", []string{"17.6-bookworm"}, "17.6-bookworm", Minor, nil},
		{"slim unaffected", "3.13-slim", []string{"3.14-slim"}, "3.14-slim", Minor, nil},
		{"variant only preserved", "22-alpine3.20", []string{"22-alpine3.21"}, "22-alpine3.21", Variant, &VersionChange{"3.20", "3.21"}},
		{"main and variant change preserved", "22-alpine3.20", []string{"24-alpine3.21"}, "24-alpine3.21", Major, &VersionChange{"3.20", "3.21"}},
	})
}

func TestBestClassification(t *testing.T) {
	checkBest(t, []bestCase{
		{"major", "1.2.3", []string{"2.0.0"}, "2.0.0", Major, nil},
		{"minor", "1.2.3", []string{"1.3.0"}, "1.3.0", Minor, nil},
		{"patch", "1.2.3", []string{"1.2.4"}, "1.2.4", Patch, nil},
		{"fourth", "1.2.3.4", []string{"1.2.3.5"}, "1.2.3.5", Patch, nil},
		{"older major", "2.0.0", []string{"1.99.99"}, "", "", nil},
		{"older minor", "1.3.0", []string{"1.2.99"}, "", "", nil},
		{"older patch", "1.2.4", []string{"1.2.3"}, "", "", nil},
	})
}

func TestBestNothingNewer(t *testing.T) {
	checkBest(t, []bestCase{
		{"empty", "1.2.3", nil, "", "", nil},
		{"equal", "1.2.3", []string{"1.2.3", "1.2.3"}, "", "", nil},
		{"older", "1.2.3", []string{"0.99.99", "1.1.99", "1.2.2"}, "", "", nil},
		{"unversioned candidates", "1.2.3", []string{"latest", "deadbeef", "1.2.4.5.6"}, "", "", nil},
		{"positive control", "1.2.3", []string{"1.2.3", "1.2.4"}, "1.2.4", Patch, nil},
	})
}

func FuzzParseTag(f *testing.F) {
	for _, seed := range []string{"22-alpine3.20", "v1.18.1", "1.2-rc1", "latest", "deadbeef", "1.2.3.4", "1.2-beta2-alpine3.20", ""} {
		f.Add(seed)
	}
	f.Fuzz(func(t *testing.T, raw string) {
		tag := ParseTag(raw)
		if tag.Raw != raw || !reflect.DeepEqual(tag, ParseTag(raw)) {
			t.Fatalf("tag not preserved or nondeterministic: %+v", tag)
		}
		if tag.Unversioned {
			return
		}
		ref, err := Parse("app:" + raw)
		if err != nil {
			t.Fatalf("versioned tag rejected in reference: %v", err)
		}
		again, err := Parse(ref.String())
		if err != nil || again != ref {
			t.Fatalf("tag reference round trip: %+v, %v", again, err)
		}
		if _, ok := Best(tag, []string{raw}); ok {
			t.Fatal("identical tag offered as newer")
		}
	})
}
