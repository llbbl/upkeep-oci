package imageref

import (
	"strings"
	"testing"
)

func TestFamiliarPreservesDestination(t *testing.T) {
	for _, tt := range []struct{ raw, familiar string }{
		{"docker.io/localhost/app:1", "docker.io/localhost/app:1"},
		{"docker.io/example.com/app:1", "docker.io/example.com/app:1"},
		{"docker.io/library/team/app:1", "docker.io/library/team/app:1"},
		{"docker.io/library/app:1", "app:1"},
		{"docker.io/team/app:1", "team/app:1"},
		{"localhost/app:1", "localhost/app:1"},
	} {
		t.Run(tt.raw, func(t *testing.T) {
			ref, err := Parse(tt.raw)
			if err != nil {
				t.Fatal(err)
			}
			short := ref.Familiar()
			if short != tt.familiar {
				t.Fatalf("Familiar() = %q; want %q", short, tt.familiar)
			}
			again, err := Parse(short)
			if err != nil || again != ref {
				t.Fatalf("Familiar changed destination: %+v -> %+v, %v", ref, again, err)
			}
		})
	}
}

func TestNumericVariantFamily(t *testing.T) {
	checkBest(t, []bestCase{
		{"bare excludes numeric suffix", "1.2", []string{"1.2-42", "2.0-42"}, "", "", nil},
		{"numeric suffix excludes bare", "1.2-42", []string{"2.0"}, "", "", nil},
		{"distinct numeric families", "1.2-42", []string{"1.2-43", "2.0-43"}, "", "", nil},
		{"same numeric family", "1.2-42", []string{"1.3-42"}, "1.3-42", Minor, nil},
	})
	if tag := ParseTag("1.2-42"); tag.Family != "42" || tag.VariantVersion != "" {
		t.Fatalf("numeric suffix must remain a separate family: %+v", tag)
	}
}

func TestDecimalTags(t *testing.T) {
	checkBest(t, []bestCase{
		{"daily", "20261207", []string{"20261208", "20261206"}, "20261208", Major, nil},
		{"long decimal", "12345678901234567890", []string{"12345678901234567891"}, "12345678901234567891", Major, nil},
		{"older decimal", "20261208", []string{"20261207", "020261208"}, "", "", nil},
		{"hash excluded", "20261207", []string{"abc123de", "ffffffff"}, "", "", nil},
	})
	if tag := ParseTag("12345678"); tag.Unversioned || len(tag.Version) != 1 {
		t.Fatalf("all-decimal tag must remain a numeric version: %+v", tag)
	}
}

func TestEquivalentVersionForms(t *testing.T) {
	checkBest(t, []bestCase{
		{"equivalent prerelease variant update", "1.2-rc1-alpine3.20", []string{"1.2-rc.1-alpine3.21"}, "1.2-rc.1-alpine3.21", Variant, &VersionChange{"3.20", "3.21"}},
		{"equivalent variant on main update", "22-alpine3.020", []string{"24-alpine3.20"}, "24-alpine3.20", Major, nil},
		{"equivalent prerelease only", "1.2-rc1-alpine3.20", []string{"1.2-rc.1-alpine3.020"}, "", "", nil},
		{"different prerelease", "1.2-rc1-alpine3.20", []string{"1.2-rc.2-alpine3.21"}, "1.2-rc.2-alpine3.21", Patch, &VersionChange{"3.20", "3.21"}},
		{"different variant", "22-alpine3.020", []string{"24-alpine3.21"}, "24-alpine3.21", Major, &VersionChange{"3.020", "3.21"}},
		{"explicit zero to absent", "1-build0", []string{"2-build"}, "2-build", Major, &VersionChange{"0", ""}},
		{"absent to explicit zero", "1-build", []string{"2-build0"}, "2-build0", Major, &VersionChange{"", "0"}},
		{"absent on both sides", "1-build", []string{"2-build"}, "2-build", Major, nil},
	})
}

func TestRegistryValidation(t *testing.T) {
	for _, raw := range []string{"[::1]:5000/app:dev", "[2001:DB8::1]/team/app:1", "registry.example.com/team/app:1", "my-registry:5000/app"} {
		t.Run(raw, func(t *testing.T) {
			ref, err := Parse(raw)
			if err != nil {
				t.Fatal(err)
			}
			again, err := Parse(ref.String())
			if err != nil || again != ref {
				t.Fatalf("registry round trip changed: %+v -> %+v, %v", ref, again, err)
			}
		})
	}
	for _, raw := range []string{"registry..example.com/team/app:1", "registry.-example.com/app", "registry.example-.com/app", "[:::]:5000/app", "[::ffff:192.0.2.1]:5000/app", "[127.0.0.1]:5000/app", "[::1]extra/app", "[::g]:5000/app", "[::1]:oops/app"} {
		t.Run(raw, func(t *testing.T) {
			if _, err := Parse(raw); err == nil {
				t.Fatal("malformed registry accepted")
			}
		})
	}
}

func TestHexIdentifierName(t *testing.T) {
	id := strings.Repeat("0123456789abcdef", 4)
	if _, err := Parse(id); err == nil {
		t.Fatal("bare 64-character hexadecimal identifier accepted as a name")
	}
	ref, err := Parse("docker.io/library/" + id)
	if err != nil {
		t.Fatal(err)
	}
	if got := ref.Familiar(); got != ref.String() {
		t.Fatalf("Familiar() = %q; want the full form %q", got, ref.String())
	}
	tagged, err := Parse(id + ":1")
	if err != nil || tagged.Familiar() != id+":1" {
		t.Fatalf("tagged hexadecimal name: %+v, %v", tagged, err)
	}
}
