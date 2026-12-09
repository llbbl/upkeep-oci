package compose

import (
	"os"
	"path/filepath"
	"reflect"
	"strings"
	"testing"
)

type wantService struct {
	name, raw, value, source string
	line                     int
	missing                  []string
	context, dockerfile      string
}

func TestLoad(t *testing.T) {
	tests := []struct {
		name, fixture string
		opts          Options
		services      []wantService
		warnings      int
		warningText   string
		warningLine   int
		failure       bool
	}{
		{name: "plain", fixture: "plain.yaml", services: []wantService{{name: "web", raw: "nginx:1.27", value: "nginx:1.27", line: 3}}},
		{name: "defaults", fixture: "defaults.yaml", services: []wantService{
			{name: "hard", raw: "postgres:${TAG-17}", value: "postgres:17", line: 5},
			{name: "nested", raw: "postgres:${OUTER:-${INNER:-17}}", value: "postgres:17", line: 7},
			{name: "soft", raw: "postgres:${TAG:-17}", value: "postgres:17", line: 3},
		}},
		{name: "empty variable defaults", fixture: "defaults.yaml", opts: Options{Variables: map[string]string{"TAG": ""}}, services: []wantService{
			{name: "hard", raw: "postgres:${TAG-17}", value: "postgres:", line: 5},
			{name: "nested", raw: "postgres:${OUTER:-${INNER:-17}}", value: "postgres:17", line: 7},
			{name: "soft", raw: "postgres:${TAG:-17}", value: "postgres:17", line: 3},
		}},
		{name: "unresolved", fixture: "unresolved.yaml", services: []wantService{
			{name: "db", raw: "${REGISTRY}/postgres:${TAG}-${TAG}", value: "${REGISTRY}/postgres:${TAG}-${TAG}", line: 3, missing: []string{"REGISTRY", "TAG"}},
		}},
		{name: "required variable", fixture: "required.yaml", services: []wantService{
			{name: "db", raw: "postgres:${TAG:?provide a tag}", value: "postgres:${TAG:?provide a tag}", line: 3, missing: []string{"TAG"}},
		}},
		{name: "supplied variables", fixture: "unresolved.yaml", opts: Options{Variables: map[string]string{"REGISTRY": "registry.example", "TAG": "18"}}, services: []wantService{
			{name: "db", raw: "${REGISTRY}/postgres:${TAG}-${TAG}", value: "registry.example/postgres:18-18", line: 3},
		}},
		{name: "digest", fixture: "digest.yaml", services: []wantService{
			{name: "db", raw: "postgres:17@sha256:aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa", value: "postgres:17@sha256:aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa", line: 3},
		}},
		{name: "build sources", fixture: "build.yaml", services: []wantService{
			{name: "both", raw: "example/app:2", value: "example/app:2", line: 9, context: "app", dockerfile: "app/Dockerfile"},
			{name: "inline", context: "inline"},
			{name: "long", context: "long", dockerfile: "long/deploy/Dockerfile.prod"},
			{name: "short", context: "short", dockerfile: "short/Dockerfile"},
		}},
		{name: "multiple services and profiles", fixture: "multiple.yaml", services: []wantService{
			{name: "cache", raw: "redis:7", value: "redis:7", line: 8},
			{name: "db", raw: "postgres:17", value: "postgres:17", line: 5},
			{name: "web", raw: "nginx:1.27", value: "nginx:1.27", line: 3},
		}},
		{name: "extends", fixture: "extends.yaml", services: []wantService{
			{name: "base", raw: "postgres:${TAG:-17}", value: "postgres:17", line: 3, context: "db", dockerfile: "db/Dockerfile"},
			{name: "external", raw: "redis:${REDIS_TAG:-7}", value: "redis:7", source: "sibling/base.yaml", line: 3, context: "sibling/cache", dockerfile: "sibling/cache/Dockerfile.cache"},
			{name: "inherited", raw: "postgres:${TAG:-17}", value: "postgres:17", line: 3, context: "db", dockerfile: "db/Dockerfile"},
			{name: "overridden", raw: "postgres:16", value: "postgres:16", line: 10, context: "db", dockerfile: "db/Dockerfile"},
		}},
		{name: "include", fixture: "include.yaml", services: []wantService{
			{name: "base", raw: "redis:${REDIS_TAG:-7}", value: "redis:7", source: "sibling/base.yaml", line: 3, context: "sibling/cache", dockerfile: "sibling/cache/Dockerfile.cache"},
			{name: "other", raw: "alpine:3.21", value: "alpine:3.21", source: "sibling/other.yaml", line: 3},
			{name: "web", raw: "nginx:1.27", value: "nginx:1.27", line: 7},
		}},
		{name: "missing include", fixture: "missing-include.yaml", warnings: 1, warningText: "does-not-exist.yaml", warningLine: 4, services: []wantService{{name: "web", raw: "nginx:1.27", value: "nginx:1.27", line: 7}}},
		{name: "missing referenced files", fixture: "missing-files.yaml", services: []wantService{{name: "web", raw: "nginx:1.27", value: "nginx:1.27", line: 3}}},
		{name: "escaped dollars", fixture: "escaped.yaml", services: []wantService{{name: "db", raw: "registry/$$NAME:${TAG:-17}", value: "registry/$NAME:17", line: 3}}},
		{name: "anchors", fixture: "anchors.yaml", services: []wantService{
			{name: "cache", raw: "redis:7", value: "redis:7", line: 8},
			{name: "db", raw: "postgres:${TAG:-17}", value: "postgres:17", line: 2},
		}},
		{name: "unrelated runtime settings", fixture: "runtime-settings.yaml", warnings: 2, warningText: "obsolete", services: []wantService{
			{name: "web", raw: "nginx:${TAG}", value: "nginx:${TAG}", line: 4, missing: []string{"TAG"}},
		}},
		{name: "build defaults", fixture: "build-variables.yaml", services: []wantService{
			{name: "app", raw: "app:${TAG:-1}", value: "app:1", line: 3, context: "app", dockerfile: "app/Dockerfile.dev"},
		}},
		{name: "build supplied variables", fixture: "build-variables.yaml", opts: Options{Variables: map[string]string{"CONTEXT": "./custom", "DOCKERFILE": "special.Dockerfile"}}, services: []wantService{
			{name: "app", raw: "app:${TAG:-1}", value: "app:1", line: 3, context: "custom", dockerfile: "custom/special.Dockerfile"},
		}},
		{name: "empty", fixture: "empty.yaml"},
		{name: "invalid YAML", fixture: "invalid.yaml", failure: true},
		{name: "invalid Compose", fixture: "invalid-service.yaml", failure: true},
		{name: "multiple documents", fixture: "multi-document.yaml", services: []wantService{
			{name: "db", raw: "postgres:17", value: "postgres:17", line: 7},
			{name: "web", raw: "nginx:1.27", value: "nginx:1.27", line: 3},
		}},
		{name: "extends cycle", fixture: "cycle.yaml", failure: true},
		{name: "missing root", fixture: "absent.yaml", failure: true},
		{name: "invalid interpolation", fixture: "invalid-interpolation.yaml", failure: true},
		{name: "include cycle", fixture: "include-cycle.yaml", failure: true},
		{name: "invalid included file", fixture: "include-invalid.yaml", failure: true},
		{name: "missing extended file in include", fixture: "include-missing-base.yaml", failure: true},
		{name: "inherited build context", fixture: "extends-build-context.yaml", services: []wantService{
			{name: "app", context: "src", dockerfile: "src/Dockerfile.dev"},
			{name: "base", context: "src", dockerfile: "src/Dockerfile"},
		}},
		{name: "include project directory", fixture: "include-project-directory.yaml", services: []wantService{
			{name: "app", context: "project/app", dockerfile: "project/app/Dockerfile"},
		}},
		{name: "include override paths", fixture: "include-overrides.yaml", services: []wantService{
			{name: "app", raw: "nginx:2", value: "nginx:2", source: "overrides/dev.yaml", line: 3, context: "group/dev", dockerfile: "group/dev/Dockerfile"},
		}},
		{name: "image reset tag", fixture: "include-reset.yaml", services: []wantService{
			{name: "app", context: "reset/src", dockerfile: "reset/src/Dockerfile.base"},
		}},
		{name: "image override tag", fixture: "include-override-tag.yaml", services: []wantService{
			{name: "app", raw: "alpine:3.22", value: "alpine:3.22", source: "reset/override.yaml", line: 3, context: "reset/alt", dockerfile: "reset/alt/Dockerfile"},
		}},
		{name: "default network", fixture: "default-network.yaml", services: []wantService{{name: "api", raw: "alpine:3.23", value: "alpine:3.23", line: 3}}},
		{name: "reset in an override file", fixture: "reset-override.yaml", services: []wantService{{name: "api", context: ".", dockerfile: "Dockerfile"}}},
		{name: "reset in a later document", fixture: "reset-document.yaml", services: []wantService{{name: "api", context: ".", dockerfile: "Dockerfile"}}},
		{name: "aliased include list", fixture: "include-alias.yaml", warnings: 1, warningText: "does-not-exist.yaml", warningLine: 2, services: []wantService{{name: "api", raw: "alpine:3.23", value: "alpine:3.23", line: 6}}},
		{name: "reset inside an override", fixture: "override-reset.yaml", services: []wantService{{name: "api", raw: "nginx:1.28", value: "nginx:1.28", line: 8}}},
		{name: "invalid empty service", fixture: "invalid-empty-service.yaml", failure: true},
		{name: "invalid dependency", fixture: "invalid-dependency.yaml", failure: true},
		{name: "invalid dockerfiles", fixture: "invalid-dockerfiles.yaml", failure: true},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			path := filepath.Join("testdata", tt.fixture)
			file, err := Load(path, tt.opts)
			if tt.failure {
				if err == nil || !strings.Contains(err.Error(), path) {
					t.Fatalf("Load error = %v, want error naming %s", err, path)
				}
				return
			}
			if err != nil {
				t.Fatal(err)
			}
			if len(file.Warnings) != tt.warnings {
				t.Fatalf("warnings = %v, want %d", file.Warnings, tt.warnings)
			}
			if tt.warnings > 0 && !strings.Contains(file.Warnings[0].Message, tt.warningText) {
				t.Fatalf("warning lacks %q: %+v", tt.warningText, file.Warnings)
			}
			if tt.warningLine > 0 && (file.Warnings[0].Location.Line != tt.warningLine || file.Warnings[0].Location.File != filepath.ToSlash(path)) {
				t.Fatalf("warning location = %+v, want %s:%d", file.Warnings[0].Location, path, tt.warningLine)
			}
			if len(file.Services) != len(tt.services) {
				t.Fatalf("services = %+v, want %d", file.Services, len(tt.services))
			}
			for i, want := range tt.services {
				checkService(t, file.Services[i], want, tt.fixture)
			}
		})
	}
}

func checkService(t *testing.T, got Service, want wantService, fixture string) {
	t.Helper()
	if got.Name != want.name {
		t.Fatalf("name = %q, want %q", got.Name, want.name)
	}
	if want.raw == "" {
		if got.Image != nil {
			t.Fatalf("%s image = %+v, want nil", got.Name, got.Image)
		}
	} else {
		if got.Image == nil {
			t.Fatalf("%s has no image", got.Name)
		}
		image := got.Image
		if image.Raw != want.raw || image.Value != want.value || image.Resolved != (len(want.missing) == 0) || !reflect.DeepEqual(image.UnresolvedVariables, append([]string{}, want.missing...)) {
			t.Fatalf("%s reference = %+v, want %+v", got.Name, image, want)
		}
		source := want.source
		if source == "" {
			source = fixture
		}
		if image.Location.File != filepath.ToSlash(filepath.Join("testdata", source)) || image.Location.Line != want.line {
			t.Fatalf("%s location = %+v, want testdata/%s:%d", got.Name, image.Location, source, want.line)
		}
	}
	if want.context == "" {
		if got.Build != nil {
			t.Fatalf("%s build = %+v, want nil", got.Name, got.Build)
		}
		return
	}
	contextDir, err := filepath.Abs(filepath.Join("testdata", want.context))
	if err != nil {
		t.Fatal(err)
	}
	dockerfile := ""
	if want.dockerfile != "" {
		dockerfile, err = filepath.Abs(filepath.Join("testdata", want.dockerfile))
		if err != nil {
			t.Fatal(err)
		}
	}
	if got.Build == nil || got.Build.Context != contextDir || got.Build.Dockerfile != dockerfile {
		t.Fatalf("%s build = %+v, want %s and %s", got.Name, got.Build, contextDir, dockerfile)
	}
}

func TestLoadIgnoresAmbientEnvironment(t *testing.T) {
	t.Setenv("TAG", "999")
	dir := t.TempDir()
	for _, name := range []string{"compose.yaml", "included.yaml"} {
		data := "services:\n  db:\n    image: postgres:${TAG}\n"
		if name == "compose.yaml" {
			data = "include: [./included.yaml]\nservices:\n  web:\n    image: nginx:${TAG:-17}\n"
		}
		if err := os.WriteFile(filepath.Join(dir, name), []byte(data), 0600); err != nil {
			t.Fatal(err)
		}
	}
	if err := os.WriteFile(filepath.Join(dir, ".env"), []byte("TAG=888\n"), 0600); err != nil {
		t.Fatal(err)
	}
	file, err := Load(filepath.Join(dir, "compose.yaml"), Options{})
	if err != nil {
		t.Fatal(err)
	}
	if len(file.Services) != 2 || file.Services[0].Image.Resolved || file.Services[0].Image.Raw != "postgres:${TAG}" || !reflect.DeepEqual(file.Services[0].Image.UnresolvedVariables, []string{"TAG"}) || file.Services[0].Image.Location.Line != 3 || file.Services[1].Image.Value != "nginx:17" || file.Services[1].Image.Location.Line != 4 {
		t.Fatalf("ambient environment affected references: %+v", file.Services)
	}
}

func TestLoadConcurrent(t *testing.T) {
	for i := range 8 {
		t.Run(string(rune('a'+i)), func(t *testing.T) {
			t.Parallel()
			file, err := Load(filepath.Join("testdata", "extends.yaml"), Options{})
			if err != nil {
				t.Fatal(err)
			}
			if len(file.Services) != 4 || file.Services[1].Image.Value != "redis:7" || file.Services[1].Image.Location.Line != 3 {
				t.Fatalf("concurrent extraction failed: %+v", file.Services)
			}
		})
	}
}

func TestEmptyImageIsUnresolved(t *testing.T) {
	path := filepath.Join("testdata", "empty-image.yaml")
	file, err := Load(path, Options{})
	if err != nil {
		t.Fatal(err)
	}
	if image := file.Services[0].Image; image == nil || image.Raw != "${IMAGE:-}" || image.Value != "" || image.Resolved {
		t.Fatalf("empty image = %+v", image)
	}
	file, err = Load(path, Options{Variables: map[string]string{"IMAGE": "alpine:3.23"}})
	if err != nil {
		t.Fatal(err)
	}
	if image := file.Services[0].Image; image == nil || image.Value != "alpine:3.23" || !image.Resolved {
		t.Fatalf("supplied image = %+v", image)
	}
}
