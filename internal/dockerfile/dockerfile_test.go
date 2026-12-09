package dockerfile

import (
	"errors"
	"io"
	"os"
	"path/filepath"
	"reflect"
	"strings"
	"testing"

	"github.com/llbbl/upkeep-oci/internal/output"
	"github.com/moby/buildkit/frontend/dockerfile/instructions"
)

func TestParseFixtures(t *testing.T) {
	t.Setenv("VERSION", "must-not-use-host-environment")
	t.Setenv("BUILDPLATFORM", "must-not-use-host-environment")
	tests := []struct {
		name       string
		stages     int
		references []Reference
		errLine    string
	}{
		{name: "single", stages: 1, references: []Reference{image("alpine:3.23", 1)}},
		{name: "multi", stages: 3, references: []Reference{image("golang:1.27", 1), image("alpine:3.23", 3), source("1", RunMountFrom, 8)}},
		{name: "indices", stages: 2, references: []Reference{image("alpine:3.23", 1), image("0", 2), source("0", RunMountFrom, 4)}},
		{name: "external", stages: 1, references: []Reference{
			source("busybox:1.37", CopyFrom, 2), source("ghcr.io/acme/tools:2", RunMountFrom, 3),
			source("alpine:3.23", RunMountFrom, 4), source("busybox:1.37", RunMountFrom, 4),
		}},
		{name: "global-args", stages: 1, references: []Reference{resolved("${IMAGE}", "registry.example/alpine:3.23", 5)}},
		{name: "missing-args", stages: 1, references: []Reference{unresolved("${REGISTRY}/alpine:$VERSION-$VERSION", From, 3, "REGISTRY", "VERSION")}},
		{name: "default", stages: 1, references: []Reference{resolved("alpine:${VERSION:-3.23}", "alpine:3.23", 2)}},
		{name: "operators", stages: 3, references: []Reference{
			resolved("alpine:${SET:+3.23}${MISSING:+$UNUSED}${EMPTY:+$UNUSED}", "alpine:3.23", 3),
			resolved("alpine:${SET:-$UNUSED}", "alpine:yes", 4),
			resolved("alpine:${EMPTY:-${OTHER:-3.23}}", "alpine:3.23", 5),
		}},
		{name: "stage-args", stages: 3, references: []Reference{
			resolved("alpine:$VERSION", "alpine:3.23", 2), unresolved("$LOCAL", CopyFrom, 5, "LOCAL"),
			resolved("alpine:$VERSION", "alpine:3.23", 6), source("busybox:1.37", RunMountFrom, 8),
			unresolved("alpine:$LOCAL", From, 9, "LOCAL"),
		}},
		{name: "digest", stages: 1, references: []Reference{image("alpine:3.23@sha256:0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef", 1)}},
		{name: "platform", stages: 4, references: []Reference{
			withPlatform(image("alpine:3.23", 2), "linux/$ARCH", "linux/arm64"),
			withPlatform(unresolved("busybox:1.37", From, 3, "BUILDPLATFORM"), "$BUILDPLATFORM", "$BUILDPLATFORM"),
			withPlatform(unresolved("0", From, 5, "UNKNOWN"), "$UNKNOWN", "$UNKNOWN"),
		}},
		{name: "scratch", stages: 1},
		{name: "continuation", stages: 1, references: []Reference{
			image("alpine:3.23", 4), source("busybox:1.37", CopyFrom, 8), source("ghcr.io/acme/tools:2", RunMountFrom, 10),
		}},
		{name: "heredoc", stages: 1, references: []Reference{image("alpine:3.23", 1), source("busybox:1.37", CopyFrom, 6)}},
		{name: "dependent-missing", stages: 1, references: []Reference{unresolved("$BASE", From, 3, "UNKNOWN")}},
		{name: "copy-variables", stages: 1, references: []Reference{unresolved("${BASE:-busybox:1.37}", CopyFrom, 4, "BASE")}},
		{name: "escape", stages: 2, references: []Reference{
			resolved("alpine:$VERSION", "alpine:3.23", 3), source("busybox:1.37", CopyFrom, 4), resolved("alpine:`$UNSET", "alpine:$UNSET", 6),
		}},
		{name: "quotes", stages: 2, references: []Reference{resolved("alpine:$VERSION", "alpine:3.23", 3), resolved("$BASE", "alpine:$VERSION", 4)}},
		{name: "resolved-stage", stages: 2, references: []Reference{image("alpine:3.23", 2)}},
		{name: "deferred-mount", stages: 1, references: []Reference{image("alpine:3.23", 1), source("busybox:1.37", RunMountFrom, 4)}},
		{name: "mount-index-range", stages: 1, references: []Reference{image("alpine:3.23", 1), source("123", RunMountFrom, 2)}},
		{name: "sibling-mounts", stages: 1, references: []Reference{image("alpine:3.23", 1)}},
		{name: "unicode-args", stages: 2, references: []Reference{
			resolved("alpine:$VERSIÓN", "alpine:3.23", 2), unresolved("alpine:${MAÑANA}", From, 3, "MAÑANA"),
		}},
		{name: "escaped-brace", stages: 4, references: []Reference{
			resolved("alpine:${V:-x\\}$UNUSED}", "alpine:1", 2),
			resolved("alpine:${V:-'x}$UNUSED'}", "alpine:1", 3),
			resolved("alpine:${V:-\"x}$UNUSED\"}", "alpine:1", 4),
			resolved("alpine:${V:-\"${OTHER:-x}-$UNUSED\"}", "alpine:1", 5),
		}},
		{name: "backtick-brace", stages: 1, references: []Reference{resolved("alpine:${V:-x`}$UNUSED}", "alpine:1", 3)}},
		{name: "forward-stage", stages: 2, references: []Reference{image("busybox:1.37", 4)}},
		{name: "invalid", errLine: ":3:"},
		{name: "empty", errLine: ":1:"},
		{name: "before-from", errLine: ":1:"},
		{name: "unknown", errLine: ":2:"},
		{name: "bad-from", errLine: ":1:"},
		{name: "bad-heredoc", errLine: ":2:"},
		{name: "bad-substitution", errLine: ":1:"},
		{name: "bad-arg", errLine: ":1:"},
		{name: "bad-mount", errLine: ":2:"},
		{name: "args-only", errLine: ":1:"},
		{name: "empty-base", errLine: ":2:"},
		{name: "copy-index-range", errLine: ":2:"},
		{name: "mount-variable", errLine: ":3:"},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			path := filepath.Join("testdata", tt.name+".Dockerfile")
			f, err := Parse(path)
			if tt.errLine != "" {
				if err == nil || !strings.Contains(err.Error(), filepath.ToSlash(path)+tt.errLine) {
					t.Fatalf("error = %v, want file and line %s", err, path+tt.errLine)
				}
				if f != nil {
					t.Fatal("failed parse returned a partial file")
				}
				return
			}
			if err != nil {
				t.Fatal(err)
			}
			if len(f.Stages) != tt.stages {
				t.Fatalf("stages = %d, want %d", len(f.Stages), tt.stages)
			}
			for i := range tt.references {
				tt.references[i].Location.File = filepath.ToSlash(path)
			}
			if !reflect.DeepEqual(f.References, tt.references) {
				t.Fatalf("references = %#v\nwant %#v", f.References, tt.references)
			}
		})
	}
}

func TestInstructionsRemainReachable(t *testing.T) {
	f, err := Parse("testdata/stage-args.Dockerfile")
	if err != nil {
		t.Fatal(err)
	}
	if f.AST == nil || len(f.AST.Children) != 9 || len(f.GlobalArgs) != 1 || *f.GlobalArgs[0].Args[0].Value != "3.23" {
		t.Fatalf("AST or global ARG lost: %#v", f)
	}
	stage := f.Stages[0]
	if stage.Index != 0 || stage.Alias != "base" || stage.Base != "alpine:3.23" || stage.Location.Line != 2 || stage.Location.File != "testdata/stage-args.Dockerfile" {
		t.Fatalf("stage = %#v", stage)
	}
	if len(stage.Instructions) != 3 {
		t.Fatalf("instructions = %#v", stage.Instructions)
	}
	arg, ok := stage.Instructions[0].(*instructions.ArgCommand)
	if !ok || arg.Args[0].Key != "VERSION" || *arg.Args[0].Value != "9" || arg.Location()[0].Start.Line != 3 {
		t.Fatalf("stage ARG = %#v", stage.Instructions[0])
	}
	copyCmd, ok := stage.Instructions[2].(*instructions.CopyCommand)
	if !ok || copyCmd.From != "$LOCAL" {
		t.Fatalf("COPY = %#v", stage.Instructions[2])
	}
	run, ok := f.Stages[1].Instructions[1].(*instructions.RunCommand)
	if !ok || instructions.GetMounts(run)[0].From != "busybox:1.37" {
		t.Fatalf("RUN = %#v", f.Stages[1].Instructions[1])
	}
	if f.Stages[1].Index != 1 || f.Stages[2].Index != 2 {
		t.Fatalf("stage indices = %#v", f.Stages)
	}
}

func TestMountOptionsWithVariables(t *testing.T) {
	f, err := Parse("testdata/sibling-mounts.Dockerfile")
	if err != nil {
		t.Fatal(err)
	}
	mounts := instructions.GetMounts(f.Stages[0].Instructions[1].(*instructions.RunCommand))
	if len(mounts) != 2 || mounts[0].Type != instructions.MountTypeCache || mounts[0].Target != "$TARGET" {
		t.Fatalf("cache mount = %#v", mounts)
	}
	if mounts[1].Type != instructions.MountTypeSecret || mounts[1].CacheID != "token" || mounts[1].Target != "/run/secret" {
		t.Fatalf("secret mount = %#v", mounts[1])
	}
}

func TestHeredocPreserved(t *testing.T) {
	f, err := Parse("testdata/heredoc.Dockerfile")
	if err != nil {
		t.Fatal(err)
	}
	run, ok := f.Stages[0].Instructions[0].(*instructions.RunCommand)
	if !ok || len(run.Files) != 1 || !strings.Contains(run.Files[0].Data, "FROM fake:99") {
		t.Fatalf("heredoc = %#v", f.Stages[0].Instructions[0])
	}
}

func TestParseReader(t *testing.T) {
	name, err := filepath.Abs("testdata/single.Dockerfile")
	if err != nil {
		t.Fatal(err)
	}
	f, err := ParseReader(name, strings.NewReader("FROM alpine:3.23\n"))
	if err != nil {
		t.Fatal(err)
	}
	if f.References[0].Location != (output.Location{File: "testdata/single.Dockerfile", Line: 1}) {
		t.Fatalf("location = %#v", f.References[0].Location)
	}
}

func TestReadErrors(t *testing.T) {
	t.Run("open", func(t *testing.T) {
		path := filepath.Join(t.TempDir(), "Dockerfile")
		_, err := Parse(path)
		var pathError *os.PathError
		if !errors.Is(err, os.ErrNotExist) || !errors.As(err, &pathError) || pathError.Path != path {
			t.Fatalf("open error = %v", err)
		}
	})
	t.Run("reader", func(t *testing.T) {
		_, err := ParseReader("broken.Dockerfile", failingReader{})
		if !errors.Is(err, io.ErrUnexpectedEOF) || !strings.Contains(err.Error(), "broken.Dockerfile:1:") {
			t.Fatalf("reader error = %v", err)
		}
	})
}

type failingReader struct{}

func (failingReader) Read([]byte) (int, error) { return 0, io.ErrUnexpectedEOF }

func image(raw string, line int) Reference { return source(raw, From, line) }

func source(raw string, kind SourceKind, line int) Reference {
	return Reference{Raw: raw, Resolved: raw, IsResolved: true, Kind: kind, Location: output.Location{Line: line}}
}

func resolved(raw, value string, line int) Reference {
	ref := image(raw, line)
	ref.Resolved = value
	return ref
}

func unresolved(raw string, kind SourceKind, line int, variables ...string) Reference {
	ref := source(raw, kind, line)
	ref.IsResolved, ref.UnresolvedVariables = false, variables
	return ref
}

func withPlatform(ref Reference, raw, value string) Reference {
	ref.RawPlatform, ref.Platform = raw, value
	return ref
}
