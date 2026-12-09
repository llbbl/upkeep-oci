package dockerfile

import (
	"bytes"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"slices"
	"strconv"
	"strings"

	"github.com/llbbl/upkeep-oci/internal/output"
	"github.com/moby/buildkit/frontend/dockerfile/instructions"
	"github.com/moby/buildkit/frontend/dockerfile/parser"
	"github.com/moby/buildkit/frontend/dockerfile/shell"
)

type File struct {
	AST        *parser.Node
	GlobalArgs []instructions.ArgCommand
	Stages     []Stage
	References []Reference
}

type Stage struct {
	Index        int
	Alias        string
	Base         string
	Platform     string
	Location     output.Location
	Instructions []instructions.Command
}

type SourceKind string

const (
	From         SourceKind = "from"
	CopyFrom     SourceKind = "copy_from"
	RunMountFrom SourceKind = "run_mount_from"
)

type Reference struct {
	Raw                 string
	Resolved            string
	IsResolved          bool
	UnresolvedVariables []string
	Kind                SourceKind
	RawPlatform         string
	Platform            string
	Location            output.Location
}

func Parse(path string) (*File, error) {
	f, err := os.Open(path)
	if err != nil {
		return nil, err
	}
	defer func() { _ = f.Close() }()
	return ParseReader(path, f)
}

func ParseReader(name string, r io.Reader) (*File, error) {
	name = sourceName(name)
	data, err := io.ReadAll(r)
	if err != nil {
		return nil, locatedError(name, 1, err)
	}
	parsed, err := parser.Parse(bytes.NewReader(data))
	if err != nil {
		return nil, locatedError(name, 1, err)
	}
	f := &File{AST: parsed.AST}
	args := &arguments{values: map[string]argument{}, lex: shell.NewLex(parsed.EscapeToken), escape: parsed.EscapeToken}
	for _, node := range parsed.AST.Children {
		value, err := parseInstruction(node)
		if err != nil {
			return nil, locatedError(name, node.StartLine, err)
		}
		loc := output.Location{File: name, Line: node.StartLine}
		if stage, ok := value.(*instructions.Stage); ok {
			ref, err := newReference(stage.BaseName, stage.Platform, From, loc, args)
			if err != nil {
				return nil, locatedError(name, node.StartLine, err)
			}
			f.addReference(ref, len(f.Stages))
			f.Stages = append(f.Stages, Stage{
				Index: len(f.Stages), Alias: stage.Name, Base: ref.Resolved,
				Platform: ref.Platform, Location: loc,
			})
			continue
		}
		cmd, ok := value.(instructions.Command)
		if !ok {
			return nil, locatedError(name, node.StartLine, fmt.Errorf("unsupported instruction %q", node.Value))
		}
		if len(f.Stages) == 0 {
			arg, ok := cmd.(*instructions.ArgCommand)
			if !ok {
				return nil, locatedError(name, node.StartLine, errors.New("instruction before first FROM"))
			}
			f.GlobalArgs = append(f.GlobalArgs, *arg)
			if err := args.declare(arg); err != nil {
				return nil, locatedError(name, node.StartLine, err)
			}
			continue
		}
		current := &f.Stages[len(f.Stages)-1]
		current.Instructions = append(current.Instructions, cmd)
		var sources []string
		var kind SourceKind
		switch c := cmd.(type) {
		case *instructions.CopyCommand:
			kind = CopyFrom
			if c.From != "" {
				sources = append(sources, c.From)
			}
		case *instructions.RunCommand:
			kind = RunMountFrom
			for _, mount := range instructions.GetMounts(c) {
				if mount.From != "" {
					sources = append(sources, mount.From)
				}
			}
		}
		for _, raw := range sources {
			ref, err := newReference(raw, "", kind, loc, args)
			if err != nil {
				return nil, locatedError(name, node.StartLine, err)
			}
			f.addReference(ref, current.Index)
		}
	}
	if len(f.Stages) == 0 {
		return nil, locatedError(name, parsed.AST.EndLine, errors.New("no build stage found"))
	}
	// COPY and RUN can name a stage declared later in the file. Validate their numeric
	// indices and filter forward stage names only after all stages are known.
	refs := f.References
	f.References = nil
	for _, ref := range refs {
		if ref.Kind == From {
			f.References = append(f.References, ref)
			continue
		}
		if index, err := strconv.Atoi(ref.Raw); ref.Kind == CopyFrom && err == nil && (index < 0 || index >= len(f.Stages)) {
			return nil, locatedError(name, ref.Location.Line, fmt.Errorf("stage index %s is out of range", ref.Raw))
		}
		f.addReference(ref, len(f.Stages))
	}
	return f, nil
}

// BuildKit fills in mount options other than the source only when a RUN is expanded. Variables are kept
// as written; a mount that cannot be read that way, such as a numeric option set from a variable, keeps
// the unexpanded form.
func parseInstruction(node *parser.Node) (any, error) {
	value, err := instructions.ParseInstruction(node)
	if err != nil {
		return nil, err
	}
	if cmd, ok := value.(*instructions.RunCommand); ok {
		asWritten := func(s string) (string, error) { return s, nil }
		hasVariable := slices.ContainsFunc(node.Flags, func(flag string) bool { return strings.Contains(flag, "$") })
		if err := cmd.Expand(asWritten); err != nil && !hasVariable {
			return nil, err
		}
	}
	return value, nil
}

func newReference(raw, platform string, kind SourceKind, loc output.Location, args *arguments) (Reference, error) {
	ref := Reference{Raw: raw, Resolved: raw, IsResolved: true, Kind: kind, RawPlatform: platform, Platform: platform, Location: loc}
	if kind != From {
		// Docker does not expand COPY --from or RUN mount sources, even when an ARG has a default.
		_, unmatched, err := args.lex.ProcessWord(raw, shell.EnvsFromSlice(nil))
		if err != nil {
			return ref, err
		}
		for name := range unmatched {
			ref.UnresolvedVariables = append(ref.UnresolvedVariables, name)
		}
	} else {
		image, err := args.expand(raw)
		if err != nil {
			return ref, err
		}
		if image.text == "" && len(image.missing) == 0 {
			return ref, errors.New("base image name is empty")
		}
		plat, err := args.expand(platform)
		if err != nil {
			return ref, err
		}
		ref.Resolved, ref.Platform = image.text, plat.text
		ref.UnresolvedVariables = append(image.missing, plat.missing...)
	}
	slices.Sort(ref.UnresolvedVariables)
	ref.UnresolvedVariables = slices.Compact(ref.UnresolvedVariables)
	ref.IsResolved = len(ref.UnresolvedVariables) == 0
	return ref, nil
}

func (f *File) addReference(ref Reference, earlier int) {
	if ref.Kind == From && ref.Resolved == "scratch" {
		return
	}
	for _, stage := range f.Stages[:earlier] {
		if stage.Alias != "" && strings.EqualFold(ref.Resolved, stage.Alias) {
			return
		}
	}
	// Only COPY accepts a stage index; FROM and RUN mounts look a stage up by name.
	if index, err := strconv.Atoi(ref.Resolved); ref.Kind == CopyFrom && err == nil && index >= 0 && index < earlier {
		return
	}
	f.References = append(f.References, ref)
}

func sourceName(name string) string {
	if filepath.IsAbs(name) {
		if cwd, err := os.Getwd(); err == nil {
			if relative, err := filepath.Rel(cwd, name); err == nil {
				name = relative
			}
		}
	}
	return filepath.ToSlash(filepath.Clean(name))
}

func locatedError(name string, line int, err error) error {
	var location *parser.LocationError
	if errors.As(err, &location) {
		for _, ranges := range location.Locations {
			if len(ranges) > 0 {
				line = ranges[0].Start.Line
				break
			}
		}
	}
	if line < 1 {
		line = 1
	}
	return fmt.Errorf("%s:%d: %w", name, line, err)
}
