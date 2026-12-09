package compose

import (
	"context"
	"fmt"
	"os"
	"path/filepath"
	"slices"
	"strings"

	"github.com/compose-spec/compose-go/v2/loader"
	"github.com/compose-spec/compose-go/v2/types"
	"github.com/llbbl/upkeep-oci/internal/output"
)

type Options struct {
	// Variables are the only interpolation inputs; neither process variables nor .env files are read.
	Variables map[string]string
	// ReadFile, when set, reads every original Compose source, including include and extends targets.
	ReadFile func(path string) ([]byte, error)
}

type File struct {
	Services []Service
	Warnings []Warning
}

type Service struct {
	Name  string
	Image *Reference
	Build *BuildSource
}

type Reference struct {
	Raw                 string
	Value               string
	Resolved            bool
	UnresolvedVariables []string
	Location            output.Location
}

type BuildSource struct {
	Context    string
	Dockerfile string
}

type Warning struct {
	Message  string
	Location output.Location
}

type sourceKey struct {
	path, base string
}

type sourceSet struct {
	readFile   func(string) ([]byte, error)
	dir        string
	variables  map[string]string
	files      map[sourceKey]string
	origins    map[string]string
	references map[string]*Reference
	warnings   []Warning
}

func Load(path string, opts Options) (*File, error) {
	file, err := load(path, opts)
	if err != nil {
		return nil, fmt.Errorf("loading Compose file %s: %w", path, err)
	}
	return file, nil
}

func load(path string, opts Options) (*File, error) {
	dir, err := os.MkdirTemp("", "upkeep-compose-")
	if err != nil {
		return nil, err
	}
	defer func() { _ = os.RemoveAll(dir) }()
	readFile := opts.ReadFile
	if readFile == nil {
		readFile = os.ReadFile
	}
	s := sourceSet{readFile: readFile, dir: dir, variables: opts.Variables, files: map[sourceKey]string{}, origins: map[string]string{}, references: map[string]*Reference{}}
	if err := os.WriteFile(filepath.Join(dir, "empty.env"), nil, 0600); err != nil {
		return nil, err
	}
	abs, err := filepath.Abs(path)
	if err != nil {
		return nil, err
	}
	prepared, err := s.prepare(abs, filepath.Dir(abs))
	if err != nil {
		return nil, err
	}
	project, err := loader.LoadWithContext(context.Background(), types.ConfigDetails{
		WorkingDir: filepath.Dir(abs), ConfigFiles: types.ToConfigFiles([]string{prepared}), Environment: types.Mapping(opts.Variables),
	}, func(o *loader.Options) {
		o.SetProjectName("upkeep", true)
		o.SkipInterpolation = true
		o.SkipNormalization = true
		o.SkipResolveEnvironment = true
		o.SkipResolveLabels = true
		o.Profiles = []string{"*"}
		o.ResourceLoaders = []loader.ResourceLoader{&s}
	})
	if err != nil {
		return nil, err
	}
	file := &File{Services: []Service{}, Warnings: s.warnings}
	names := make([]string, 0, len(project.Services))
	for name := range project.Services {
		names = append(names, name)
	}
	slices.Sort(names)
	for _, name := range names {
		data := project.Services[name]
		service := Service{Name: name}
		if data.Image != "" {
			service.Image = s.references[data.Image]
			if service.Image == nil {
				return nil, fmt.Errorf("service %s has no image source location", name)
			}
		}
		if data.Build != nil {
			contextDir := data.Build.Context
			if contextDir == "" {
				contextDir = filepath.Dir(abs)
			}
			dockerfile := data.Build.Dockerfile
			if data.Build.DockerfileInline == "" {
				if dockerfile == "" {
					dockerfile = "Dockerfile"
				}
				if !isRemote(contextDir) {
					dockerfile = localPath(contextDir, dockerfile)
				}
			}
			service.Build = &BuildSource{Context: contextDir, Dockerfile: dockerfile}
		}
		file.Services = append(file.Services, service)
	}
	return file, nil
}

// Only prepared local snapshots are accepted; no remote resource loader is installed.
func (s *sourceSet) Accept(path string) bool {
	_, ok := s.origins[path]
	return ok
}

func (s *sourceSet) Load(_ context.Context, path string) (string, error) {
	return path, nil
}

func (s *sourceSet) Dir(path string) string {
	return filepath.Dir(s.origins[path])
}

func isRemote(path string) bool {
	return strings.Contains(path, "://") || strings.HasPrefix(path, "git@")
}

func localPath(base, path string) string {
	if isRemote(path) {
		return path
	}
	if filepath.IsAbs(path) {
		return filepath.Clean(path)
	}
	return filepath.Join(base, path)
}
