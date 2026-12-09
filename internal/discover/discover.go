package discover

import (
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"syscall"

	"github.com/go-git/go-git/v5/plumbing/format/gitignore"
	"github.com/llbbl/upkeep-oci/internal/compose"
	"github.com/llbbl/upkeep-oci/internal/output"
)

const MaxEntries = 100000

type Kind string

const (
	Dockerfile Kind = "dockerfile"
	Compose    Kind = "compose"
)

type Options struct{ Files []string }

type File struct {
	Path        string        `json:"path"`
	Kind        Kind          `json:"kind"`
	Compose     *compose.File `json:"-"`
	Unavailable bool          `json:"-"`
}

type Result struct {
	Root        string
	Files       []File
	Unavailable []output.Unavailable
	reader      *reader
}

// Close releases the root descriptor retained for source reads after discovery.
func (r Result) Close() error {
	if r.reader == nil {
		return nil
	}
	return r.reader.root.Close()
}
func (r Result) ReadFile(path string) ([]byte, error) { return r.reader.readFile(path) }

type ArgumentError struct{ Err error }

func (e *ArgumentError) Error() string { return e.Err.Error() }
func (e *ArgumentError) Unwrap() error { return e.Err }

type finder struct {
	reader  *reader
	result  Result
	seen    map[string]bool
	entries int
}

// A successful discovery retains its root descriptor for later source reads.
// The caller must Close the result after consuming it.
func Find(root string, opts Options) (Result, error) {
	real, err := resolve(root)
	if err != nil {
		return Result{}, &ArgumentError{err}
	}
	info, err := os.Stat(real)
	if err != nil {
		return Result{}, err
	}
	if !info.IsDir() {
		if len(opts.Files) != 0 {
			return Result{}, &ArgumentError{errors.New("--file requires a directory root")}
		}
		// Resolve only the directory, so a file that is a symlink is still opened under the root's rules.
		var base string
		root, base = split(root)
		opts.Files = []string{base}
	}
	r, err := openRoot(root)
	if err != nil {
		return Result{}, err
	}
	keepRoot := false
	defer func() {
		if !keepRoot {
			_ = r.root.Close()
		}
	}()
	f := finder{reader: r, result: Result{Root: r.path, reader: r, Files: []File{}, Unavailable: []output.Unavailable{}}, seen: map[string]bool{}}
	if len(opts.Files) == 0 {
		err = f.walk(".", nil)
	} else {
		for _, path := range opts.Files {
			if path == "" {
				return Result{}, &ArgumentError{errors.New("--file must name a file")}
			}
			// Resolve the directory as written and keep the last component: a symlinked file is opened under
			// the root's rules, and ".." after a symlinked directory means what it does to the kernel.
			written := path
			if !filepath.IsAbs(path) {
				written = r.path + string(filepath.Separator) + path
			}
			if _, statErr := os.Lstat(written); errors.Is(statErr, os.ErrNotExist) || errors.Is(statErr, syscall.ENOTDIR) {
				return Result{}, &ArgumentError{statErr}
			}
			dir, base := split(written)
			if base == "." || base == ".." {
				return Result{}, &ArgumentError{fmt.Errorf("--file must name a file: %s", path)}
			}
			dir, dirErr := filepath.EvalSymlinks(dir)
			if dirErr != nil {
				return Result{}, &ArgumentError{dirErr}
			}
			rel, relErr := filepath.Rel(r.path, filepath.Join(dir, base))
			if relErr != nil || !inside(rel) {
				return Result{}, &ArgumentError{outside(path)}
			}
			kind := classify(filepath.Base(rel))
			if kind == "" {
				kind = Dockerfile
			}
			file, readErr := r.open(rel)
			if errors.Is(readErr, os.ErrNotExist) || errors.Is(readErr, syscall.ENOTDIR) {
				return Result{}, &ArgumentError{readErr}
			}
			if readErr == nil {
				info, statErr := file.Stat()
				_ = file.Close()
				if statErr != nil {
					readErr = statErr
				} else if info.IsDir() {
					return Result{}, &ArgumentError{fmt.Errorf("--file must name a file: %s", path)}
				}
			}
			if f.seen[filepath.ToSlash(rel)] {
				continue
			}
			f.add(rel, kind)
			if readErr != nil {
				f.result.Files[len(f.result.Files)-1].Unavailable = true
				f.result.Unavailable = append(f.result.Unavailable, Unavailable(rel, readErr))
			}
		}
	}
	if err != nil {
		return Result{}, err
	}
	for i := 0; i < len(f.result.Files); i++ {
		file := &f.result.Files[i]
		if file.Kind != Compose || file.Unavailable {
			continue
		}
		parsed, parseErr := compose.Load(filepath.Join(r.path, file.Path), compose.Options{ReadFile: r.readFile})
		if parseErr != nil {
			gap := Unavailable(file.Path, parseErr)
			var readErr *ReadError
			if !errors.As(parseErr, &readErr) {
				gap.Reason = "parse_failed"
			}
			f.result.Unavailable = append(f.result.Unavailable, gap)
			continue
		}
		file.Compose = parsed
		for _, warning := range parsed.Warnings {
			if strings.HasPrefix(warning.Message, "included file is missing:") || strings.HasPrefix(warning.Message, "remote include is unavailable offline:") {
				f.result.Unavailable = append(f.result.Unavailable, output.Unavailable{What: file.Path, Reason: "compose_warning", Detail: warning.Message})
			}
		}
		for _, service := range parsed.Services {
			if service.Build == nil || service.Build.Dockerfile == "" {
				continue
			}
			if strings.Contains(service.Build.Context, "://") || strings.HasPrefix(service.Build.Context, "git@") {
				f.result.Unavailable = append(f.result.Unavailable, output.Unavailable{What: file.Path, Reason: "remote_build", Detail: "remote build context is unavailable offline: " + service.Build.Context})
				continue
			}
			target := service.Build.Dockerfile
			rel, relErr := r.relative(target)
			if relErr != nil {
				f.result.Unavailable = append(f.result.Unavailable, Unavailable(target, relErr))
				continue
			}
			f.add(rel, Dockerfile)
		}
	}
	slices.SortFunc(f.result.Files, func(a, b File) int { return strings.Compare(a.Path, b.Path) })
	slices.SortFunc(f.result.Unavailable, func(a, b output.Unavailable) int {
		return strings.Compare(a.What+"\x00"+a.Reason+"\x00"+a.Detail, b.What+"\x00"+b.Reason+"\x00"+b.Detail)
	})
	keepRoot = true
	return f.result, nil
}

func (f *finder) add(path string, kind Kind) {
	path = filepath.ToSlash(filepath.Clean(path))
	if f.seen[path] {
		return
	}
	f.seen[path] = true
	f.result.Files = append(f.result.Files, File{Path: path, Kind: kind})
}

func classify(name string) Kind {
	if name == "Dockerfile" || strings.HasPrefix(name, "Dockerfile.") || strings.HasSuffix(name, ".Dockerfile") || name == "Containerfile" || strings.HasPrefix(name, "Containerfile.") {
		return Dockerfile
	}
	for _, prefix := range []string{"compose", "docker-compose"} {
		if strings.HasPrefix(name, prefix+".") && (strings.HasSuffix(name, ".yaml") || strings.HasSuffix(name, ".yml")) {
			return Compose
		}
	}
	return ""
}

func (f *finder) walk(path string, inherited []gitignore.Pattern) error {
	dir, err := f.reader.open(path)
	if err != nil {
		return err
	}
	defer func() { _ = dir.Close() }()
	patterns := slices.Clone(inherited)
	ignorePath := filepath.Join(path, ".gitignore")
	data, err := f.reader.readFile(ignorePath)
	if err != nil && !errors.Is(err, os.ErrNotExist) {
		return err
	}
	if err == nil {
		var domain []string
		if path != "." {
			domain = strings.Split(filepath.ToSlash(path), "/")
		}
		for _, line := range strings.Split(string(data), "\n") {
			line = strings.TrimSuffix(line, "\r")
			if !strings.HasSuffix(line, "\\ ") {
				line = strings.TrimRight(line, " ")
			}
			if strings.TrimSpace(line) == "" || strings.HasPrefix(line, "#") {
				continue
			}
			// The matcher treats a trailing /** as matching its parent too. Requiring
			// one descendant keeps that directory traversable for later negations.
			if strings.HasSuffix(line, "/**") {
				line += "/*"
			} else if strings.HasSuffix(line, "/**/") {
				line = strings.TrimSuffix(line, "/") + "/*/"
			}
			patterns = append(patterns, gitignore.ParsePattern(line, domain))
		}
	}
	matcher := gitignore.NewMatcher(patterns)
	for {
		entries, readErr := dir.ReadDir(128)
		if readErr != nil && !errors.Is(readErr, io.EOF) {
			return readErr
		}
		for _, entry := range entries {
			f.entries++
			if f.entries > MaxEntries {
				return fmt.Errorf("discovery exceeds %d directory entries", MaxEntries)
			}
			name := filepath.Join(path, entry.Name())
			if entry.IsDir() && slices.Contains([]string{".git", "node_modules", "vendor", "target", "dist"}, entry.Name()) {
				continue
			}
			if matcher.Match(strings.Split(filepath.ToSlash(name), "/"), entry.IsDir()) {
				continue
			}
			if entry.IsDir() {
				if err := f.walk(name, patterns); err != nil {
					return err
				}
			} else if kind := classify(entry.Name()); kind != "" {
				f.add(name, kind)
			}
		}
		if errors.Is(readErr, io.EOF) {
			return nil
		}
	}
}
