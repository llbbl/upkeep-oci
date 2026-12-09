package discover

import (
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"strings"
	"syscall"

	"github.com/llbbl/upkeep-oci/internal/output"
)

const MaxFileSize = 4 << 20

type ReadError struct {
	Path, Reason string
	Err          error
}

func (e *ReadError) Error() string { return fmt.Sprintf("%s: %s: %v", e.Path, e.Reason, e.Err) }
func (e *ReadError) Unwrap() error { return e.Err }

func Unavailable(path string, err error) output.Unavailable {
	reason := "file_unreadable"
	var readErr *ReadError
	if errors.As(err, &readErr) {
		path, reason = readErr.Path, readErr.Reason
	} else if errors.Is(err, os.ErrNotExist) {
		reason = "file_missing"
	}
	return output.Unavailable{What: filepath.ToSlash(path), Reason: reason, Detail: err.Error()}
}

// reader opens files through an os.Root, which refuses any path that leaves the scan root, whether through
// ".." or through a symlink, and keeps doing so if the tree changes during the scan.
type reader struct {
	root *os.Root
	// path is where the root is once every symlink is resolved.
	path string
}

// resolve returns where path really is. EvalSymlinks applies ".." to the resolved directory, as the kernel
// does. A relative path starts at the resolved working directory, because the shell's name for that
// directory may hold a symlink.
func resolve(path string) (string, error) {
	if !filepath.IsAbs(path) {
		wd, err := os.Getwd()
		if err == nil {
			wd, err = filepath.EvalSymlinks(wd)
		}
		if err != nil {
			return "", err
		}
		path = wd + string(filepath.Separator) + path
	}
	return filepath.EvalSymlinks(path)
}

// split cuts path before its last component without cleaning it, because cleaning applies ".." by name.
func split(path string) (dir, base string) {
	separator := func(r rune) bool { return r < 128 && os.IsPathSeparator(uint8(r)) }
	path = strings.TrimRightFunc(path, separator)
	i := strings.LastIndexFunc(path, separator)
	if i < 0 {
		return ".", path
	}
	return path[:i+1], path[i+1:]
}

func openRoot(path string) (*reader, error) {
	real, err := resolve(path)
	if err != nil {
		return nil, err
	}
	root, err := os.OpenRoot(real)
	if err != nil {
		return nil, err
	}
	return &reader{root: root, path: real}, nil
}

func outside(path string) error {
	return &ReadError{Path: filepath.ToSlash(path), Reason: "outside_root", Err: errors.New("source is outside the scan root")}
}

// escapes reports whether os.Root refused a path for leaving the root. The package does not export that
// error, so compare the wrapped error's own text, which never holds a file name.
func escapes(err error) bool {
	var pathErr *os.PathError
	return errors.As(err, &pathErr) && pathErr.Err.Error() == "path escapes from parent"
}

func inside(rel string) bool {
	return rel != ".." && !strings.HasPrefix(rel, ".."+string(filepath.Separator))
}

// relative names a source from the root. An absolute name may spell the root through a symlink, as a
// Compose file can, so its directory is resolved before the name is called outside.
func (r *reader) relative(path string) (string, error) {
	if !filepath.IsAbs(path) {
		if !inside(filepath.Clean(path)) {
			return "", outside(path)
		}
		return path, nil
	}
	if rel, err := filepath.Rel(r.path, path); err == nil && inside(rel) {
		return rel, nil
	}
	if dir, err := filepath.EvalSymlinks(filepath.Dir(path)); err == nil {
		if rel, err := filepath.Rel(r.path, filepath.Join(dir, filepath.Base(path))); err == nil && inside(rel) {
			return rel, nil
		}
	}
	return "", outside(path)
}

func (r *reader) open(path string) (*os.File, error) {
	rel, err := r.relative(path)
	if err != nil {
		return nil, err
	}
	// A FIFO blocks an ordinary open until something writes to it, so open without blocking and let the
	// caller reject what is not a regular file.
	f, err := r.root.OpenFile(rel, os.O_RDONLY|syscall.O_NONBLOCK, 0)
	if err == nil {
		return f, nil
	}
	reason := "file_unreadable"
	switch {
	case errors.Is(err, os.ErrNotExist):
		reason = "file_missing"
	case escapes(err):
		reason = "outside_root"
	}
	return nil, &ReadError{Path: filepath.ToSlash(rel), Reason: reason, Err: err}
}

func ReadFile(root, path string) ([]byte, error) {
	r, err := openRoot(root)
	if err != nil {
		return nil, err
	}
	defer func() { _ = r.root.Close() }()
	return r.readFile(path)
}

func (r *reader) readFile(path string) ([]byte, error) {
	f, err := r.open(path)
	if err != nil {
		return nil, err
	}
	defer func() { _ = f.Close() }()
	info, err := f.Stat()
	if err != nil {
		return nil, err
	}
	rel, _ := r.relative(path)
	if !info.Mode().IsRegular() {
		return nil, &ReadError{Path: filepath.ToSlash(rel), Reason: "unsupported_file", Err: errors.New("source is not a regular file")}
	}
	if info.Size() > MaxFileSize {
		return nil, &ReadError{Path: filepath.ToSlash(rel), Reason: "file_too_large", Err: errors.New("source exceeds 4 MiB")}
	}
	data, err := io.ReadAll(io.LimitReader(f, MaxFileSize+1))
	if len(data) > MaxFileSize {
		return nil, &ReadError{Path: filepath.ToSlash(rel), Reason: "file_too_large", Err: errors.New("source exceeds 4 MiB")}
	}
	return data, err
}
