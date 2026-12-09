package output

import (
	"os"
	"path/filepath"
)

// FromWorkdir names an absolute path relative to the working directory, so that the name opens the same
// file from the user's shell. Both sides are resolved first: ".." from a directory the shell reached through
// a symlink is the parent of the real directory, not of the name the shell shows.
func FromWorkdir(path string) string {
	if !filepath.IsAbs(path) {
		return path
	}
	wd, err := os.Getwd()
	if err == nil {
		wd, err = filepath.EvalSymlinks(wd)
	}
	if err != nil {
		return path
	}
	if dir, err := filepath.EvalSymlinks(filepath.Dir(path)); err == nil {
		path = filepath.Join(dir, filepath.Base(path))
	}
	if rel, err := filepath.Rel(wd, path); err == nil {
		return rel
	}
	return path
}
