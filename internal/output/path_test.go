package output

import (
	"os"
	"path/filepath"
	"testing"
)

func TestFromWorkdir(t *testing.T) {
	root, err := filepath.EvalSymlinks(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	for _, dir := range []string{"checkouts/api", "checkouts/api-v2", "workspace"} {
		if err := os.MkdirAll(filepath.Join(root, dir), 0700); err != nil {
			t.Fatal(err)
		}
	}
	if err := os.Symlink("../checkouts/api-v2", filepath.Join(root, "workspace", "api")); err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink(root, filepath.Join(root, "alias")); err != nil {
		t.Fatal(err)
	}
	// The shell's name for this directory ends in a symlink, so ".." by name is not its parent.
	t.Chdir(filepath.Join(root, "workspace", "api"))
	t.Setenv("PWD", filepath.Join(root, "workspace", "api"))
	for path, want := range map[string]string{
		root + "/checkouts/api/Dockerfile":       "../api/Dockerfile",
		root + "/checkouts/api-v2/Dockerfile":    "Dockerfile",
		root + "/workspace/api/Dockerfile":       "Dockerfile",
		root + "/alias/checkouts/api/Dockerfile": "../api/Dockerfile",
		root + "/missing/Dockerfile":             "../../missing/Dockerfile",
		"relative/Dockerfile":                    "relative/Dockerfile",
	} {
		if got := FromWorkdir(path); got != want {
			t.Errorf("FromWorkdir(%q) = %q, want %q", path, got, want)
		}
	}
}
