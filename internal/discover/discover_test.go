package discover

import (
	"errors"
	"os"
	"path/filepath"
	"reflect"
	"slices"
	"strings"
	"testing"

	"syscall"
)

func tempDir(t *testing.T) string {
	t.Helper()
	path, err := filepath.EvalSymlinks(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	return path
}

func find(t *testing.T, root string, opts Options) (Result, error) {
	t.Helper()
	result, err := Find(root, opts)
	if err == nil {
		t.Cleanup(func() { _ = result.Close() })
	}
	return result, err
}

func put(t *testing.T, root, path, content string) {
	t.Helper()
	path = filepath.Join(root, path)
	if err := os.MkdirAll(filepath.Dir(path), 0700); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(path, []byte(content), 0600); err != nil {
		t.Fatal(err)
	}
}

func paths(result Result) []string {
	names := []string{}
	for _, file := range result.Files {
		names = append(names, file.Path)
	}
	return names
}

func TestFilePatterns(t *testing.T) {
	for _, name := range []string{"Dockerfile", "Dockerfile.prod", "app.Dockerfile", "Containerfile", "Containerfile.dev", "compose.yaml", "compose.yml", "docker-compose.yaml", "docker-compose.yml", "compose.dev.yaml", "compose.dev.yml", "docker-compose.prod.yaml", "docker-compose.prod.yml"} {
		t.Run(name, func(t *testing.T) {
			root := tempDir(t)
			kind, content := Dockerfile, "FROM alpine:3\n"
			if strings.Contains(name, "compose") {
				kind, content = Compose, "services: {}\n"
			}
			put(t, root, "nested/"+name, content)
			result, err := find(t, root, Options{})
			if err != nil || len(result.Files) != 1 || result.Files[0].Path != "nested/"+name || result.Files[0].Kind != kind || len(result.Unavailable) != 0 {
				t.Fatalf("result=%+v err=%v", result, err)
			}
		})
	}
	for _, name := range []string{"dockerfile", "compose.json", "composeyaml", "mycompose.yml", "Containerfileish", "Dockerfileish"} {
		t.Run("ignore_"+name, func(t *testing.T) {
			if kind := classify(name); kind != "" {
				t.Fatalf("classified %s as %s", name, kind)
			}
		})
	}
}

func TestSkippedDirectories(t *testing.T) {
	for _, name := range []string{".git", "node_modules", "vendor", "target", "dist"} {
		t.Run(name, func(t *testing.T) {
			root := tempDir(t)
			put(t, root, name+"/Dockerfile", "FROM secret\n")
			put(t, root, "src/"+name+"/Dockerfile", "FROM secret\n")
			put(t, root, "Dockerfile", "FROM alpine\n")
			result, err := find(t, root, Options{})
			if err != nil || !reflect.DeepEqual(paths(result), []string{"Dockerfile"}) {
				t.Fatalf("result=%+v err=%v", result, err)
			}
		})
	}
}

func TestGitignore(t *testing.T) {
	root := tempDir(t)
	put(t, root, ".gitignore", "# rules\nDockerfile.*\n!Dockerfile.keep\nblocked/\n/root-only/\ncompose.?.yaml\n")
	put(t, root, "sub/.gitignore", "!Dockerfile.nested\nContainerfile.*\n!Containerfile.keep\n")
	for _, name := range []string{"Dockerfile.drop", "Dockerfile.keep", "blocked/Dockerfile", "root-only/Dockerfile", "sub/root-only/Dockerfile", "sub/Dockerfile.nested", "sub/Dockerfile.drop", "sub/Containerfile.drop", "sub/Containerfile.keep", "compose.a.yaml"} {
		put(t, root, name, "FROM alpine\n")
	}
	result, err := find(t, root, Options{})
	want := []string{"Dockerfile.keep", "sub/Containerfile.keep", "sub/Dockerfile.nested", "sub/root-only/Dockerfile"}
	if err != nil || !reflect.DeepEqual(paths(result), want) {
		t.Fatalf("paths=%v want=%v err=%v", paths(result), want, err)
	}
}

func TestComposeBuildSources(t *testing.T) {
	root := tempDir(t)
	put(t, root, "compose.yaml", "services:\n  app:\n    build:\n      context: ./app\n      dockerfile: unusual.recipe\n  outside:\n    build:\n      context: ..\n      dockerfile: private.recipe\n")
	put(t, root, "app/unusual.recipe", "FROM alpine\n")
	result, err := find(t, root, Options{})
	if err != nil || !reflect.DeepEqual(paths(result), []string{"app/unusual.recipe", "compose.yaml"}) || len(result.Unavailable) != 1 || result.Unavailable[0].Reason != "outside_root" {
		t.Fatalf("result=%+v err=%v", result, err)
	}
	if result.Files[1].Compose == nil {
		t.Fatal("parsed Compose was not retained")
	}
}

func TestSymlinkedDirectory(t *testing.T) {
	root, outside := tempDir(t), tempDir(t)
	put(t, outside, "Dockerfile", "FROM secret\n")
	if err := os.Symlink(outside, filepath.Join(root, "linked")); err != nil {
		t.Fatal(err)
	}
	result, err := find(t, root, Options{})
	if err != nil || len(result.Files) != 0 {
		t.Fatalf("result=%+v err=%v", result, err)
	}
}

func TestExplicitFiles(t *testing.T) {
	root := tempDir(t)
	put(t, root, ".gitignore", "*\n")
	put(t, root, "custom.recipe", "FROM alpine\n")
	put(t, root, "Dockerfile", "FROM secret\n")
	result, err := find(t, root, Options{Files: []string{"custom.recipe", "custom.recipe"}})
	if err != nil || !reflect.DeepEqual(paths(result), []string{"custom.recipe"}) {
		t.Fatalf("result=%+v err=%v", result, err)
	}
	result, err = find(t, filepath.Join(root, "Dockerfile"), Options{})
	if err != nil || !reflect.DeepEqual(paths(result), []string{"Dockerfile"}) {
		t.Fatalf("file root result=%+v err=%v", result, err)
	}
}

func TestRejectedPaths(t *testing.T) {
	root := tempDir(t)
	for _, opts := range []Options{{Files: []string{"missing"}}, {Files: []string{"../outside"}}, {Files: []string{""}}} {
		_, err := find(t, root, opts)
		var arg *ArgumentError
		if !errors.As(err, &arg) {
			t.Fatalf("options=%+v err=%v", opts, err)
		}
	}
	_, err := find(t, filepath.Join(root, "absent"), Options{})
	var arg *ArgumentError
	if !errors.As(err, &arg) {
		t.Fatalf("err=%v", err)
	}
}

func TestReadBoundaries(t *testing.T) {
	root, outside := tempDir(t), tempDir(t)
	put(t, root, "Dockerfile", strings.Repeat("x", MaxFileSize+1))
	put(t, root, "exact", strings.Repeat("x", MaxFileSize))
	put(t, outside, "secret", "secret")
	if err := syscall.Mkfifo(filepath.Join(root, "fifo"), 0600); err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink(filepath.Join(outside, "secret"), filepath.Join(root, "link")); err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink(outside, filepath.Join(root, "dir")); err != nil {
		t.Fatal(err)
	}
	for _, tc := range []struct{ path, reason string }{{"Dockerfile", "file_too_large"}, {"link", "outside_root"}, {"dir/secret", "outside_root"}, {filepath.Join(outside, "secret"), "outside_root"}, {".", "unsupported_file"}, {"fifo", "unsupported_file"}} {
		t.Run(tc.reason+"/"+filepath.Base(tc.path), func(t *testing.T) {
			_, err := ReadFile(root, tc.path)
			if err == nil || Unavailable(tc.path, err).Reason != tc.reason {
				t.Fatalf("err=%v", err)
			}
		})
	}
	data, err := ReadFile(root, "exact")
	if err != nil || len(data) != MaxFileSize {
		t.Fatalf("boundary size=%d err=%v", len(data), err)
	}
}

func TestEntryLimit(t *testing.T) {
	if MaxEntries != 100000 {
		t.Fatalf("entry limit=%d", MaxEntries)
	}
	root := tempDir(t)
	put(t, root, "one", "")
	reader, err := openRoot(root)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = reader.root.Close() })
	f := finder{reader: reader, entries: MaxEntries - 1, seen: map[string]bool{}}
	if err := f.walk(".", nil); err != nil {
		t.Fatalf("limit rejected early: %v", err)
	}
	put(t, root, "two", "")
	f.entries = MaxEntries - 1
	if err := f.walk(".", nil); err == nil || !strings.Contains(err.Error(), "100000 directory entries") {
		t.Fatalf("err=%v", err)
	}
}

func TestComposeReadBoundary(t *testing.T) {
	for _, mode := range []string{"outside", "symlink", "oversize"} {
		t.Run(mode, func(t *testing.T) {
			root, outside := tempDir(t), tempDir(t)
			put(t, outside, "source.yaml", "services: {}\n")
			target, reason := "source.yaml", "file_too_large"
			switch mode {
			case "outside":
				target, reason = filepath.Join(outside, "source.yaml"), "outside_root"
			case "symlink":
				reason = "outside_root"
				if err := os.Symlink(filepath.Join(outside, "source.yaml"), filepath.Join(root, target)); err != nil {
					t.Fatal(err)
				}
			case "oversize":
				put(t, root, target, strings.Repeat("x", MaxFileSize+1))
			}
			put(t, root, "compose.yaml", "include: ["+target+"]\nservices: {}\n")
			result, err := find(t, root, Options{})
			if err != nil || len(result.Unavailable) != 1 || result.Unavailable[0].Reason != reason {
				t.Fatalf("result=%+v err=%v", result, err)
			}
		})
	}
}

func TestSortedFiles(t *testing.T) {
	root := tempDir(t)
	for _, name := range []string{"z/Dockerfile", "Dockerfile", "a/Containerfile"} {
		put(t, root, name, "FROM alpine\n")
	}
	result, err := find(t, root, Options{})
	if err != nil || len(result.Files) != 3 || !slices.IsSorted(paths(result)) {
		t.Fatalf("result=%+v err=%v", result, err)
	}
}

func TestRemoteBuild(t *testing.T) {
	root := tempDir(t)
	put(t, root, "compose.yaml", "services:\n  app:\n    build: https://example.invalid/repository.git\n")
	result, err := find(t, root, Options{})
	if err != nil || len(result.Files) != 1 || len(result.Unavailable) != 1 || result.Unavailable[0].Reason != "remote_build" {
		t.Fatalf("result=%+v err=%v", result, err)
	}
}

func TestGitignoreDescendantNegation(t *testing.T) {
	for _, pattern := range []string{"images/**", "images/**/", "images/** ", "images/**/ "} {
		t.Run(pattern, func(t *testing.T) {
			root := tempDir(t)
			put(t, root, ".gitignore", pattern+"\n!images/Dockerfile\n")
			put(t, root, "images/Dockerfile", "FROM alpine\n")
			put(t, root, "images/hidden/Dockerfile", "FROM secret\n")
			result, err := find(t, root, Options{})
			if err != nil || !reflect.DeepEqual(paths(result), []string{"images/Dockerfile"}) {
				t.Fatalf("result=%+v err=%v", result, err)
			}
		})
	}
}

func TestComposeWarnings(t *testing.T) {
	for _, tc := range []struct {
		name, content string
		gaps          int
	}{
		{"informational", "version: '3.8'\nservices:\n  app:\n    image: alpine:3\n", 0},
		{"missing_include", "include: [absent.yaml]\nservices:\n  app:\n    image: alpine:3\n", 1},
		{"remote_include", "include: [https://example.invalid/compose.yaml]\nservices:\n  app:\n    image: alpine:3\n", 1},
	} {
		t.Run(tc.name, func(t *testing.T) {
			root := tempDir(t)
			put(t, root, "compose.yaml", tc.content)
			result, err := find(t, root, Options{})
			if err != nil || len(result.Unavailable) != tc.gaps || len(result.Files) != 1 || result.Files[0].Compose == nil || result.Files[0].Compose.Services[0].Image.Value != "alpine:3" {
				t.Fatalf("result=%+v err=%v", result, err)
			}
		})
	}
}

func TestRootAnchor(t *testing.T) {
	parent, outside := tempDir(t), tempDir(t)
	root := filepath.Join(parent, "repo")
	put(t, root, "Dockerfile", "FROM alpine:3\n")
	put(t, outside, "Dockerfile", "FROM secret\n")
	result, err := find(t, root, Options{})
	if err != nil {
		t.Fatal(err)
	}
	if err := os.Rename(root, filepath.Join(parent, "moved")); err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink(outside, root); err != nil {
		t.Fatal(err)
	}
	data, err := result.ReadFile("Dockerfile")
	if err != nil || string(data) != "FROM alpine:3\n" {
		t.Fatalf("data=%q err=%v", data, err)
	}
}

func TestRootSymlinkAncestor(t *testing.T) {
	parent := tempDir(t)
	put(t, parent, "real/repo/Dockerfile", "FROM alpine\n")
	if err := os.Symlink(filepath.Join(parent, "real"), filepath.Join(parent, "link")); err != nil {
		t.Fatal(err)
	}
	result, err := find(t, filepath.Join(parent, "link", "repo"), Options{})
	if err != nil || !reflect.DeepEqual(paths(result), []string{"Dockerfile"}) {
		t.Fatalf("result=%+v err=%v", result, err)
	}
}

func TestDuplicateFileStillValidated(t *testing.T) {
	root := tempDir(t)
	put(t, root, "Dockerfile", "FROM alpine\n")
	for _, files := range [][]string{{"Dockerfile", "missing/../Dockerfile"}, {"missing/../Dockerfile", "Dockerfile"}, {"Dockerfile", root + "/missing/../Dockerfile"}} {
		_, err := find(t, root, Options{Files: files})
		var arg *ArgumentError
		if !errors.As(err, &arg) {
			t.Fatalf("files=%v err=%v", files, err)
		}
	}
}

func TestAbsoluteSpellings(t *testing.T) {
	parent := tempDir(t)
	put(t, parent, "repo/Dockerfile", "FROM alpine\n")
	for _, spelling := range []string{parent + "/./repo", parent + "//repo", parent + "/repo/"} {
		result, err := find(t, spelling, Options{Files: []string{spelling + "/Dockerfile"}})
		if err != nil || len(result.Unavailable) != 0 || !reflect.DeepEqual(paths(result), []string{"Dockerfile"}) {
			t.Fatalf("spelling=%s result=%+v err=%v", spelling, result, err)
		}
	}
	_, err := find(t, filepath.Join(parent, "repo"), Options{Files: []string{filepath.Join(parent, "Dockerfile")}})
	var arg *ArgumentError
	if !errors.As(err, &arg) {
		t.Fatalf("err=%v", err)
	}
}

func TestSearchOnlyAncestor(t *testing.T) {
	if os.Geteuid() == 0 {
		t.Skip("a search-only directory needs an unprivileged user")
	}
	parent := tempDir(t)
	put(t, parent, "closed/repo/Dockerfile", "FROM alpine\n")
	closed := filepath.Join(parent, "closed")
	if err := os.Chmod(closed, 0100); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = os.Chmod(closed, 0700) })
	result, err := find(t, filepath.Join(closed, "repo"), Options{})
	if err != nil || !reflect.DeepEqual(paths(result), []string{"Dockerfile"}) {
		t.Fatalf("result=%+v err=%v", result, err)
	}
}

func TestLiteralPaths(t *testing.T) {
	root := tempDir(t)
	put(t, root, "Dockerfile", "FROM alpine\n")
	if err := os.Mkdir(filepath.Join(root, "existing"), 0700); err != nil {
		t.Fatal(err)
	}
	for _, tc := range []struct {
		root  string
		files []string
	}{
		{root, []string{"missing/../Dockerfile"}},
		{root, []string{"Dockerfile/child"}},
		{root, []string{"existing"}},
		{root + "/missing/../", nil},
		{root + "/Dockerfile/child", nil},
	} {
		_, err := find(t, tc.root, Options{Files: tc.files})
		var arg *ArgumentError
		if !errors.As(err, &arg) {
			t.Fatalf("root=%s files=%v err=%v", tc.root, tc.files, err)
		}
	}
	result, err := find(t, root, Options{Files: []string{"existing/../Dockerfile"}})
	if err != nil || !reflect.DeepEqual(paths(result), []string{"Dockerfile"}) {
		t.Fatalf("result=%+v err=%v", result, err)
	}
}

func TestComposeUnreadable(t *testing.T) {
	if os.Geteuid() == 0 {
		t.Skip("permission-denied source needs an unprivileged user")
	}
	root := tempDir(t)
	put(t, root, "compose.yaml", "services: {}\n")
	path := filepath.Join(root, "compose.yaml")
	if err := os.Chmod(path, 0000); err != nil {
		t.Fatal(err)
	}
	result, err := find(t, root, Options{})
	if err != nil || len(result.Unavailable) != 1 || result.Unavailable[0].Reason != "file_unreadable" {
		t.Fatalf("result=%+v err=%v", result, err)
	}
}

func TestUnreadableUnderEscapeName(t *testing.T) {
	if os.Geteuid() == 0 {
		t.Skip("a permission-denied source needs an unprivileged user")
	}
	root := tempDir(t)
	name := "path escapes from parent/Dockerfile"
	put(t, root, name, "FROM alpine\n")
	if err := os.Chmod(filepath.Join(root, name), 0000); err != nil {
		t.Fatal(err)
	}
	_, err := ReadFile(root, name)
	if err == nil || Unavailable(name, err).Reason != "file_unreadable" {
		t.Fatalf("err=%v", err)
	}
}

// releaseTree has a different Dockerfile at the top and in releases, and a symlink whose ".." is releases.
func releaseTree(t *testing.T) string {
	t.Helper()
	root := tempDir(t)
	put(t, root, "Dockerfile", "FROM alpine:3\n")
	put(t, root, "releases/Dockerfile", "FROM busybox:1\n")
	put(t, root, "releases/v2/Dockerfile", "FROM redis:7\n")
	if err := os.Symlink("releases/v2", filepath.Join(root, "current")); err != nil {
		t.Fatal(err)
	}
	return root
}

func content(t *testing.T, result Result, path string) string {
	t.Helper()
	data, err := result.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	return string(data)
}

func TestSymlinkInsideRoot(t *testing.T) {
	root := releaseTree(t)
	result, err := find(t, root, Options{Files: []string{"releases/v2/Dockerfile", "current/Dockerfile", root + "/current/Dockerfile"}})
	if err != nil || len(result.Unavailable) != 0 || !reflect.DeepEqual(paths(result), []string{"releases/v2/Dockerfile"}) {
		t.Fatalf("result=%+v err=%v", result, err)
	}
	if got := content(t, result, "current/Dockerfile"); got != "FROM redis:7\n" {
		t.Fatalf("content=%q", got)
	}
	walked, err := find(t, root, Options{})
	if err != nil || !reflect.DeepEqual(paths(walked), []string{"Dockerfile", "releases/Dockerfile", "releases/v2/Dockerfile"}) {
		t.Fatalf("result=%+v err=%v", walked, err)
	}
}

func TestParentOfSymlink(t *testing.T) {
	root := releaseTree(t)
	for _, tc := range []struct {
		root  string
		files []string
		path  string
	}{
		{root, []string{"current/../Dockerfile"}, "releases/Dockerfile"},
		{root, []string{root + "/current/../Dockerfile"}, "releases/Dockerfile"},
		{root + "/current/..", []string{"Dockerfile"}, "Dockerfile"},
		{root + "/current/..", nil, ""},
		{root + "/current/../Dockerfile", nil, "Dockerfile"},
	} {
		result, err := find(t, tc.root, Options{Files: tc.files})
		if err != nil || len(result.Unavailable) != 0 {
			t.Fatalf("root=%s files=%v result=%+v err=%v", tc.root, tc.files, result, err)
		}
		if tc.path == "" {
			if result.Root != root+"/releases" || !reflect.DeepEqual(paths(result), []string{"Dockerfile", "v2/Dockerfile"}) {
				t.Fatalf("root=%s result=%+v", tc.root, result)
			}
			continue
		}
		if !reflect.DeepEqual(paths(result), []string{tc.path}) || content(t, result, tc.path) != "FROM busybox:1\n" {
			t.Fatalf("root=%s files=%v result=%+v", tc.root, tc.files, result)
		}
	}
	result, err := find(t, root+"/releases/..", Options{Files: []string{"releases/../Dockerfile", root + "/releases/v2/../../Dockerfile"}})
	if err != nil || !reflect.DeepEqual(paths(result), []string{"Dockerfile"}) || content(t, result, "Dockerfile") != "FROM alpine:3\n" {
		t.Fatalf("result=%+v err=%v", result, err)
	}
}

func TestParentOfSymlinkCompose(t *testing.T) {
	for _, link := range []func(old, new string) error{os.Link, os.Symlink} {
		root := releaseTree(t)
		put(t, root, "releases/compose.yaml", "services:\n  web:\n    build: .\n")
		if err := link(filepath.Join(root, "releases", "compose.yaml"), filepath.Join(root, "compose.yaml")); err != nil {
			t.Fatal(err)
		}
		for _, file := range []string{"releases/compose.yaml", "current/../compose.yaml", root + "/current/../compose.yaml"} {
			result, err := find(t, root, Options{Files: []string{file}})
			if err != nil || len(result.Unavailable) != 0 || !reflect.DeepEqual(paths(result), []string{"releases/Dockerfile", "releases/compose.yaml"}) {
				t.Fatalf("file=%s result=%+v err=%v", file, result, err)
			}
		}
		result, err := find(t, root+"/current/../compose.yaml", Options{})
		if err != nil || result.Root != root+"/releases" || !reflect.DeepEqual(paths(result), []string{"Dockerfile", "compose.yaml"}) {
			t.Fatalf("result=%+v err=%v", result, err)
		}
	}
}

func TestOutsideThroughDirectoryLink(t *testing.T) {
	root, outside := tempDir(t), tempDir(t)
	put(t, outside, "Dockerfile", "FROM secret\n")
	if err := os.Symlink(outside, filepath.Join(root, "out")); err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink(filepath.Join(outside, "Dockerfile"), filepath.Join(root, "Dockerfile.link")); err != nil {
		t.Fatal(err)
	}
	for _, file := range []string{"out/Dockerfile", filepath.Join(root, "out", "Dockerfile")} {
		_, err := find(t, root, Options{Files: []string{file}})
		var arg *ArgumentError
		if !errors.As(err, &arg) || Unavailable(file, err).Reason != "outside_root" {
			t.Fatalf("file=%s err=%v", file, err)
		}
	}
	for _, tc := range []struct {
		root  string
		files []string
	}{{root, []string{"Dockerfile.link"}}, {root, []string{root + "/Dockerfile.link"}}, {root + "/Dockerfile.link", nil}} {
		result, err := find(t, tc.root, Options{Files: tc.files})
		if err != nil || result.Root != root || len(result.Unavailable) != 1 || result.Unavailable[0].Reason != "outside_root" {
			t.Fatalf("root=%s files=%v result=%+v err=%v", tc.root, tc.files, result, err)
		}
	}
}

func TestParentOfUnsearchableDirectory(t *testing.T) {
	if os.Geteuid() == 0 {
		t.Skip("an unsearchable directory needs an unprivileged user")
	}
	for _, name := range []string{"releases", "releases/v2"} {
		root := releaseTree(t)
		closed := filepath.Join(root, name)
		if err := os.Chmod(closed, 0000); err != nil {
			t.Fatal(err)
		}
		t.Cleanup(func() { _ = os.Chmod(closed, 0700) })
		for _, tc := range []struct {
			root  string
			files []string
		}{
			{root, []string{"releases/../Dockerfile"}},
			{root, []string{root + "/releases/../Dockerfile"}},
			{root + "/releases/../Dockerfile", nil},
			{root + "/releases/..", []string{"Dockerfile"}},
		} {
			result, err := find(t, tc.root, Options{Files: tc.files})
			if err != nil || !reflect.DeepEqual(paths(result), []string{"Dockerfile"}) || content(t, result, "Dockerfile") != "FROM alpine:3\n" {
				t.Fatalf("closed=%s root=%s files=%v result=%+v err=%v", name, tc.root, tc.files, result, err)
			}
		}
		if name != "releases" {
			continue
		}
		// The link target cannot be looked up, so the path names nothing this user can resolve.
		for _, tc := range []struct {
			root  string
			files []string
		}{
			{root, []string{"current/../Dockerfile"}},
			{root, []string{root + "/current/../Dockerfile"}},
			{root + "/current/../Dockerfile", nil},
			{root + "/current/..", []string{"Dockerfile"}},
		} {
			_, err := find(t, tc.root, Options{Files: tc.files})
			var arg *ArgumentError
			if !errors.As(err, &arg) {
				t.Fatalf("root=%s files=%v err=%v", tc.root, tc.files, err)
			}
		}
	}
}

func TestLogicalWorkingDirectory(t *testing.T) {
	root := releaseTree(t)
	t.Chdir(root)
	if err := os.Chdir("current"); err != nil {
		t.Fatal(err)
	}
	t.Setenv("PWD", root+"/current")
	if wd, err := os.Getwd(); err != nil || wd != root+"/current" {
		t.Skipf("the working directory has no logical name here: %s %v", wd, err)
	}
	for _, tc := range []struct {
		root  string
		files []string
		want  string
	}{
		{"..", []string{"Dockerfile"}, "FROM busybox:1\n"},
		{"../Dockerfile", nil, "FROM busybox:1\n"},
		{".", []string{"Dockerfile"}, "FROM redis:7\n"},
		{".", []string{"../Dockerfile"}, ""},
	} {
		result, err := find(t, tc.root, Options{Files: tc.files})
		if tc.want == "" {
			var arg *ArgumentError
			if !errors.As(err, &arg) {
				t.Fatalf("root=%s files=%v err=%v", tc.root, tc.files, err)
			}
			continue
		}
		if err != nil || !reflect.DeepEqual(paths(result), []string{"Dockerfile"}) || content(t, result, "Dockerfile") != tc.want {
			t.Fatalf("root=%s files=%v result=%+v err=%v", tc.root, tc.files, result, err)
		}
		want := root + "/releases"
		if tc.root == "." {
			want = root + "/releases/v2"
		}
		if result.Root != want {
			t.Fatalf("root=%s reported=%s", tc.root, result.Root)
		}
	}
}

func TestAbsoluteComposeSourceThroughLink(t *testing.T) {
	parent := tempDir(t)
	root := filepath.Join(parent, "service")
	put(t, root, "app/build.recipe", "FROM node:22\n")
	if err := os.Symlink(root, filepath.Join(parent, "alias")); err != nil {
		t.Fatal(err)
	}
	for _, context := range []string{root + "/app", parent + "/alias/app"} {
		put(t, root, "compose.yaml", "services:\n  web:\n    build:\n      context: "+context+"\n      dockerfile: build.recipe\n")
		for _, scan := range []string{root, parent + "/alias"} {
			result, err := find(t, scan, Options{})
			if err != nil || len(result.Unavailable) != 0 || result.Root != root || !reflect.DeepEqual(paths(result), []string{"app/build.recipe", "compose.yaml"}) {
				t.Fatalf("context=%s scan=%s result=%+v err=%v", context, scan, result, err)
			}
		}
	}
	put(t, parent, "other/build.recipe", "FROM secret\n")
	put(t, root, "compose.yaml", "services:\n  web:\n    build:\n      context: "+parent+"/other\n      dockerfile: build.recipe\n")
	result, err := find(t, root, Options{})
	if err != nil || len(result.Unavailable) != 1 || result.Unavailable[0].Reason != "outside_root" {
		t.Fatalf("result=%+v err=%v", result, err)
	}
}
