package cli

import (
	"bytes"
	"context"
	"flag"
	"fmt"
	"io/fs"
	"maps"
	"os"
	"path/filepath"
	"regexp"
	"slices"
	"strings"
	"testing"

	"github.com/llbbl/upkeep-oci/internal/deps"
	"github.com/llbbl/upkeep-oci/internal/golden"
	"github.com/llbbl/upkeep-oci/internal/output"
)

const (
	program       = "upkeep-oci "
	exampleMarker = "<!-- command-output: "
)

// The first argument must be the command, so the fixture is chosen from a name and never from a flag.
var exampleInvocation = regexp.MustCompile(`^upkeep-oci [a-z]+( [A-Za-z0-9._/=:-]+)*$`)

type documentRegistry struct{}

func (documentRegistry) ListTags(_ context.Context, image string) ([]string, error) {
	tags := map[string][]string{
		"postgres": {"1.0", "2.0"}, "patch": {"1.0.1"}, "minor": {"1.1"},
		"variant": {"1-alpine3.21", "99-bookworm"}, "current": {"1", "9\x1b[2J"},
	}
	return tags[image[strings.LastIndex(image, "/")+1:]], nil
}

func (documentRegistry) Digest(context.Context, string) (string, error) {
	return "sha256:" + strings.Repeat("b", 64), nil
}

var repositoryRoot = filepath.Join("..", "..")

// documentationFiles returns README.md and every .md file under docs and skills, keyed by slash path.
func documentationFiles(t *testing.T, root string) map[string]string {
	t.Helper()
	result := map[string]string{}
	read := func(path string) error {
		data, err := os.ReadFile(path)
		if err != nil {
			return err
		}
		rel, err := filepath.Rel(root, path)
		if err != nil {
			return err
		}
		result[filepath.ToSlash(rel)] = string(data)
		return nil
	}
	if err := read(filepath.Join(root, "README.md")); err != nil {
		t.Fatal(err)
	}
	for _, dir := range []string{"docs", "skills"} {
		err := filepath.WalkDir(filepath.Join(root, dir), func(path string, entry fs.DirEntry, err error) error {
			if err != nil || entry.IsDir() || filepath.Ext(path) != ".md" {
				return err
			}
			return read(path)
		})
		if err != nil {
			t.Fatal(err)
		}
	}
	return result
}

func TestDocumentationFiles(t *testing.T) {
	root := t.TempDir()
	for _, path := range []string{
		"README.md", "docs/a.md", "docs/deep/er/b.md", "docs/notes.txt",
		"skills/one/SKILL.md", "skills/one/extra/c.md", "other/d.md", "e.md",
	} {
		full := filepath.Join(root, filepath.FromSlash(path))
		if err := os.MkdirAll(filepath.Dir(full), 0700); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(full, []byte(path), 0600); err != nil {
			t.Fatal(err)
		}
	}
	want := map[string]string{}
	for _, path := range []string{"README.md", "docs/a.md", "docs/deep/er/b.md", "skills/one/SKILL.md", "skills/one/extra/c.md"} {
		want[path] = path
	}
	if got := documentationFiles(t, root); !maps.Equal(got, want) {
		t.Fatalf("got %q, want %q", got, want)
	}
}

// exampleRunner returns what an invocation prints in a fresh copy of the CLI fixture, with the offline
// scanner and registry. It changes directory itself, not in a subtest, so a -run filter cannot skip one.
func exampleRunner(t *testing.T) func(string) (string, error) {
	t.Helper()
	start, err := os.Getwd()
	if err != nil {
		t.Fatal(err)
	}
	auditFake(t)
	return func(invocation string) (string, error) {
		if !exampleInvocation.MatchString(invocation) {
			return "", fmt.Errorf("%q is not a plain invocation that starts with its command", invocation)
		}
		args := strings.Fields(strings.TrimPrefix(invocation, program))
		fixture := "repository"
		if args[0] == "deps" {
			fixture = "deps-repository"
		}
		fixtureRoot := filepath.Join(start, "testdata", fixture)
		root := tempDetectDir(t)
		err := filepath.WalkDir(fixtureRoot, func(path string, entry fs.DirEntry, err error) error {
			if err != nil {
				return err
			}
			rel, err := filepath.Rel(fixtureRoot, path)
			if err != nil {
				return err
			}
			dest := filepath.Join(root, rel)
			if entry.IsDir() {
				return os.MkdirAll(dest, 0700)
			}
			data, err := os.ReadFile(path)
			if err != nil {
				return err
			}
			return os.WriteFile(dest, bytes.ReplaceAll(data, []byte("__REGISTRY__"), []byte("registry.test")), 0600)
		})
		if err != nil {
			return "", err
		}
		if err := os.Chdir(root); err != nil {
			return "", err
		}
		defer func() {
			if err := os.Chdir(start); err != nil {
				t.Fatal(err)
			}
		}()
		var out, diagnostic bytes.Buffer
		status := runWithServices(args, output.New(&out, &diagnostic), fakeTools, func() deps.Registry { return documentRegistry{} })
		if status != 0 {
			return "", fmt.Errorf("%q: status=%d stderr=%s", invocation, status, &diagnostic)
		}
		if diagnostic.Len() != 0 {
			return "", fmt.Errorf("%q: unexpected stderr: %s", invocation, &diagnostic)
		}
		return out.String(), nil
	}
}

// rewriteExamples replaces the block after each marker with what run prints. Any marker that is not laid
// out exactly as documented is an error, so a malformed block can never be rewritten around.
func rewriteExamples(text string, run func(string) (string, error)) (string, error) {
	lines := strings.SplitAfter(text, "\n")
	var result strings.Builder
	for i := 0; i < len(lines); i++ {
		result.WriteString(lines[i])
		if !strings.HasPrefix(lines[i], exampleMarker) {
			continue
		}
		invocation, ok := strings.CutSuffix(strings.TrimPrefix(lines[i], exampleMarker), " -->\n")
		if !ok {
			return "", fmt.Errorf("line %d: malformed command-output marker", i+1)
		}
		if i < 4 || (lines[i-4] != "```sh\n" && lines[i-4] != "```bash\n") || lines[i-3] != invocation+"\n" || lines[i-2] != "```\n" || lines[i-1] != "\n" {
			return "", fmt.Errorf("line %d: marker for %q does not follow a block showing that command", i+1, invocation)
		}
		if i+1 >= len(lines) || (lines[i+1] != "```json\n" && lines[i+1] != "```text\n") {
			return "", fmt.Errorf("line %d: marker is not followed by a json or text block", i+1)
		}
		end := i + 2
		for end < len(lines) && lines[end] != "```\n" {
			// Output has no empty lines, so one means the closing fence is missing and prose follows.
			if lines[end] == "\n" {
				return "", fmt.Errorf("line %d: example block contains an empty line", end+1)
			}
			if strings.Contains(lines[end], "```") || strings.HasPrefix(lines[end], exampleMarker) {
				return "", fmt.Errorf("line %d: example block is not closed by a plain fence line", end+1)
			}
			end++
		}
		if end == len(lines) {
			return "", fmt.Errorf("line %d: example block has no closing fence", i+1)
		}
		// A fence followed directly by text may be the opening fence of a later block.
		if lines[end+1] != "\n" && lines[end+1] != "" {
			return "", fmt.Errorf("line %d: example block is not followed by an empty line", end+1)
		}
		stdout, err := run(invocation)
		if err != nil {
			return "", err
		}
		if !strings.HasSuffix(stdout, "\n") {
			return "", fmt.Errorf("%q: output does not end in a newline", invocation)
		}
		if strings.HasPrefix(stdout, "\n") || strings.Contains(stdout, "\n\n") {
			return "", fmt.Errorf("%q: output contains an empty line", invocation)
		}
		if strings.Contains(stdout, "```") {
			return "", fmt.Errorf("%q: output contains a fence", invocation)
		}
		result.WriteString(lines[i+1] + stdout + lines[end])
		i = end
	}
	return result.String(), nil
}

// checkExamples compares a document with its regenerated form, or rewrites it in update mode. A document
// whose examples cannot all be regenerated is reported and never written.
func checkExamples(t golden.TestingT, path, text string, run func(string) (string, error)) {
	t.Helper()
	rewritten, err := rewriteExamples(text, run)
	if err != nil {
		t.Errorf("%s: %v", path, err)
		return
	}
	golden.Compare(t, path, []byte(rewritten))
}

func TestDocumentationExamples(t *testing.T) {
	run := exampleRunner(t)
	examples := 0
	for path, text := range documentationFiles(t, repositoryRoot) {
		examples += strings.Count(text, "\n"+exampleMarker)
		checkExamples(t, filepath.Join(repositoryRoot, filepath.FromSlash(path)), text, run)
	}
	if examples == 0 {
		t.Error("no document has a command-output example")
	}
}

type driftRecorder struct{ errors []string }

func (*driftRecorder) Helper() {}

func (r *driftRecorder) Errorf(format string, args ...any) {
	r.errors = append(r.errors, fmt.Sprintf(format, args...))
}

func TestDocumentationRejectsDrift(t *testing.T) {
	// The -update flag cannot be turned off from here, and these rows must compare, not write.
	if update := flag.Lookup("update"); update != nil && update.Value.String() == "true" {
		t.Skip("drift rows are not run in update mode")
	}
	t.Setenv("UPDATE_GOLDEN", "")
	readme := documentationFiles(t, repositoryRoot)["README.md"]
	run := exampleRunner(t)
	replace := func(old, new string) string {
		t.Helper()
		if !strings.Contains(readme, old) {
			t.Fatalf("README text %q is missing", old)
		}
		return strings.Replace(readme, old, new, 1)
	}
	// Each wrong document is checked from a file, through the same function the real test uses.
	check := func(text string, run func(string) (string, error)) []string {
		t.Helper()
		path := filepath.Join(t.TempDir(), "README.md")
		if err := os.WriteFile(path, []byte(text), 0600); err != nil {
			t.Fatal(err)
		}
		recorder := new(driftRecorder)
		checkExamples(recorder, path, text, run)
		if after, err := os.ReadFile(path); err != nil || string(after) != text {
			t.Fatalf("a check outside update mode changed the document: %v", err)
		}
		return recorder.errors
	}
	command := "upkeep-oci detect --file app/release.recipe"
	block := "```sh\n" + command + "\n```\n\n"
	marker := exampleMarker + command + " -->\n"
	firstLine := "```text\n1 container files, 1 image references\n"
	closing := strings.Index(readme, marker+firstLine)
	closing += strings.Index(readme[closing:], "\n```\n\n")
	crowded := readme[:closing] + "\n```\ntext\n" + readme[closing+len("\n```\n\n"):]
	if errors := check(readme[:closing+len("\n```\n")], run); len(errors) != 0 {
		t.Fatalf("a document that ends with its example is rejected: %q", errors)
	}
	if errors := check(readme, run); len(errors) != 0 {
		t.Fatalf("the unchanged README is rejected: %q", errors)
	}
	for _, test := range []struct {
		name   string
		errors []string
		want   string
	}{
		{"stale output", check(replace(marker+firstLine, marker+firstLine+"stale line\n"), run), "golden mismatch"},
		{"missing output", check(replace(marker+firstLine, marker+"```text\n"), run), "golden mismatch"},
		{"visible command differs", check(replace(block+marker, "```sh\n"+command+" --json\n```\n\n"+marker), run), `marker for "` + command + `" does not follow a block showing that command`},
		{"command in a text block", check(replace(block+marker, "```text\n"+command+"\n```\n\n"+marker), run), "does not follow a block showing that command"},
		{"command block not closed", check(replace(block+marker, "```sh\n"+command+"\nmore\n\n"+marker), run), "does not follow a block showing that command"},
		{"text between command and marker", check(replace(block+marker, "```sh\n"+command+"\n```\nnote\n"+marker), run), "does not follow a block showing that command"},
		{"marker at the start", check(marker+firstLine+"```\n", run), "does not follow a block showing that command"},
		{"malformed marker", check(replace(marker, exampleMarker+command+" --> \n"), run), "malformed command-output marker"},
		{"marker without a block", check(replace(marker+"```text\n", marker+"\n```text\n"), run), "marker is not followed by a json or text block"},
		{"closing fence with trailing spaces", check(replace(marker+firstLine, marker+firstLine+"```  \n"), run), "example block is not closed by a plain fence line"},
		{"indented closing fence", check(replace(marker+firstLine, marker+firstLine+" ```\n"), run), "example block is not closed by a plain fence line"},
		{"empty line in the block", check(replace(marker+firstLine, marker+firstLine+"\n"), run), "example block contains an empty line"},
		{"text straight after the block", check(crowded, run), "example block is not followed by an empty line"},
		{"second marker inside a block", check(replace(marker+firstLine, marker+firstLine+marker), run), "example block is not closed by a plain fence line"},
		{"no closing fence", check(readme[:strings.Index(readme, marker+firstLine)+len(marker+firstLine)], run), "example block has no closing fence"},
		{"rejected invocation", check(strings.ReplaceAll(readme, command, "upkeep-oci detect --file missing.recipe"), run), `"upkeep-oci detect --file missing.recipe": status=2`},
		{"flag before the command", check(strings.ReplaceAll(readme, command, "upkeep-oci --json detect"), run), `"upkeep-oci --json detect" is not a plain invocation that starts with its command`},
		{"invocation with a pipe", check(strings.ReplaceAll(readme, command, command+" | head"), run), "is not a plain invocation that starts with its command"},
		{"diagnostics on stderr", check(strings.ReplaceAll(readme, command, command+" --verbose"), run), `"` + command + ` --verbose": unexpected stderr`},
		{"output without a newline", check(readme, func(string) (string, error) { return "no newline", nil }), `"` + command + `": output does not end in a newline`},
		{"output with a fence", check(readme, func(string) (string, error) { return "```\n", nil }), `"` + command + `": output contains a fence`},
		{"output starting with an empty line", check(readme, func(string) (string, error) { return "\na\n", nil }), `"` + command + `": output contains an empty line`},
		{"output with an empty line", check(readme, func(string) (string, error) { return "a\n\nb\n", nil }), `"` + command + `": output contains an empty line`},
	} {
		t.Run(test.name, func(t *testing.T) {
			if !slices.ContainsFunc(test.errors, func(err string) bool { return strings.Contains(err, test.want) }) {
				t.Fatalf("want an error containing %q, got %q", test.want, test.errors)
			}
		})
	}
}

func TestDocumentationUpdate(t *testing.T) {
	readme := documentationFiles(t, repositoryRoot)["README.md"]
	run := exampleRunner(t)
	command := "upkeep-oci detect --file app/release.recipe"
	firstLine := exampleMarker + command + " -->\n```text\n1 container files, 1 image references\n"
	if !strings.Contains(readme, firstLine) {
		t.Fatalf("README text %q is missing", firstLine)
	}
	stale := strings.Replace(readme, firstLine, firstLine+"stale line\n", 1)
	broken := strings.Replace(stale, firstLine, firstLine+"```  \n", 1)
	t.Setenv("UPDATE_GOLDEN", "1")
	for _, test := range []struct{ name, text, want string }{
		{"stale output is regenerated", stale, readme},
		{"a malformed document is left alone", broken, broken},
	} {
		t.Run(test.name, func(t *testing.T) {
			path := filepath.Join(t.TempDir(), "README.md")
			if err := os.WriteFile(path, []byte(test.text), 0600); err != nil {
				t.Fatal(err)
			}
			checkExamples(new(driftRecorder), path, test.text, run)
			after, err := os.ReadFile(path)
			if err != nil || string(after) != test.want {
				t.Fatalf("document after update differs from the expected text: %v", err)
			}
		})
	}
}
