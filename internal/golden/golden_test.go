package golden

import (
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

type recorder struct{ errors []string }

func (*recorder) Helper() {}
func (r *recorder) Errorf(format string, args ...any) {
	r.errors = append(r.errors, fmt.Sprintf(format, args...))
}

func goldenMode(t *testing.T, enabled bool, env string) {
	t.Helper()
	old := *update
	t.Cleanup(func() { *update = old })
	*update = enabled
	t.Setenv("UPDATE_GOLDEN", env)
}

func TestCompareMatch(t *testing.T) {
	goldenMode(t, false, "")
	r := new(recorder)
	Compare(r, "testdata/report.golden", []byte("{\"complete\":true}\n"))
	if len(r.errors) != 0 {
		t.Fatal(r.errors)
	}
}

func TestCompareMismatch(t *testing.T) {
	goldenMode(t, false, "")
	path := filepath.Join(t.TempDir(), "report.golden")
	want := []byte("same\nexpected\n")
	if err := os.WriteFile(path, want, 0o600); err != nil {
		t.Fatal(err)
	}
	r := new(recorder)
	Compare(r, path, []byte("same\nactual\n"))
	if len(r.errors) != 1 || !strings.Contains(r.errors[0], "line 2\n-\"expected\"\n+\"actual\"") {
		t.Fatalf("missing readable diff: %v", r.errors)
	}
	data, err := os.ReadFile(path)
	if err != nil || string(data) != string(want) {
		t.Fatalf("comparison changed fixture: %q, %v", data, err)
	}
}

func TestCompareUpdate(t *testing.T) {
	for _, mode := range []string{"flag", "environment"} {
		t.Run(mode, func(t *testing.T) {
			env := ""
			if mode == "environment" {
				env = "1"
			}
			goldenMode(t, mode == "flag", env)
			path := filepath.Join(t.TempDir(), "report.golden")
			for _, value := range []string{"created\n", "replaced\n"} {
				r := new(recorder)
				Compare(r, path, []byte(value))
				data, err := os.ReadFile(path)
				if err != nil || string(data) != value || len(r.errors) != 0 {
					t.Fatalf("update=%q err=%v errors=%v", data, err, r.errors)
				}
			}
		})
	}
}

func TestCompareFileErrors(t *testing.T) {
	for _, enabled := range []bool{false, true} {
		goldenMode(t, enabled, "")
		r := new(recorder)
		path := filepath.Join(t.TempDir(), "missing", "report.golden")
		Compare(r, path, []byte("value"))
		if len(r.errors) != 1 || !strings.Contains(r.errors[0], path) {
			t.Fatalf("missing file error: %v", r.errors)
		}
		if _, err := os.Stat(path); !os.IsNotExist(err) {
			t.Fatalf("unexpected file: %v", err)
		}
	}
}

func TestDiffWhitespace(t *testing.T) {
	for _, tc := range []struct{ want, got, diff string }{
		{"same\n", "same", "line 2\n-\"\"\n"},
		{"same", "same\n", "line 2\n\n+\"\""},
		{"x\t", "x ", "line 1\n-\"x\\t\"\n+\"x \""},
		{"same", "same", ""},
	} {
		if got := diff([]byte(tc.want), []byte(tc.got)); got != tc.diff {
			t.Errorf("diff(%q, %q) = %q; want %q", tc.want, tc.got, got, tc.diff)
		}
	}
}
