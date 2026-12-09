package golden

import (
	"bytes"
	"flag"
	"fmt"
	"os"
	"strings"
)

var update = flag.Bool("update", false, "Update golden files")

type TestingT interface {
	Helper()
	Errorf(format string, args ...any)
}

// Compare uses a caller-supplied testdata path, relative to the package's test directory.
func Compare(t TestingT, path string, got []byte) {
	t.Helper()
	if *update || os.Getenv("UPDATE_GOLDEN") == "1" {
		if err := os.WriteFile(path, got, 0o600); err != nil {
			t.Errorf("update golden %s: %v", path, err)
		}
		return
	}
	want, err := os.ReadFile(path)
	if err != nil {
		t.Errorf("read golden %s: %v", path, err)
		return
	}
	if bytes.Equal(want, got) {
		return
	}
	t.Errorf("golden mismatch %s (-want +got):\n%s", path, diff(want, got))
}

func diff(want, got []byte) string {
	wantLines := strings.Split(string(want), "\n")
	gotLines := strings.Split(string(got), "\n")
	for i := 0; i < max(len(wantLines), len(gotLines)); i++ {
		if i < len(wantLines) && i < len(gotLines) && wantLines[i] == gotLines[i] {
			continue
		}
		var w, g string
		if i < len(wantLines) {
			w = fmt.Sprintf("-%q", wantLines[i])
		}
		if i < len(gotLines) {
			g = fmt.Sprintf("+%q", gotLines[i])
		}
		return fmt.Sprintf("line %d\n%s\n%s", i+1, w, g)
	}
	return ""
}
