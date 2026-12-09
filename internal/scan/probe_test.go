//go:build unix

package scan

import (
	"context"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

func realHelp(t *testing.T) string {
	t.Helper()
	return read(t, filepath.Join("testdata", "trivy-0.77-image-help.txt"))
}

func probeFake(t *testing.T, help, version string) {
	t.Helper()
	dir := t.TempDir()
	for name, data := range map[string]string{
		"help": help, "version": version,
		"trivy": "#!/bin/sh\nbase=${0%/*}\nif [ \"$1\" = --version ]; then /bin/cat \"$base/version\"; else /bin/cat \"$base/help\"; fi\n",
	} {
		if err := os.WriteFile(filepath.Join(dir, name), []byte(data), 0700); err != nil {
			t.Fatal(err)
		}
	}
	t.Setenv("PATH", dir)
}

func TestProbeRealHelp(t *testing.T) {
	probeFake(t, realHelp(t), "Version: 0.77.0\n")
	s := scanner(t, Options{})
	if !s.Capability.Available || !s.Capability.ArgumentSeparator {
		t.Fatalf("capability=%+v", s.Capability)
	}
}

func TestProbeFlagForms(t *testing.T) {
	for _, suffix := range []string{"", "[=true|false]", "=true"} {
		t.Run("suffix="+suffix, func(t *testing.T) {
			help := "json vuln remote\n"
			for _, flag := range []string{"--format", "--scanners", "--image-src", "--config", "--ignorefile", "--quiet", "--timeout"} {
				help += flag + suffix + "\n"
			}
			probeFake(t, help, "Version: 0.77.0\n")
			if s := scanner(t, Options{}); !s.Capability.Available {
				t.Fatalf("capability=%+v", s.Capability)
			}
		})
	}
}

func TestProbeRejectsFlags(t *testing.T) {
	for _, test := range []struct{ flag, replacement string }{
		{"--format", ""}, {"--scanners", ""}, {"--image-src", ""},
		{"--config", ""}, {"--ignorefile", ""}, {"--quiet", ""}, {"--timeout", ""},
		{"--quiet", "--quiet-mode"}, {"--format", "--formatter"},
	} {
		t.Run(test.flag+"/replacement="+test.replacement, func(t *testing.T) {
			help := strings.ReplaceAll(realHelp(t), test.flag, test.replacement)
			probeFake(t, help, "Version: 0.77.0\n")
			s, failure := NewTrivy(context.Background(), Options{})
			t.Cleanup(func() { _ = s.Close() })
			if failure == nil || failure.Kind != "scanner_unsupported" || s.Capability.Available || failure.Detail != "Trivy image help does not advertise "+test.flag {
				t.Fatalf("failure=%v capability=%+v", failure, s.Capability)
			}
		})
	}
}

func TestProbeVersion(t *testing.T) {
	for _, test := range []struct{ name, version, want string }{
		{"database", "Version: 0.77.0\nVulnerability DB:\n  Version: 2\n  UpdatedAt: today\n", "Version: 0.77.0"},
		{"crlf", "  Version: 0.77.0 \r\nVulnerability DB:\r\n", "Version: 0.77.0"},
		{"single", "  Trivy fixture version 1 \n", "Trivy fixture version 1"},
	} {
		t.Run(test.name, func(t *testing.T) {
			probeFake(t, realHelp(t), test.version)
			if s := scanner(t, Options{}); s.Capability.Version != test.want {
				t.Fatalf("version=%q want=%q", s.Capability.Version, test.want)
			}
		})
	}
}

func TestScannerStderrTrailingWhitespace(t *testing.T) {
	for _, success := range []bool{false, true} {
		name, script := "failed", "exit 7\n"
		if success {
			name, script = "success", "exit 0\n"
		}
		t.Run(name, func(t *testing.T) {
			dir := t.TempDir()
			path := filepath.Join(dir, "trivy")
			if err := os.WriteFile(path, []byte("#!/bin/sh\nprintf '  diagnostic\\n\\t \\r\\n\\n' >&2\n"+script), 0700); err != nil {
				t.Fatal(err)
			}
			s := &Trivy{path: path, dir: dir}
			_, stderr, failure := s.run(context.Background(), time.Second, 4096)
			if success {
				if failure != nil || stderr != "  diagnostic" {
					t.Fatalf("stderr=%q failure=%v", stderr, failure)
				}
			} else if failure == nil || failure.Kind != "scanner_failed" || failure.Detail != "exit status 7:   diagnostic" {
				t.Fatalf("failure=%v", failure)
			}
			if strings.Contains(stderr, `\u000a`) || (failure != nil && (failure.Detail != strings.TrimSpace(failure.Detail) || strings.HasSuffix(failure.Detail, `\u000a`))) {
				t.Fatalf("trailing whitespace: stderr=%q failure=%v", stderr, failure)
			}
		})
	}
}
