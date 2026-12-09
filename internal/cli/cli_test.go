package cli

import (
	"bytes"
	"encoding/json"
	"errors"
	"io"
	"strings"
	"testing"

	"github.com/llbbl/upkeep-oci/internal/output"
)

func run(args ...string) (int, string, string) {
	var stdout, stderr bytes.Buffer
	status := Run(args, output.New(&stdout, &stderr))
	return status, stdout.String(), stderr.String()
}

func decodeDocument(t *testing.T, text string) map[string]string {
	t.Helper()
	decoder := json.NewDecoder(strings.NewReader(text))
	var value map[string]string
	if err := decoder.Decode(&value); err != nil {
		t.Fatalf("invalid JSON document %q: %v", text, err)
	}
	var extra any
	if err := decoder.Decode(&extra); err != io.EOF {
		t.Fatalf("expected exactly one JSON document, trailing decode: %v", err)
	}
	return value
}

func buildMetadata(t *testing.T, version, commit, date string) {
	t.Helper()
	oldVersion, oldCommit, oldDate := Version, Commit, Date
	t.Cleanup(func() { Version, Commit, Date = oldVersion, oldCommit, oldDate })
	Version, Commit, Date = version, commit, date
}

func TestVersionPlain(t *testing.T) {
	for _, version := range []string{"dev", "1.2.3"} {
		t.Run(version, func(t *testing.T) {
			if version != "dev" {
				buildMetadata(t, version, "abc123", "2026-12-08")
			}
			status, stdout, stderr := run("version")
			if status != 0 || stdout != version+"\n" || stderr != "" {
				t.Fatalf("status=%d stdout=%q stderr=%q", status, stdout, stderr)
			}
		})
	}
}

func TestVersionJSON(t *testing.T) {
	for _, metadata := range []struct{ name, version, commit, date string }{
		{"defaults", "dev", "", ""},
		{"build", "1.2.3", "abc123", "2026-12-08"},
	} {
		t.Run(metadata.name, func(t *testing.T) {
			if metadata.name != "defaults" {
				buildMetadata(t, metadata.version, metadata.commit, metadata.date)
			}
			status, stdout, stderr := run("version", "--json")
			if status != 0 || stderr != "" {
				t.Fatalf("status=%d stderr=%q", status, stderr)
			}
			value := decodeDocument(t, stdout)
			if value["version"] != metadata.version || value["commit"] != metadata.commit || value["date"] != metadata.date {
				t.Fatalf("unexpected metadata: %v", value)
			}
			wantFields := 1
			if metadata.commit != "" {
				wantFields = 3
			}
			if len(value) != wantFields {
				t.Fatalf("expected %d fields, got %v", wantFields, value)
			}
		})
	}
}

func TestStubErrors(t *testing.T) {
	for _, command := range []string{"detect", "deps", "lint", "audit"} {
		for _, jsonMode := range []bool{false, true} {
			name := command + "/plain"
			args := []string{command}
			if jsonMode {
				name = command + "/json"
				args = append(args, "--json")
			}
			t.Run(name, func(t *testing.T) {
				status, stdout, stderr := run(args...)
				if status != 1 || stdout != "" {
					t.Fatalf("status=%d stdout=%q stderr=%q", status, stdout, stderr)
				}
				message := command + " is not implemented"
				if jsonMode {
					value := decodeDocument(t, stderr)
					if len(value) != 2 || value["code"] != "not_implemented" || value["message"] != message {
						t.Fatalf("unexpected error: %v", value)
					}
				} else if stderr != message+"\n" {
					t.Fatalf("stderr=%q", stderr)
				}
			})
		}
	}
}

func TestRejectedArguments(t *testing.T) {
	for _, test := range []struct {
		name string
		args []string
	}{
		{"unknown_flag", []string{"version", "--unknown"}},
		{"unknown_command", []string{"unknown"}},
		{"bad_level", []string{"version", "--log-level=trace"}},
		{"missing_level", []string{"version", "--log-level"}},
		{"bad_boolean", []string{"version", "--verbose=maybe"}},
		{"extra_argument", []string{"version", "extra"}},
		{"unknown_help", []string{"help", "unknown"}},
		{"hidden_completion", []string{"__complete", "version", "x"}},
		{"hidden_completion_no_desc", []string{"__completeNoDesc", "version", "x"}},
	} {
		for _, mode := range []string{"plain", "json_before", "json_after"} {
			t.Run(test.name+"/"+mode, func(t *testing.T) {
				args := append([]string(nil), test.args...)
				switch mode {
				case "json_before":
					args = append([]string{"--json"}, args...)
				case "json_after":
					args = append(args, "--json")
				}
				status, stdout, stderr := run(args...)
				if status != 2 || stdout != "" {
					t.Fatalf("status=%d stdout=%q stderr=%q", status, stdout, stderr)
				}
				// String flags consume the following token even when it resembles a flag.
				if mode == "plain" || (test.name == "missing_level" && mode == "json_after") {
					if !strings.Contains(stderr, "Usage:") || strings.HasPrefix(stderr, "{") {
						t.Fatalf("expected plain error and usage: %q", stderr)
					}
				} else {
					value := decodeDocument(t, stderr)
					if len(value) != 2 || value["code"] != "invalid_arguments" || !strings.Contains(value["message"], "Usage:") {
						t.Fatalf("unexpected error: %v", value)
					}
				}
			})
		}
	}
}

func TestJSONArgumentBoundaries(t *testing.T) {
	for _, test := range []struct {
		name string
		args []string
	}{
		{"explicit_false", []string{"--json", "unknown", "--json=false"}},
		{"after_separator", []string{"version", "--", "--json"}},
		{"level_value", []string{"version", "--log-level", "--json"}},
	} {
		t.Run(test.name, func(t *testing.T) {
			status, stdout, stderr := run(test.args...)
			if status != 2 || stdout != "" || !strings.Contains(stderr, "Usage:") || strings.HasPrefix(stderr, "{") {
				t.Fatalf("status=%d stdout=%q stderr=%q", status, stdout, stderr)
			}
		})
	}
}

func TestRootPositionals(t *testing.T) {
	for _, test := range []struct {
		name string
		args []string
		json bool
	}{
		{"after_separator", []string{"--", "unknown"}, false},
		{"lone_dash", []string{"-"}, false},
		{"json_after_separator", []string{"--json", "--", "unknown"}, true},
		{"json_lone_dash", []string{"--json", "-"}, true},
		{"dash_with_help", []string{"-", "--help"}, false},
		{"json_dash_with_help", []string{"--json", "-", "--help"}, true},
		{"json_help_before_separator", []string{"--json", "--help=true", "--", "unknown"}, true},
		{"subcommand_extra_with_help", []string{"version", "extra", "--help"}, false},
		{"json_subcommand_extra_with_help", []string{"--json", "version", "extra", "--help"}, true},
	} {
		t.Run(test.name, func(t *testing.T) {
			status, stdout, stderr := run(test.args...)
			if status != 2 || stdout != "" {
				t.Fatalf("status=%d stdout=%q stderr=%q", status, stdout, stderr)
			}
			if test.json {
				value := decodeDocument(t, stderr)
				if len(value) != 2 || value["code"] != "invalid_arguments" || !strings.Contains(value["message"], "unknown command") {
					t.Fatalf("unexpected error: %v", value)
				}
			} else if !strings.Contains(stderr, "unknown command") || !strings.Contains(stderr, "Usage:") {
				t.Fatalf("expected plain error and usage: %q", stderr)
			}
		})
	}
}

type failingWriter struct{}

func (failingWriter) Write([]byte) (int, error) { return 0, errors.New("write failed") }

func TestHelpWriteFailure(t *testing.T) {
	for _, test := range []struct {
		name string
		args []string
	}{
		{"root", []string{"--json"}},
		{"flag", []string{"version", "--help", "--json"}},
		{"command", []string{"help", "version", "--json"}},
	} {
		t.Run(test.name, func(t *testing.T) {
			var stderr bytes.Buffer
			status := Run(test.args, output.New(failingWriter{}, &stderr))
			value := decodeDocument(t, stderr.String())
			if status != 1 || len(value) != 2 || value["code"] != "command_failed" || value["message"] != "write failed" {
				t.Fatalf("status=%d error=%v", status, value)
			}
		})
	}
}

func TestLogging(t *testing.T) {
	for _, test := range []struct {
		name  string
		flags []string
		debug bool
	}{
		{"default", nil, false},
		{"verbose", []string{"--verbose"}, true},
		{"debug", []string{"--log-level=debug"}, true},
		{"info", []string{"--log-level=info"}, false},
		{"warn", []string{"--log-level=warn"}, false},
		{"error", []string{"--log-level=error"}, false},
		{"explicit_wins", []string{"--verbose", "--log-level=info"}, false},
		{"explicit_first", []string{"--log-level=error", "--verbose"}, false},
	} {
		t.Run(test.name, func(t *testing.T) {
			args := append([]string{"version", "--json"}, test.flags...)
			status, stdout, stderr := run(args...)
			if status != 0 {
				t.Fatalf("status=%d stderr=%q", status, stderr)
			}
			decodeDocument(t, stdout)
			if test.debug {
				if !strings.Contains(stderr, "level=DEBUG") || !strings.Contains(stderr, "command completed") {
					t.Fatalf("missing debug log on stderr: %q", stderr)
				}
			} else if stderr != "" {
				t.Fatalf("unexpected log on stderr: %q", stderr)
			}
		})
	}
}

func TestJSONFailuresWithLogging(t *testing.T) {
	for _, command := range []string{"detect", "deps", "lint", "audit"} {
		for _, flag := range []string{"--verbose", "--log-level=debug"} {
			t.Run(command+"/"+flag, func(t *testing.T) {
				status, stdout, stderr := run(command, "--json", flag)
				if status != 1 || stdout != "" {
					t.Fatalf("status=%d stdout=%q stderr=%q", status, stdout, stderr)
				}
				value := decodeDocument(t, stderr)
				if len(value) != 2 || value["code"] != "not_implemented" || value["message"] != command+" is not implemented" {
					t.Fatalf("unexpected error: %v", value)
				}
			})
		}
	}
}

func TestHelp(t *testing.T) {
	for _, test := range []struct {
		name string
		args []string
	}{
		{"root", []string{}},
		{"flag", []string{"version", "--help"}},
		{"command", []string{"help", "version"}},
	} {
		for _, jsonMode := range []bool{false, true} {
			name := test.name + "/plain"
			args := append([]string{}, test.args...)
			if jsonMode {
				name = test.name + "/json"
				args = append([]string{"--json"}, args...)
			}
			t.Run(name, func(t *testing.T) {
				status, stdout, stderr := run(args...)
				if status != 0 || stderr != "" {
					t.Fatalf("status=%d stdout=%q stderr=%q", status, stdout, stderr)
				}
				if jsonMode {
					value := decodeDocument(t, stdout)
					if len(value) != 1 || !strings.Contains(value["help"], "Usage:") {
						t.Fatalf("unexpected help: %v", value)
					}
				} else if !strings.Contains(stdout, "Usage:") {
					t.Fatalf("expected usage text: %q", stdout)
				}
			})
		}
	}
}
