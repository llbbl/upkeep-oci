package output

import (
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"os"
	"strings"
)

type Output struct {
	stdout io.Writer
	stderr io.Writer
	JSON   bool
}

func New(stdout, stderr io.Writer) *Output {
	return &Output{stdout: stdout, stderr: stderr}
}

func Process() *Output {
	return New(os.Stdout, os.Stderr)
}

func Exit(status int) {
	os.Exit(status)
}

func (o *Output) Stdout() io.Writer { return o.stdout }
func (o *Output) Stderr() io.Writer { return o.stderr }

func (o *Output) Logger(level slog.Level) *slog.Logger {
	return slog.New(slog.NewTextHandler(o.stderr, &slog.HandlerOptions{Level: level}))
}

func (o *Output) Help(usage string) error {
	if o.JSON {
		return json.NewEncoder(o.stdout).Encode(struct {
			Help string `json:"help"`
		}{usage})
	}
	_, err := io.WriteString(o.stdout, usage)
	return err
}

func (o *Output) Version(version, commit, date string) error {
	if o.JSON {
		return json.NewEncoder(o.stdout).Encode(struct {
			Version string `json:"version"`
			Commit  string `json:"commit,omitempty"`
			Date    string `json:"date,omitempty"`
		}{version, commit, date})
	}
	_, err := fmt.Fprintln(o.stdout, version)
	return err
}

type Error struct {
	Code    string `json:"code"`
	Message string `json:"message"`
}

func (e *Error) Error() string { return e.Message }

func (o *Output) Finish(err error, invalid bool, usage string) int {
	if err == nil {
		return 0
	}
	status := 1
	diagnostic := &Error{Code: "command_failed", Message: err.Error()}
	var classified *Error
	if errors.As(err, &classified) {
		diagnostic = &Error{Code: classified.Code, Message: classified.Message}
	}
	if invalid {
		status = 2
		diagnostic.Code = "invalid_arguments"
	}
	if o.JSON {
		// Keep usage inside the diagnostic so stderr remains one JSON document.
		if invalid {
			diagnostic.Message += "\n\n" + usage
		}
		_ = json.NewEncoder(o.stderr).Encode(diagnostic)
	} else {
		// A message can quote a file name from the scanned repository.
		_, _ = fmt.Fprintln(o.stderr, Printable(strings.ReplaceAll(diagnostic.Message, "\n", " ")))
		if invalid {
			_, _ = io.WriteString(o.stderr, usage)
		}
	}
	return status
}
