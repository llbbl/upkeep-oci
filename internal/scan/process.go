package scan

import (
	"bytes"
	"context"
	"errors"
	"io"
	"os"
	"os/exec"
	"regexp"
	"slices"
	"strings"
	"sync"
	"time"
	"unicode"

	"github.com/llbbl/upkeep-oci/internal/output"
)

var (
	credentials = regexp.MustCompile(`(^|://)[^/\s@]+@(sha(256|384|512):[0-9a-f]{64})?`)
	pinned      = regexp.MustCompile(`@sha(256|384|512):[0-9a-f]{64}$`)
)

// redact replaces the user and password of a URL. cut says the text lost its beginning, so it may
// start inside one; a name followed by a digest is an image reference and is kept.
func redact(text string, cut bool) string {
	return credentials.ReplaceAllStringFunc(text, func(match string) string {
		switch {
		case pinned.MatchString(match):
			return match
		case strings.HasPrefix(match, "://"):
			return "://[redacted]@"
		case cut:
			return "[redacted]@"
		}
		return match
	})
}

type capture struct {
	mu        sync.Mutex
	stdout    bytes.Buffer
	sink      io.Writer
	stderr    []byte
	remaining int
	cut       bool
	exceeded  bool
	cancel    context.CancelFunc
}

type stream struct {
	capture *capture
	stderr  bool
}

func (w stream) Write(p []byte) (int, error) {
	b := w.capture
	b.mu.Lock()
	defer b.mu.Unlock()
	n := len(p)
	if n > b.remaining {
		b.exceeded = true
		b.cancel()
		p = p[:b.remaining]
	}
	b.remaining -= len(p)
	if w.stderr {
		b.stderr = append(b.stderr, p[max(0, len(p)-2048):]...)
		b.cut = b.cut || len(p) > 2048 || len(b.stderr) > 2048
		b.stderr = b.stderr[max(0, len(b.stderr)-2048):]
	} else if b.sink != nil {
		_, _ = b.sink.Write(p)
	} else {
		b.stdout.Write(p)
	}
	return n, nil
}

func (t *Trivy) run(parent context.Context, timeout time.Duration, limit int, args ...string) ([]byte, string, *Failure) {
	return t.stream(parent, timeout, limit, nil, args...)
}

// stream runs the scanner. With a sink, stdout goes there as it arrives and is not kept; the sink
// must keep reading until the process has ended.
func (t *Trivy) stream(parent context.Context, timeout time.Duration, limit int, sink io.Writer, args ...string) ([]byte, string, *Failure) {
	ctx, cancel := context.WithTimeout(parent, timeout)
	defer cancel()
	ctx, stop := context.WithCancel(ctx)
	defer stop()
	b := &capture{remaining: limit, cancel: stop, sink: sink}
	cmd := exec.CommandContext(ctx, t.path, args...)
	cmd.Dir = t.dir
	// The caller's environment carries their proxy, credentials and database cache. Trivy's own settings are
	// dropped: a filter exported in a shell must not hide findings from a report that says it is complete.
	cmd.Env = slices.DeleteFunc(os.Environ(), func(entry string) bool { return strings.HasPrefix(entry, "TRIVY_") })
	isolate(cmd)
	cmd.WaitDelay = time.Second
	cmd.Stdout, cmd.Stderr = stream{capture: b}, stream{capture: b, stderr: true}
	err := cmd.Run()
	// A scanner can exit while descendants still hold its pipes or keep running.
	killGroup(cmd)
	b.stderr = bytes.TrimRightFunc(b.stderr, unicode.IsSpace)
	if err == nil && !b.exceeded && ctx.Err() == nil {
		return b.stdout.Bytes(), output.Printable(redact(string(b.stderr), b.cut)), nil
	}
	failure := &Failure{Kind: "scanner_failed", Detail: "scanner process failed"}
	switch {
	case b.exceeded:
		failure.Kind, failure.Detail = "output_too_large", "scanner output exceeds the byte limit"
	case errors.Is(ctx.Err(), context.DeadlineExceeded):
		failure.Kind, failure.Detail = "scanner_timeout", "scanner timed out"
	case parent.Err() != nil:
		failure.Kind, failure.Detail = "scanner_interrupted", "scanner was interrupted"
	case err != nil:
		failure.Detail = err.Error()
	}
	if len(b.stderr) > 0 {
		failure.Detail += ": " + output.Printable(redact(string(b.stderr), b.cut))
	}
	return nil, "", failure
}
