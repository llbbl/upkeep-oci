package scan

import (
	"bytes"
	"cmp"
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
	credentials = regexp.MustCompile(`(^|://)[^/\s]*@(sha(256|384|512):[0-9a-f]{64})?`)
	pinned      = regexp.MustCompile(`@sha(256|384|512):[0-9a-f]{64}$`)
	header      = regexp.MustCompile(`(?i)\bAuthorization:[ \t]*`)
	scheme      = regexp.MustCompile(`(?i)\b(?:Bearer|Basic)[\pZ\pC]+`)
	parameter   = regexp.MustCompile(`(?i)(?:token|password|passwd|secret|api_?key)["']?[\pZ\pC]*[:=][\pZ\pC]*["']?`)
)

// Every secret is located on the same text before any is replaced, so one value cannot swallow the
// name of another field and leave that field's value in place. A field name followed by a value is
// always a secret, even inside an image name: guessing which reading is meant leaks the other one.
func redact(text string, cut bool) string {
	var spans [][2]int
	if cut {
		spans = append(spans, [2]int{0, until(text, 0, "\r\n")})
	}
	for _, match := range credentials.FindAllStringIndex(text, -1) {
		found := text[match[0]:match[1]]
		at := match[0] + strings.LastIndex(found, "@")
		switch {
		// A cut tail may start inside URL userinfo, but a lone digest reference is an image.
		case strings.Count(found, "@") == 1 && pinned.MatchString(found):
		case strings.HasPrefix(found, "://"):
			spans = append(spans, [2]int{match[0] + len("://"), at})
		case cut:
			spans = append(spans, [2]int{match[0], at})
		}
	}
	for _, match := range header.FindAllStringIndex(text, -1) {
		spans = append(spans, [2]int{match[1], until(text, match[1], "\r\n")})
	}
	for _, match := range scheme.FindAllStringIndex(text, -1) {
		spans = append(spans, [2]int{match[1], word(text, match[1])})
	}
	for _, match := range parameter.FindAllStringIndex(text, -1) {
		end := word(text, match[1])
		if quote := text[match[1]-1]; quote == '"' || quote == '\'' {
			end = closing(text, match[1], quote)
		}
		spans = append(spans, [2]int{match[1], end})
	}
	slices.SortFunc(spans, func(a, b [2]int) int { return cmp.Compare(a[0], b[0]) })
	var result strings.Builder
	copied := 0
	for _, span := range spans {
		if span[0] >= span[1] {
			continue
		}
		if span[0] > copied || result.Len() == 0 {
			result.WriteString(text[copied:span[0]])
			result.WriteString("[redacted]")
		}
		copied = max(copied, span[1])
	}
	result.WriteString(text[copied:])
	return result.String()
}

// word ends an unquoted value at the first separator or control character, the same set the patterns
// accept between a name and its value, so no kind of space can split a secret in two.
func word(text string, start int) int {
	separator := func(r rune) bool {
		if r < 0x80 {
			return r <= ' ' || r == 0x7f
		}
		return unicode.In(r, unicode.Z, unicode.C)
	}
	if offset := strings.IndexFunc(text[start:], separator); offset >= 0 {
		return start + offset
	}
	return len(text)
}

func until(text string, start int, stop string) int {
	if offset := strings.IndexAny(text[start:], stop); offset >= 0 {
		return start + offset
	}
	return len(text)
}

// closing finds the end of a quoted value: its unescaped closing quote, or the end of the line.
func closing(text string, start int, quote byte) int {
	for i := start; i < len(text); i++ {
		switch text[i] {
		case '\\':
			i++
		case quote, '\r', '\n':
			return i
		}
	}
	return len(text)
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
