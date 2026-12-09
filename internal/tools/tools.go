package tools

import (
	"context"
	"os/exec"
	"strings"
	"time"
)

const ProbeTimeout = time.Second

type Tool struct {
	Present bool   `json:"present"`
	Version string `json:"version"`
}

type Result struct {
	Docker Tool `json:"docker"`
	Trivy  Tool `json:"trivy"`
	Grype  Tool `json:"grype"`
}

func Detect() Result { return detect(ProbeTimeout) }

func detect(timeout time.Duration) Result {
	return Result{Docker: probe("docker", []string{"--version"}, timeout), Trivy: probe("trivy", []string{"--version"}, timeout), Grype: probe("grype", []string{"version"}, timeout)}
}

// Discard excess output while continuing to drain it, so a noisy tool cannot grow
// memory without bound or block waiting for a full pipe.
type versionBuffer struct{ data []byte }

func (b *versionBuffer) Write(p []byte) (int, error) {
	n := len(p)
	if remaining := 4096 - len(b.data); remaining > 0 {
		b.data = append(b.data, p[:min(remaining, len(p))]...)
	}
	return n, nil
}

func probe(name string, args []string, timeout time.Duration) Tool {
	path, err := exec.LookPath(name)
	if err != nil {
		return Tool{}
	}
	tool := Tool{Present: true}
	ctx, cancel := context.WithTimeout(context.Background(), timeout)
	defer cancel()
	cmd := exec.CommandContext(ctx, path, args...)
	cmd.WaitDelay = timeout
	var stdout versionBuffer
	cmd.Stdout = &stdout
	if err := cmd.Run(); err == nil {
		line, _, _ := strings.Cut(string(stdout.data), "\n")
		tool.Version = strings.TrimSpace(line)
	}
	return tool
}
