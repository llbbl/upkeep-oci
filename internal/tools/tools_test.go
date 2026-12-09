package tools

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

func executable(t *testing.T, dir, name, script string) {
	t.Helper()
	if err := os.WriteFile(filepath.Join(dir, name), []byte("#!/bin/sh\n"+script), 0700); err != nil {
		t.Fatal(err)
	}
}

func TestPresentTools(t *testing.T) {
	dir := t.TempDir()
	t.Setenv("PATH", dir)
	for _, tool := range []struct{ name, arg string }{{"docker", "--version"}, {"trivy", "--version"}, {"grype", "version"}} {
		executable(t, dir, tool.name, "[ \"$#\" = 1 ] && [ \"$1\" = "+tool.arg+" ] || exit 4\nprintf '"+tool.name+" 1.2.3\\n'\nprintf 'hidden diagnostic\\n' >&2\n")
	}
	result := Detect()
	if result.Docker != (Tool{Present: true, Version: "docker 1.2.3"}) || result.Trivy != (Tool{Present: true, Version: "trivy 1.2.3"}) || result.Grype != (Tool{Present: true, Version: "grype 1.2.3"}) {
		t.Fatalf("tools=%+v", result)
	}
}

func TestMissingTools(t *testing.T) {
	t.Setenv("PATH", t.TempDir())
	if result := Detect(); result != (Result{}) {
		t.Fatalf("tools=%+v", result)
	}
}

func TestFailedTool(t *testing.T) {
	dir := t.TempDir()
	t.Setenv("PATH", dir)
	executable(t, dir, "docker", "printf 'misleading version\\n'\nexit 7\n")
	if result := Detect(); result.Docker != (Tool{Present: true}) {
		t.Fatalf("tools=%+v", result)
	}
}

func TestHangingTool(t *testing.T) {
	dir := t.TempDir()
	t.Setenv("PATH", dir)
	executable(t, dir, "trivy", "while :; do :; done\n")
	start := time.Now()
	result := detect(25 * time.Millisecond)
	if result.Trivy != (Tool{Present: true}) || time.Since(start) > time.Second {
		t.Fatalf("tools=%+v duration=%s", result, time.Since(start))
	}
}

func TestVersionOutputBound(t *testing.T) {
	dir := t.TempDir()
	t.Setenv("PATH", dir)
	executable(t, dir, "grype", "i=0; while [ \"$i\" -lt 10000 ]; do printf x; i=$((i+1)); done\n")
	if result := Detect(); !result.Grype.Present || result.Grype.Version != strings.Repeat("x", 4096) {
		t.Fatalf("version bytes=%d present=%v", len(result.Grype.Version), result.Grype.Present)
	}
}
