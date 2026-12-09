//go:build unix

package scan

import (
	"context"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func TestTrivyArtifactType(t *testing.T) {
	dir := fakeTrivy(t)
	s := scanner(t, Options{})
	for _, kind := range []string{"container_image", "filesystem", "sbom"} {
		t.Run(kind, func(t *testing.T) {
			data := fmt.Sprintf(`{"SchemaVersion":2,"ArtifactName":"fixture","ArtifactType":%q,"Results":[]}`, kind)
			if err := os.WriteFile(filepath.Join(dir, "report.json"), []byte(data), 0600); err != nil {
				t.Fatal(err)
			}
			findings, failure := s.Scan(context.Background(), "alpine:3")
			if kind == "container_image" {
				if failure != nil || len(findings) != 0 {
					t.Fatalf("findings=%+v failure=%v", findings, failure)
				}
			} else if failure == nil || failure.Kind != "scanner_invalid_json" {
				t.Fatalf("failure=%v", failure)
			}
		})
	}
}

func TestTrivyMalformedStderr(t *testing.T) {
	fakeTrivy(t)
	s := scanner(t, Options{})
	_, failure := s.Scan(context.Background(), "bad:1")
	if failure == nil || failure.Kind != "scanner_invalid_json" || !strings.Contains(failure.Detail, `JSON diagnostic\u001b[31m`) || strings.ContainsRune(failure.Detail, '\x1b') {
		t.Fatalf("failure=%v", failure)
	}
}

func TestTrivyRepositoryExecutable(t *testing.T) {
	for _, mode := range []string{"direct", "link-in", "link-out", "other-case", "no-external", "relative", "empty", "trusted-first"} {
		t.Run(mode, func(t *testing.T) {
			trusted := fakeTrivy(t)
			parent, err := filepath.EvalSymlinks(t.TempDir())
			if err != nil {
				t.Fatal(err)
			}
			repository := filepath.Join(parent, "repo")
			if err := os.Mkdir(repository, 0700); err != nil {
				t.Fatal(err)
			}
			marker := filepath.Join(repository, "started")
			candidate := filepath.Join(repository, "trivy")
			data := fmt.Sprintf("#!/bin/sh\nprintf called > %q\nprintf unsafe\n", marker)
			if err := os.WriteFile(candidate, []byte(data), 0700); err != nil {
				t.Fatal(err)
			}
			scanned := repository
			path := repository + string(os.PathListSeparator) + trusted
			switch mode {
			case "link-in":
				entry := t.TempDir()
				if err := os.Symlink(candidate, filepath.Join(entry, "trivy")); err != nil {
					t.Fatal(err)
				}
				path = entry + string(os.PathListSeparator) + trusted
			case "link-out":
				if err := os.Remove(candidate); err != nil {
					t.Fatal(err)
				}
				if err := os.Symlink(filepath.Join(trusted, "trivy"), candidate); err != nil {
					t.Fatal(err)
				}
			case "other-case":
				spelled := filepath.Join(filepath.Dir(repository), strings.ToUpper(filepath.Base(repository)))
				a, errA := os.Stat(repository)
				b, errB := os.Stat(spelled)
				if spelled == repository || errA != nil || errB != nil || !os.SameFile(a, b) {
					t.Skip("this file system tells letter case apart")
				}
				path = spelled + string(os.PathListSeparator) + trusted
			case "no-external":
				path = repository
			case "relative", "empty":
				// The scanner in the working directory must not be picked up for a scan of another directory.
				t.Chdir(repository)
				scanned = t.TempDir()
				entry := "."
				if mode == "empty" {
					entry = ""
				}
				path = entry + string(os.PathListSeparator) + trusted
			case "trusted-first":
				path = trusted + string(os.PathListSeparator) + repository
			}
			t.Setenv("PATH", path)
			s, failure := NewTrivy(context.Background(), Options{Repository: scanned})
			defer func() { _ = s.Close() }()
			if _, err := os.Stat(marker); !os.IsNotExist(err) {
				t.Fatal("an executable from the repository or the working directory ran")
			}
			if mode == "trusted-first" {
				if failure != nil || !s.Capability.Available || s.Capability.Version != "Trivy fixture version 1" {
					t.Fatalf("failure=%v capability=%+v", failure, s.Capability)
				}
				return
			}
			if failure == nil || failure.Kind != "scanner_unavailable" || s.Capability.Available {
				t.Fatalf("failure=%v capability=%+v", failure, s.Capability)
			}
		})
	}
}
