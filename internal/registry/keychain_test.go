//go:build unix

package registry

import (
	"context"
	"encoding/base64"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"os"
	"os/exec"
	"path/filepath"
	"reflect"
	"strconv"
	"strings"
	"syscall"
	"testing"
	"time"

	"github.com/docker/cli/cli/config"
	"github.com/google/go-containerregistry/pkg/authn"
	"github.com/google/go-containerregistry/pkg/name"
	"github.com/llbbl/upkeep-oci/internal/output"
)

func isolatedCredentials(t *testing.T) string {
	t.Helper()
	dir := t.TempDir()
	for _, key := range []string{"HOME", "DOCKER_CONFIG", "REGISTRY_AUTH_FILE", "XDG_RUNTIME_DIR", "XDG_CONFIG_HOME"} {
		t.Setenv(key, filepath.Join(dir, key))
	}
	t.Setenv("DOCKER_AUTH_CONFIG", "")
	t.Setenv("PATH", dir)
	previous := config.Dir()
	config.SetDir(os.Getenv("DOCKER_CONFIG"))
	t.Cleanup(func() { config.SetDir(previous) })
	return dir
}

func credentialFile(t *testing.T, path, text string) {
	t.Helper()
	if err := os.MkdirAll(filepath.Dir(path), 0700); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(path, []byte(text), 0600); err != nil {
		t.Fatal(err)
	}
}

func credentialHelper(t *testing.T, dir, helper, script string) {
	t.Helper()
	path := filepath.Join(dir, "docker-credential-"+helper)
	if err := os.WriteFile(path, []byte("#!/bin/sh\n"+script+"\n"), 0700); err != nil {
		t.Fatal(err)
	}
}

func TestKeychainDifferential(t *testing.T) {
	encoded := base64.StdEncoding.EncodeToString([]byte("tester:" + secret))
	auths := `{"auths":{"registry.example":{"auth":"` + encoded + `"}}}`
	for _, scenario := range []string{
		"none", "auths", "default-home", "docker-config", "store", "helper", "helper-precedence", "empty-helper", "unmapped-helper",
		"podman-file", "podman-runtime", "podman-config", "podman-home", "docker-before-podman", "runtime-before-config",
		"docker-hub", "hub-helper", "legacy-host", "repository", "identity-token", "registry-token", "helper-token", "missing-with-auths",
		"environment", "environment-fallback", "environment-without-file", "environment-hub", "environment-helper-precedence",
	} {
		t.Run(scenario, func(t *testing.T) {
			dir := isolatedCredentials(t)
			target := "registry.example/team/app"
			text := auths
			path := filepath.Join(os.Getenv("DOCKER_CONFIG"), "config.json")
			credentialHelper(t, dir, "good", `printf '%s' '{"Username":"tester","Secret":"`+secret+`"}'`)
			credentialHelper(t, dir, "bad", `exit 99`)
			switch scenario {
			case "none", "environment-without-file":
				path = ""
			case "default-home":
				path = filepath.Join(os.Getenv("HOME"), ".docker/config.json")
				t.Setenv("DOCKER_CONFIG", "")
				config.SetDir(filepath.Dir(path))
			case "store":
				text = `{"credsStore":"good"}`
			case "helper":
				text = `{"credHelpers":{"registry.example":"good"}}`
			case "helper-precedence":
				text = `{"credsStore":"bad","credHelpers":{"registry.example/team/app":"good"}}`
			case "empty-helper":
				text = `{"credsStore":"bad","credHelpers":{"registry.example/team/app":"","registry.example":""},"auths":{"registry.example":{"auth":"` + encoded + `"}}}`
			case "unmapped-helper":
				text = `{"credHelpers":{"other.example":"bad"}}`
			case "podman-file":
				path = os.Getenv("REGISTRY_AUTH_FILE")
			case "podman-runtime":
				path = filepath.Join(os.Getenv("XDG_RUNTIME_DIR"), "containers/auth.json")
			case "podman-config", "runtime-before-config":
				path = filepath.Join(os.Getenv("XDG_CONFIG_HOME"), "containers/auth.json")
				if scenario == "runtime-before-config" {
					credentialFile(t, filepath.Join(os.Getenv("XDG_RUNTIME_DIR"), "containers/auth.json"), `{}`)
				}
			case "podman-home":
				t.Setenv("XDG_CONFIG_HOME", "")
				path = filepath.Join(os.Getenv("HOME"), ".config/containers/auth.json")
			case "docker-before-podman":
				credentialFile(t, os.Getenv("REGISTRY_AUTH_FILE"), `{}`)
			case "docker-hub", "hub-helper", "environment-hub":
				target = "docker.io/library/app"
				text = `{"auths":{"https://index.docker.io/v1/":{"auth":"` + encoded + `"}}}`
				if scenario == "hub-helper" {
					text = `{"credHelpers":{"https://index.docker.io/v1/":"good"}}`
				}
			case "legacy-host":
				text = `{"auths":{"https://registry.example/v1/":{"auth":"` + encoded + `"}}}`
			case "repository":
				text = `{"auths":{"registry.example/team/app":{"auth":"` + encoded + `"}}}`
			case "identity-token":
				text = `{"auths":{"registry.example":{"identitytoken":"` + secret + `"}}}`
			case "registry-token":
				text = `{"auths":{"registry.example":{"registrytoken":"` + secret + `"}}}`
			case "helper-token":
				text = `{"credsStore":"good"}`
				credentialHelper(t, dir, "good", `printf '%s' '{"Username":"<token>","Secret":"`+secret+`"}'`)
			case "missing-with-auths":
				text = `{"credsStore":"good","auths":{"registry.example":{"auth":"` + encoded + `"}}}`
				credentialHelper(t, dir, "good", `printf '%s' 'credentials not found in native keychain'; exit 1`)
			case "environment-helper-precedence":
				text = `{"credHelpers":{"registry.example":"bad"}}`
			}
			if strings.HasPrefix(scenario, "environment") {
				env := auths
				if scenario == "environment-fallback" {
					env = `{"auths":{"other.example":{"auth":"` + encoded + `"}}}`
				}
				if scenario == "environment-hub" {
					env = text
				}
				t.Setenv("DOCKER_AUTH_CONFIG", env)
			}
			if path != "" {
				credentialFile(t, path, text)
			}
			repo, err := name.NewRepository(target)
			if err != nil {
				t.Fatal(err)
			}
			ours, err := authn.Resolve(t.Context(), keychain{}, repo)
			if err != nil {
				t.Fatalf("local resolution failed: %v", err)
			}
			upstream, err := authn.Resolve(t.Context(), authn.DefaultKeychain, repo)
			if err != nil {
				t.Fatalf("upstream resolution failed: %v", err)
			}
			got, err := ours.Authorization()
			if err != nil {
				t.Fatal("local authorization failed")
			}
			want, err := upstream.Authorization()
			if err != nil || !reflect.DeepEqual(got, want) {
				t.Fatal("credential resolution differs from upstream")
			}
		})
	}
}

func TestHelperFailureDetail(t *testing.T) {
	for _, failure := range []string{"exit", "invalid-json", "missing-executable"} {
		t.Run(failure, func(t *testing.T) {
			dir := isolatedCredentials(t)
			credentialFile(t, filepath.Join(os.Getenv("DOCKER_CONFIG"), "config.json"), `{"credsStore":"noisy"}`)
			if failure != "missing-executable" {
				body := `printf '%s' '` + secret + `'; printf 'message\033\t' >&2`
				if failure == "exit" {
					body += "; exit 1"
				}
				credentialHelper(t, dir, "noisy", body)
			}
			repo, _ := name.NewRepository("registry.example/app")
			_, err := keychain{}.Resolve(repo)
			var typed *Error
			if !errors.Is(err, ErrCredentialHelper) || !errors.As(err, &typed) || safeError(err) != err || !strings.HasPrefix(typed.Detail, "docker-credential-noisy: ") {
				t.Fatalf("missing structured helper error: %v", err)
			}
			if failure != "missing-executable" && typed.Detail != `docker-credential-noisy: message\u001b\u0009` {
				t.Fatalf("detail=%q", typed.Detail)
			}
			for _, text := range []string{err.Error(), fmt.Sprintf("%+v", err), fmt.Sprintf("%#v", err), typed.Detail} {
				if strings.Contains(text, secret) {
					t.Fatal("secret leaked through helper error")
				}
			}
		})
	}
}

func TestHelperStderrTail(t *testing.T) {
	isolatedCredentials(t)
	var tail helperTail
	for _, text := range []string{strings.Repeat("a", 4000), strings.Repeat("b", 1000), "tail\x1b"} {
		n, err := tail.Write([]byte(text))
		if err != nil || n != len(text) {
			t.Fatal("tail writer returned a short write")
		}
	}
	want := strings.Repeat("a", 1043) + strings.Repeat("b", 1000) + "tail\x1b"
	if string(tail.data) != want || !strings.HasSuffix(output.Printable(string(tail.data)), `tail\u001b`) {
		t.Fatal("stderr writer did not retain precisely the last 2 KiB")
	}
}

func TestHelperTimeoutAndCancellation(t *testing.T) {
	for _, cancellation := range []bool{false, true} {
		t.Run(strconv.FormatBool(cancellation), func(t *testing.T) {
			dir := isolatedCredentials(t)
			pidFile := filepath.Join(dir, "pid")
			t.Setenv("HELPER_PID_FILE", pidFile)
			credentialHelper(t, dir, "hang", `printf '%s' "$$" > "$HELPER_PID_FILE"; while :; do :; done`)
			credentialFile(t, filepath.Join(os.Getenv("DOCKER_CONFIG"), "config.json"), `{"credsStore":"hang"}`)
			client, repo := fake(t, nil, Options{Timeout: 300 * time.Millisecond})
			client.options.Keychain = keychain{}
			ctx, cancel := context.WithCancel(t.Context())
			defer cancel()
			done := make(chan error, 1)
			go func() { _, err := client.ListTags(ctx, repo); done <- err }()
			deadline := time.Now().Add(3 * time.Second)
			var pid int
			for pid == 0 && time.Now().Before(deadline) {
				data, _ := os.ReadFile(pidFile)
				pid, _ = strconv.Atoi(string(data))
				time.Sleep(time.Millisecond)
			}
			if pid == 0 {
				t.Fatal("helper never started")
			}
			t.Cleanup(func() { _ = syscall.Kill(pid, syscall.SIGKILL) })
			kind := ErrTimeout
			if cancellation {
				kind = context.Canceled
				cancel()
			}
			select {
			case err := <-done:
				if !errors.Is(err, kind) {
					t.Fatalf("error=%v", err)
				}
			case <-time.After(2 * time.Second):
				t.Fatal("helper was not stopped promptly")
			}
			for syscall.Kill(pid, 0) == nil && time.Now().Before(deadline) {
				time.Sleep(time.Millisecond)
			}
			if !errors.Is(syscall.Kill(pid, 0), syscall.ESRCH) {
				t.Fatal("helper process is still running or unreaped")
			}
		})
	}
}

func TestHelperInheritedStderr(t *testing.T) {
	dir := isolatedCredentials(t)
	t.Setenv("HELPER_PID_FILE", filepath.Join(dir, "children"))
	credentialFile(t, filepath.Join(os.Getenv("DOCKER_CONFIG"), "config.json"), `{"credsStore":"wrapper"}`)
	credentialHelper(t, dir, "wrapper", `/bin/sleep 1 >/dev/null &
printf '%s\n' "$!" >> "$HELPER_PID_FILE"
printf '%s' '{"Username":"tester","Secret":"`+secret+`"}'`)
	t.Cleanup(func() {
		data, _ := os.ReadFile(os.Getenv("HELPER_PID_FILE"))
		for _, word := range strings.Fields(string(data)) {
			pid, _ := strconv.Atoi(word)
			if pid > 0 {
				_ = syscall.Kill(pid, syscall.SIGKILL)
			}
		}
	})
	repo, _ := name.NewRepository("registry.example/app")
	upstream, err := authn.Resolve(t.Context(), authn.DefaultKeychain, repo)
	if err != nil {
		t.Fatal("upstream helper resolution failed")
	}
	ours, err := authn.Resolve(t.Context(), keychain{}, repo)
	if err != nil {
		t.Fatalf("replacement rejected upstream's successful helper: %v", err)
	}
	want, _ := upstream.Authorization()
	got, _ := ours.Authorization()
	if !reflect.DeepEqual(got, want) {
		t.Fatal("inherited stderr changed credential resolution")
	}
}

func TestHelperTimeoutKillsDelegate(t *testing.T) {
	dir := isolatedCredentials(t)
	pidFile := filepath.Join(dir, "child.pid")
	t.Setenv("HELPER_PID_FILE", pidFile)
	credentialFile(t, filepath.Join(os.Getenv("DOCKER_CONFIG"), "config.json"), `{"credsStore":"wrapper"}`)
	credentialHelper(t, dir, "wrapper", `/bin/sleep 30 &
printf '%s %s' "$$" "$!" > "$HELPER_PID_FILE"
wait`)
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		_, _ = io.WriteString(w, `{}`)
	}))
	defer server.Close()
	done := make(chan error, 1)
	go func() {
		_, err := New(Options{Timeout: 300 * time.Millisecond}).ListTags(t.Context(), strings.TrimPrefix(server.URL, "http://")+"/app")
		done <- err
	}()
	deadline := time.Now().Add(3 * time.Second)
	var wrapper, pid int
	for pid == 0 && time.Now().Before(deadline) {
		data, _ := os.ReadFile(pidFile)
		_, _ = fmt.Sscanf(string(data), "%d %d", &wrapper, &pid)
		time.Sleep(time.Millisecond)
	}
	if wrapper <= 0 || pid <= 0 {
		t.Fatal("helper did not record its process IDs")
	}
	t.Cleanup(func() {
		_ = syscall.Kill(wrapper, syscall.SIGKILL)
		_ = syscall.Kill(pid, syscall.SIGKILL)
	})
	select {
	case err := <-done:
		if !errors.Is(err, ErrTimeout) {
			t.Fatalf("helper error=%v", err)
		}
	case <-time.After(2 * time.Second):
		t.Fatal("helper wrapper did not stop promptly")
	}
	for syscall.Kill(pid, 0) == nil && time.Now().Before(deadline) {
		time.Sleep(time.Millisecond)
	}
	if !errors.Is(syscall.Kill(pid, 0), syscall.ESRCH) {
		t.Fatal("helper subprocess survived the request timeout")
	}
}

func TestHelperExitsWhileChildHoldsOutput(t *testing.T) {
	dir := isolatedCredentials(t)
	pidFile := filepath.Join(dir, "child.pid")
	t.Setenv("HELPER_PID_FILE", pidFile)
	credentialFile(t, filepath.Join(os.Getenv("DOCKER_CONFIG"), "config.json"), `{"credsStore":"wrapper"}`)
	// The child inherits stdout and stderr and outlives the helper, which answers at once.
	credentialHelper(t, dir, "wrapper", `/bin/sleep 30 &
printf '%s' "$!" > "$HELPER_PID_FILE"
printf '%s' '{"Username":"tester","Secret":"`+secret+`"}'`)
	t.Cleanup(func() {
		data, _ := os.ReadFile(pidFile)
		if pid, _ := strconv.Atoi(string(data)); pid > 0 {
			_ = syscall.Kill(pid, syscall.SIGKILL)
		}
	})
	repo, _ := name.NewRepository("registry.example/app")
	start := time.Now()
	auth, err := authn.Resolve(t.Context(), keychain{}, repo)
	if err != nil || time.Since(start) > 5*time.Second {
		t.Fatalf("elapsed=%s failed=%t", time.Since(start), err != nil)
	}
	if config, _ := auth.Authorization(); config.Username != "tester" || config.Password != secret {
		t.Fatal("helper credentials were not returned")
	}
	data, _ := os.ReadFile(pidFile)
	pid, _ := strconv.Atoi(string(data))
	deadline := time.Now().Add(2 * time.Second)
	for pid > 0 && syscall.Kill(pid, 0) == nil && time.Now().Before(deadline) {
		time.Sleep(time.Millisecond)
	}
	if pid <= 0 || !errors.Is(syscall.Kill(pid, 0), syscall.ESRCH) {
		t.Fatal("helper subprocess was left running")
	}
}

func TestHelperOutputLimit(t *testing.T) {
	dir := isolatedCredentials(t)
	credentialFile(t, filepath.Join(os.Getenv("DOCKER_CONFIG"), "config.json"), `{"credsStore":"flood"}`)
	credentialHelper(t, dir, "flood", `/usr/bin/yes x | /usr/bin/head -c 4194304`)
	var stderr helperTail
	cmd := exec.CommandContext(t.Context(), filepath.Join(dir, "docker-credential-flood"), "get")
	isolateHelper(cmd)
	data, err := (&helperProgram{cmd: cmd, stderr: &stderr}).Output()
	// The size is written out so that changing the constant fails here.
	if err != nil || len(data) != 1048576 {
		t.Fatalf("kept=%d failed=%t", len(data), err != nil)
	}
}
