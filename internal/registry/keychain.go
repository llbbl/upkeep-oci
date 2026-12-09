package registry

import (
	"bytes"
	"context"
	"encoding/base64"
	"encoding/json"
	"errors"
	"io"
	"os"
	"os/exec"
	"path/filepath"
	"strings"

	"github.com/docker/cli/cli/config"
	"github.com/docker/cli/cli/config/configfile"
	"github.com/docker/cli/cli/config/credentials"
	"github.com/docker/cli/cli/config/types"
	"github.com/docker/docker-credential-helpers/client"
	helpercredentials "github.com/docker/docker-credential-helpers/credentials"
	"github.com/google/go-containerregistry/pkg/authn"
	"github.com/google/go-containerregistry/pkg/name"
	"github.com/llbbl/upkeep-oci/internal/output"
)

type keychain struct{}

func (k keychain) Resolve(target authn.Resource) (authn.Authenticator, error) {
	return k.ResolveContext(context.Background(), target)
}

func (keychain) ResolveContext(ctx context.Context, target authn.Resource) (authn.Authenticator, error) {
	cf, err := loadAuthConfig()
	if err != nil {
		return nil, safeError(err)
	}
	if cf == nil {
		return authn.Anonymous, nil
	}
	for _, key := range []string{target.String(), target.RegistryStr()} {
		if key == name.DefaultRegistry || key == "docker.io" {
			key = authn.DefaultAuthKey
		}
		cfg, err := registryAuth(ctx, cf, key)
		if err != nil {
			return nil, err
		}
		cfg.ServerAddress = ""
		if cfg != (types.AuthConfig{}) {
			return authn.FromConfig(authn.AuthConfig{
				Username: cfg.Username, Password: cfg.Password, Auth: cfg.Auth,
				IdentityToken: cfg.IdentityToken, RegistryToken: cfg.RegistryToken,
			}), nil
		}
	}
	return authn.Anonymous, nil
}

// Keep the search order aligned with authn.DefaultKeychain, including Docker's
// cached default config directory and the Podman runtime/config fallbacks.
func loadAuthConfig() (*configfile.ConfigFile, error) {
	home, _ := os.UserHomeDir()
	foundDocker := home != "" && authFileExists(filepath.Join(home, ".docker/config.json"))
	if !foundDocker && os.Getenv("DOCKER_CONFIG") != "" {
		foundDocker = authFileExists(filepath.Join(os.Getenv("DOCKER_CONFIG"), "config.json"))
	}
	if foundDocker {
		return config.Load(os.Getenv("DOCKER_CONFIG"))
	}
	configDir := os.Getenv("XDG_CONFIG_HOME")
	if configDir == "" && home != "" {
		configDir = filepath.Join(home, ".config")
	}
	podman := filepath.Join(os.Getenv("XDG_RUNTIME_DIR"), "containers/auth.json")
	if (os.Getenv("XDG_RUNTIME_DIR") == "" || !authFileExists(podman)) && configDir != "" {
		podman = filepath.Join(configDir, "containers/auth.json")
	}
	for _, path := range []string{filepath.Clean(os.Getenv("REGISTRY_AUTH_FILE")), filepath.Clean(podman)} {
		if !authFileExists(path) {
			continue
		}
		f, err := os.Open(path)
		if err != nil {
			return nil, err
		}
		cf, err := config.LoadFromReader(f)
		_ = f.Close()
		return cf, err
	}
	return nil, nil
}

func authFileExists(path string) bool {
	info, err := os.Stat(path)
	return err == nil && !info.IsDir()
}

func registryAuth(ctx context.Context, cf *configfile.ConfigFile, key string) (types.AuthConfig, error) {
	if env, ok := environmentAuth(key); ok {
		return env, nil
	}
	auth, _ := credentials.NewFileStore(cf).Get(key)
	helper := cf.CredentialsStore
	if configured, ok := cf.CredentialHelpers[key]; key != "" && ok {
		helper = configured
	}
	if helper == "" {
		return auth, nil
	}
	var stderr helperTail
	creds, err := client.Get(func(args ...string) client.Program {
		cmd := exec.CommandContext(ctx, "docker-credential-"+helper, args...)
		isolateHelper(cmd)
		return &helperProgram{cmd: cmd, stderr: &stderr}
	}, key)
	if ctx.Err() != nil {
		return types.AuthConfig{}, safeError(ctx.Err())
	}
	if err != nil && !helpercredentials.IsErrCredentialsNotFound(err) {
		// client.Get errors include stdout, which can hold a password even on failure.
		return types.AuthConfig{}, &Error{Kind: ErrCredentialHelper, Detail: output.Printable("docker-credential-" + helper + ": " + string(stderr.data))}
	}
	// Native stores retain file metadata but replace these fields even when the
	// helper reports no credentials; falling back to a file password would differ.
	auth.Username, auth.Password, auth.IdentityToken, auth.ServerAddress = "", "", "", ""
	if err == nil {
		auth.ServerAddress = key
		if creds.Username == "<token>" {
			auth.IdentityToken = creds.Secret
		} else {
			auth.Username, auth.Password = creds.Username, creds.Secret
		}
	}
	return auth, nil
}

// Docker's environment store accepts only auths containing base64 auth strings,
// ignores the entire environment config if invalid, and matches keys exactly.
func environmentAuth(key string) (types.AuthConfig, bool) {
	var env struct {
		Auths map[string]struct {
			Auth string `json:"auth"`
		} `json:"auths"`
	}
	decoder := json.NewDecoder(strings.NewReader(os.Getenv(configfile.DockerEnvConfigKey)))
	decoder.DisallowUnknownFields()
	if err := decoder.Decode(&env); (err != nil && !errors.Is(err, io.EOF)) || decoder.More() {
		return types.AuthConfig{}, false
	}
	parsed := make(map[string]types.AuthConfig, len(env.Auths))
	for address, entry := range env.Auths {
		decoded, err := base64.StdEncoding.DecodeString(entry.Auth)
		user, password, ok := strings.Cut(string(decoded), ":")
		if err != nil || !ok || user == "" {
			return types.AuthConfig{}, false
		}
		parsed[address] = types.AuthConfig{Username: user, Password: strings.Trim(password, "\x00"), ServerAddress: address}
	}
	auth, ok := parsed[key]
	return auth, ok
}

type helperProgram struct {
	cmd    *exec.Cmd
	stderr *helperTail
}

func (p *helperProgram) Input(in io.Reader) { p.cmd.Stdin = in }

func (p *helperProgram) Output() ([]byte, error) {
	outReader, outWriter, err := os.Pipe()
	if err != nil {
		return nil, err
	}
	defer func() { _ = outReader.Close() }()
	errReader, errWriter, err := os.Pipe()
	if err != nil {
		_ = outWriter.Close()
		return nil, err
	}
	defer func() { _ = errReader.Close() }()
	// Both streams are our own pipes: with a buffer, Wait would block until every descendant that
	// inherited stdout had exited, past the request timeout.
	p.cmd.Stdout, p.cmd.Stderr = outWriter, errWriter
	err = p.cmd.Start()
	_ = outWriter.Close()
	_ = errWriter.Close()
	if err != nil {
		return nil, err
	}
	var stdout bytes.Buffer
	copied := make(chan struct{}, 2)
	go func() {
		_, _ = io.Copy(&stdout, io.LimitReader(outReader, helperStdoutLimit))
		_, _ = io.Copy(io.Discard, outReader)
		copied <- struct{}{}
	}()
	go func() {
		_, _ = io.Copy(p.stderr, errReader)
		copied <- struct{}{}
	}()
	err = p.cmd.Wait()
	// Descendants can keep the pipes open after the helper exits, so they are stopped before the
	// output is collected.
	killHelperGroup(p.cmd)
	<-copied
	<-copied
	return stdout.Bytes(), err
}

const (
	helperStderrLimit = 2 << 10
	helperStdoutLimit = 1 << 20
)

type helperTail struct{ data []byte }

func (b *helperTail) Write(p []byte) (int, error) {
	n := len(p)
	if len(p) >= helperStderrLimit {
		b.data = append(b.data[:0], p[len(p)-helperStderrLimit:]...)
	} else {
		if overflow := len(b.data) + len(p) - helperStderrLimit; overflow > 0 {
			b.data = append(b.data[:0], b.data[overflow:]...)
		}
		b.data = append(b.data, p...)
	}
	return n, nil
}
