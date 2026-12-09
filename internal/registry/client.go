package registry

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"io"
	"mime"
	"net"
	"net/http"
	"net/url"
	"strings"
	"sync"
	"time"

	"github.com/google/go-containerregistry/pkg/authn"
	"github.com/google/go-containerregistry/pkg/name"
	"github.com/google/go-containerregistry/pkg/v1/remote/transport"
)

type Options struct {
	Keychain    authn.Keychain
	Transport   http.RoundTripper
	Concurrency int
	Timeout     time.Duration
	MaxPages    int
	Insecure    bool
}

type Client struct {
	options        Options
	slots          chan struct{}
	mu             sync.Mutex
	cache          map[string]*entry
	listingLimit   int
	cacheLimit     int
	cachedTagBytes int
}

type entry struct {
	done    chan struct{}
	cancel  context.CancelFunc
	waiters int
	value   []string
	err     error
}

// Nonpositive limits select defaults: four requests, fifteen seconds, and one hundred pages.
func New(options Options) *Client {
	if options.Keychain == nil {
		options.Keychain = keychain{}
	}
	if options.Transport == nil {
		// Avoid proxy environment variables sending credentials through another host.
		options.Transport = &http.Transport{ForceAttemptHTTP2: true, MaxIdleConns: 100, IdleConnTimeout: 90 * time.Second}
	}
	if options.Concurrency <= 0 {
		options.Concurrency = 4
	}
	if options.Timeout <= 0 {
		options.Timeout = 15 * time.Second
	}
	if options.MaxPages <= 0 {
		options.MaxPages = 100
	}
	return &Client{options: options, slots: make(chan struct{}, options.Concurrency), cache: make(map[string]*entry), listingLimit: maxListingSize, cacheLimit: maxCacheSize}
}

// A client holds the keychain, which may carry credentials by value, so it never formats its fields.
func (c *Client) Format(state fmt.State, _ rune) { _, _ = io.WriteString(state, "registry.Client") }

// The name grammar allows "." and ".." as the host and as path components, and a proxy that normalizes paths would
// route such a request to a different repository than the one named.
func plainPath(repository string) bool {
	for part := range strings.SplitSeq(repository, "/") {
		if part == "." || part == ".." {
			return false
		}
	}
	return true
}

func (c *Client) ListTags(ctx context.Context, repository string) ([]string, error) {
	repo, err := name.NewRepository(repository)
	if err != nil || strings.Contains(repository, "://") || !plainPath(repo.Name()) {
		return nil, ErrInvalid
	}
	return c.cached(ctx, "tags:"+repo.Name(), func(ctx context.Context) ([]string, error) {
		return c.list(ctx, repo)
	})
}

func (c *Client) Digest(ctx context.Context, reference string) (string, error) {
	ref, err := name.ParseReference(reference)
	if err != nil || strings.Contains(reference, "://") || !plainPath(ref.Context().Name()) {
		return "", ErrInvalid
	}
	values, err := c.cached(ctx, "digest:"+ref.Name(), func(ctx context.Context) ([]string, error) {
		digest, err := c.digest(ctx, ref)
		return []string{digest}, err
	})
	if err != nil {
		return "", err
	}
	return values[0], nil
}

func (c *Client) cached(ctx context.Context, key string, run func(context.Context) ([]string, error)) ([]string, error) {
	if err := ctx.Err(); err != nil {
		return nil, safeError(err)
	}
	c.mu.Lock()
	e, ok := c.cache[key]
	if !ok {
		work, cancel := context.WithCancel(context.WithoutCancel(ctx))
		e = &entry{done: make(chan struct{}), cancel: cancel}
		c.cache[key] = e
		go func() {
			value, err := run(work)
			c.mu.Lock()
			e.value, e.err = value, safeError(err)
			if c.cache[key] == e && err == nil && strings.HasPrefix(key, "tags:") {
				size := 0
				for _, tag := range value {
					size += len(tag)
				}
				if size > c.cacheLimit-c.cachedTagBytes {
					delete(c.cache, key)
				} else {
					c.cachedTagBytes += size
				}
			}
			close(e.done)
			c.mu.Unlock()
			cancel()
		}()
	}
	e.waiters++
	c.mu.Unlock()
	select {
	case <-ctx.Done():
		c.mu.Lock()
		e.waiters--
		if e.waiters == 0 {
			select {
			case <-e.done:
			default:
				e.cancel()
				delete(c.cache, key)
			}
		}
		c.mu.Unlock()
		return nil, safeError(ctx.Err())
	case <-e.done:
		return append([]string{}, e.value...), e.err
	}
}

func (c *Client) session(ctx context.Context, repo name.Repository) (*http.Client, *url.URL, error) {
	host := repo.RegistryStr()
	if host == name.DefaultRegistry {
		host = "registry-1.docker.io"
	}
	scheme := "https"
	u := &url.URL{Scheme: scheme, Host: host}
	if c.options.Insecure || loopback(u.Hostname()) {
		u.Scheme = "http"
	}
	base := &guard{client: c, registry: *u}
	var nameOptions []name.Option
	if c.options.Insecure || loopback(u.Hostname()) {
		nameOptions = append(nameOptions, name.Insecure)
	}
	reg, err := name.NewRegistry(host, nameOptions...)
	if err != nil {
		return nil, nil, ErrInvalid
	}
	// Ping's HTTP fallback is restricted by guard even for private-address registries.
	probe := &discovery{inner: base}
	challenge, err := transport.Ping(ctx, reg, probe)
	if err != nil {
		return nil, nil, probe.result(err)
	}
	// Ping may still be cancelling its losing HTTPS probe; keep its guard immutable.
	base = &guard{client: c, registry: *u}
	if challenge.Insecure {
		u.Scheme = "http"
	} else {
		u.Scheme = "https"
	}
	authCtx, cancelAuth := context.WithTimeout(ctx, c.options.Timeout)
	defer cancelAuth()
	auth, err := authn.Resolve(authCtx, c.options.Keychain, repo)
	if err != nil {
		return nil, nil, safeError(err)
	}
	var token *transport.Token
	if strings.EqualFold(challenge.Scheme, "bearer") {
		config, err := authn.Authorization(ctx, auth)
		if err != nil {
			return nil, nil, safeError(err)
		}
		if config.RegistryToken != "" {
			token = &transport.Token{Token: config.RegistryToken}
		} else {
			realm, err := url.Parse(challenge.Parameters["realm"])
			if err != nil || realm.Host == "" || realm.User != nil || realm.Fragment != "" || !base.secure(realm) {
				return nil, nil, ErrInvalid
			}
			base.realm = realm
			token, err = transport.Exchange(ctx, reg, auth, base, []string{repo.Scope(transport.PullScope)}, challenge)
			if err != nil {
				return nil, nil, safeError(err)
			}
			if token.AccessToken != "" {
				token.Token = token.AccessToken
			}
		}
	}
	rt, err := transport.FromToken(reg, auth, base, challenge, token)
	if err != nil {
		return nil, nil, safeError(err)
	}
	return &http.Client{Transport: rt}, u, nil
}

func (c *Client) list(ctx context.Context, repo name.Repository) ([]string, error) {
	client, u, err := c.session(ctx, repo)
	if err != nil {
		return nil, err
	}
	u.Path = "/v2/" + repo.RepositoryStr() + "/tags/list"
	u.RawQuery = "n=1000"
	path := u.Path
	tags := []string{}
	total := 0
	for page := 0; page < c.options.MaxPages; page++ {
		resp, err := request(ctx, client, http.MethodGet, u)
		if err != nil {
			return nil, err
		}
		if resp.StatusCode != http.StatusOK {
			_ = resp.Body.Close()
			return nil, statusError(resp.StatusCode, resp.Header.Get("Retry-After"))
		}
		body, readErr := readDocument(io.LimitReader(resp.Body, int64(c.listingLimit-total)+1))
		_ = resp.Body.Close()
		if readErr != nil {
			return nil, readErr
		}
		total += len(body)
		if total > c.listingLimit {
			return nil, ErrPageLimit
		}
		var result struct {
			Tags json.RawMessage `json:"tags"`
		}
		var pageTags []string
		if json.Unmarshal(body, &result) != nil || result.Tags == nil || json.Unmarshal(result.Tags, &pageTags) != nil {
			return nil, ErrInvalid
		}
		tags = append(tags, pageTags...)
		next, err := nextPage(u, resp.Header.Values("Link"))
		if err != nil {
			return nil, err
		}
		if next == nil {
			return tags, nil
		}
		if next.Scheme != u.Scheme || next.Host != u.Host || next.User != nil || next.Path != path || next.Fragment != "" {
			return nil, ErrInvalid
		}
		u = next
	}
	return nil, ErrPageLimit
}

func nextPage(current *url.URL, links []string) (*url.URL, error) {
	for _, line := range links {
		for _, link := range splitLinks(line) {
			parts := splitHeader(link, ';')
			for _, attr := range parts[1:] {
				key, value, ok := strings.Cut(strings.TrimSpace(attr), "=")
				if !ok || !strings.EqualFold(strings.TrimSpace(key), "rel") {
					continue
				}
				next := false
				for _, relation := range strings.Fields(strings.Trim(strings.TrimSpace(value), "\"")) {
					if strings.EqualFold(relation, "next") {
						next = true
					}
				}
				if !next {
					continue
				}
				target := strings.TrimSpace(parts[0])
				if !strings.HasPrefix(target, "<") || !strings.HasSuffix(target, ">") {
					return nil, ErrInvalid
				}
				u, err := url.Parse(target[1 : len(target)-1])
				if err != nil {
					return nil, ErrInvalid
				}
				return current.ResolveReference(u), nil
			}
		}
	}
	return nil, nil
}

func splitLinks(line string) []string {
	return splitHeader(line, ',')
}

func splitHeader(line string, delimiter rune) []string {
	var links []string
	start, quoted, angle, escaped := 0, false, false, false
	for i, ch := range line {
		if escaped {
			escaped = false
			continue
		}
		if quoted && ch == '\\' {
			escaped = true
			continue
		}
		switch ch {
		case '"':
			quoted = !quoted
		case '<':
			if !quoted {
				angle = true
			}
		case '>':
			if !quoted {
				angle = false
			}
		case delimiter:
			if !quoted && !angle {
				links = append(links, line[start:i])
				start = i + 1
			}
		}
	}
	return append(links, line[start:])
}

func (c *Client) digest(ctx context.Context, ref name.Reference) (string, error) {
	client, u, err := c.session(ctx, ref.Context())
	if err != nil {
		return "", err
	}
	u.Path = "/v2/" + ref.Context().RepositoryStr() + "/manifests/" + ref.Identifier()
	resp, err := request(ctx, client, http.MethodHead, u)
	if err != nil {
		return "", err
	}
	if resp.StatusCode == http.StatusMethodNotAllowed || resp.StatusCode == http.StatusNotImplemented {
		_ = resp.Body.Close()
		resp, err = request(ctx, client, http.MethodGet, u)
		if err != nil {
			return "", err
		}
	}
	defer func() { _ = resp.Body.Close() }()
	if resp.StatusCode != http.StatusOK {
		return "", statusError(resp.StatusCode, resp.Header.Get("Retry-After"))
	}
	var body []byte
	if resp.Request.Method == http.MethodGet {
		body, err = readDocument(resp.Body)
		if err != nil {
			return "", err
		}
		if !validManifest(body, resp.Header.Get("Content-Type")) {
			return "", ErrInvalid
		}
	}
	digest := resp.Header.Get("Docker-Content-Digest")
	if digest == "" && body == nil {
		return "", ErrInvalid
	}
	if digest != "" {
		if _, err := name.NewDigest(ref.Context().Name() + "@" + digest); err != nil {
			return "", ErrInvalid
		}
	}
	if body != nil {
		hash := sha256.Sum256(body)
		computed := "sha256:" + hex.EncodeToString(hash[:])
		// This client computes only SHA-256, so it trusts a header that names another algorithm.
		if strings.HasPrefix(digest, "sha256:") && digest != computed {
			return "", ErrInvalid
		}
		if digest == "" {
			digest = computed
		}
	}
	// A reference that already names a digest can only resolve to that digest.
	if pinned, ok := ref.(name.Digest); ok && digest != pinned.DigestStr() {
		return "", ErrInvalid
	}
	return digest, nil
}

func validManifest(body []byte, contentType string) bool {
	var doc struct {
		SchemaVersion int             `json:"schemaVersion"`
		MediaType     string          `json:"mediaType"`
		Config        json.RawMessage `json:"config"`
		Layers        json.RawMessage `json:"layers"`
		Manifests     json.RawMessage `json:"manifests"`
	}
	if json.Unmarshal(body, &doc) != nil || doc.SchemaVersion != 2 {
		return false
	}
	headerType, _, err := mime.ParseMediaType(contentType)
	if contentType != "" && err != nil {
		return false
	}
	if headerType == "application/json" {
		headerType = ""
	}
	if doc.MediaType == "" {
		doc.MediaType = headerType
	}
	if headerType != "" && headerType != doc.MediaType {
		return false
	}
	switch doc.MediaType {
	case "application/vnd.oci.image.manifest.v1+json", "application/vnd.docker.distribution.manifest.v2+json":
		if !validDescriptor(doc.Config) {
			return false
		}
		return validDescriptors(doc.Layers)
	case "application/vnd.oci.image.index.v1+json", "application/vnd.docker.distribution.manifest.list.v2+json":
		return validDescriptors(doc.Manifests)
	}
	return false
}

func validDescriptors(raw json.RawMessage) bool {
	var descriptors []json.RawMessage
	if len(raw) == 0 || raw[0] != '[' || json.Unmarshal(raw, &descriptors) != nil {
		return false
	}
	for _, descriptor := range descriptors {
		if !validDescriptor(descriptor) {
			return false
		}
	}
	return true
}

func validDescriptor(raw json.RawMessage) bool {
	var descriptor struct {
		MediaType string `json:"mediaType"`
		Digest    string `json:"digest"`
		Size      *int64 `json:"size"`
	}
	if json.Unmarshal(raw, &descriptor) != nil || descriptor.MediaType == "" || descriptor.Size == nil || *descriptor.Size < 0 {
		return false
	}
	_, err := name.NewDigest("manifest@" + descriptor.Digest)
	return err == nil
}

const (
	maxDocumentSize = 8 << 20
	maxListingSize  = 32 << 20
	maxCacheSize    = 64 << 20
)

func readDocument(body io.Reader) ([]byte, error) {
	data, err := io.ReadAll(io.LimitReader(body, maxDocumentSize+1))
	if err != nil {
		return nil, safeError(err)
	}
	if len(data) > maxDocumentSize {
		return nil, ErrInvalid
	}
	return data, nil
}

func request(ctx context.Context, client *http.Client, method string, u *url.URL) (*http.Response, error) {
	req, err := http.NewRequestWithContext(ctx, method, u.String(), nil)
	if err != nil {
		return nil, ErrInvalid
	}
	req.Header.Set("Accept", "application/vnd.oci.image.index.v1+json, application/vnd.oci.image.manifest.v1+json, application/vnd.docker.distribution.manifest.list.v2+json, application/vnd.docker.distribution.manifest.v2+json")
	resp, err := client.Do(req)
	return resp, safeError(err)
}

func loopback(host string) bool {
	return host == "localhost" || (net.ParseIP(host) != nil && net.ParseIP(host).IsLoopback())
}
