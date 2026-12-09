package imageref

import (
	"errors"
	"net/netip"
	"regexp"
	"strings"
	"unicode"
)

type Reference struct {
	Registry   string
	Repository string
	Tag        string
	Digest     string
}

var (
	repositoryPart    = regexp.MustCompile(`^[a-z0-9]+(?:(?:[._]|__|-+)[a-z0-9]+)*$`)
	tagPattern        = regexp.MustCompile(`^[a-zA-Z0-9_][a-zA-Z0-9_.-]{0,127}$`)
	registryPattern   = regexp.MustCompile(`^[a-zA-Z0-9](?:[a-zA-Z0-9-]*[a-zA-Z0-9])?(?:\.[a-zA-Z0-9](?:[a-zA-Z0-9-]*[a-zA-Z0-9])?)*(?::[0-9]+)?$`)
	ipRegistryPattern = regexp.MustCompile(`^\[([0-9a-fA-F:]+)\](?::[0-9]+)?$`)
	digestAlgorithm   = regexp.MustCompile(`^[A-Za-z][A-Za-z0-9]*(?:[+._-][A-Za-z][A-Za-z0-9]*)*$`)
	hexPattern        = regexp.MustCompile(`^[0-9a-f]+$`)
)

func Parse(s string) (Reference, error) {
	var ref Reference
	if s == "" {
		return ref, errors.New("image reference is empty")
	}
	if strings.ContainsFunc(s, unicode.IsSpace) {
		return ref, errors.New("image reference contains whitespace")
	}
	// Docker reserves a bare 64-character lower-case hexadecimal string for image IDs and refuses it as a name.
	if len(s) == 64 && hexPattern.MatchString(s) {
		return ref, errors.New("image reference is a 64-character hexadecimal identifier, not a name")
	}
	name, digest, hasDigest := strings.Cut(s, "@")
	if hasDigest {
		if !validDigest(digest) {
			return ref, errors.New("malformed digest: expected algorithm and hexadecimal value of the correct length")
		}
		ref.Digest = digest
	}
	if colon := strings.LastIndexByte(name, ':'); colon > strings.LastIndexByte(name, '/') {
		ref.Tag = name[colon+1:]
		if !tagPattern.MatchString(ref.Tag) {
			return Reference{}, errors.New("invalid image tag")
		}
		name = name[:colon]
	}
	ref.Registry = "docker.io"
	first, rest, hasSlash := strings.Cut(name, "/")
	if hasSlash && (strings.ContainsAny(first, ".:") || first == "localhost") {
		if !validRegistry(first) {
			return Reference{}, errors.New("invalid image registry")
		}
		ref.Registry = strings.ToLower(first)
		name = rest
	}
	if ref.Registry == "index.docker.io" {
		ref.Registry = "docker.io"
	}
	if name == "" {
		return Reference{}, errors.New("image repository is empty")
	}
	if strings.ContainsFunc(name, unicode.IsUpper) {
		return Reference{}, errors.New("image repository contains upper-case characters")
	}
	for _, part := range strings.Split(name, "/") {
		if !repositoryPart.MatchString(part) {
			return Reference{}, errors.New("invalid image repository component")
		}
	}
	if ref.Registry == "docker.io" && !strings.ContainsRune(name, '/') {
		name = "library/" + name
	}
	ref.Repository = name
	return ref, nil
}

func validRegistry(s string) bool {
	if strings.HasPrefix(s, "[") {
		match := ipRegistryPattern.FindStringSubmatch(s)
		if match == nil {
			return false
		}
		address, err := netip.ParseAddr(match[1])
		return err == nil && address.Is6()
	}
	return registryPattern.MatchString(s)
}

func validDigest(s string) bool {
	algorithm, value, ok := strings.Cut(s, ":")
	if !ok || !digestAlgorithm.MatchString(algorithm) || !hexPattern.MatchString(value) {
		return false
	}
	switch algorithm {
	case "sha256":
		return len(value) == 64
	case "sha384":
		return len(value) == 96
	case "sha512":
		return len(value) == 128
	default:
		return len(value) >= 32 && len(value)%2 == 0
	}
}

func (r Reference) String() string {
	return r.Registry + "/" + r.Repository + r.suffix()
}

func (r Reference) Familiar() string {
	if r.Registry == "docker.io" {
		short := strings.TrimPrefix(r.Repository, "library/") + r.suffix()
		if parsed, err := Parse(short); err == nil && parsed == r {
			return short
		}
	}
	return r.String()
}

func (r Reference) suffix() string {
	s := ""
	if r.Tag != "" {
		s += ":" + r.Tag
	}
	if r.Digest != "" {
		s += "@" + r.Digest
	}
	return s
}
