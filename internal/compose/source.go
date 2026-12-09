package compose

import (
	"bytes"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"slices"
	"strings"

	"github.com/compose-spec/compose-go/v2/interpolation"
	"github.com/compose-spec/compose-go/v2/loader"
	"github.com/compose-spec/compose-go/v2/schema"
	"github.com/compose-spec/compose-go/v2/template"
	"github.com/compose-spec/compose-go/v2/types"
	"go.yaml.in/yaml/v4"
)

// Image tokens retain source provenance across merges. Snapshot paths retain their
// original directories through the resource loader, while include env files are isolated.
func (s *sourceSet) prepare(path, base string) (string, error) {
	key := sourceKey{path, base}
	if prepared, ok := s.files[key]; ok {
		return prepared, nil
	}
	content, err := s.readFile(path)
	if err != nil {
		return "", err
	}
	return s.prepareContent(path, base, content)
}

func (s *sourceSet) prepareContent(path, base string, content []byte) (string, error) {
	key := sourceKey{path, base}
	if prepared, ok := s.files[key]; ok {
		return prepared, nil
	}
	prepared := filepath.Join(s.dir, fmt.Sprintf("%d.yaml", len(s.files)))
	s.files[key], s.origins[prepared] = prepared, path
	var encoded bytes.Buffer
	encoder := yaml.NewEncoder(&encoded)
	decoder := yaml.NewDecoder(bytes.NewReader(content))
	for count := 0; ; count++ {
		var doc yaml.Node
		err := decoder.Decode(&doc)
		if errors.Is(err, io.EOF) && count > 0 {
			break
		}
		if err != nil && !errors.Is(err, io.EOF) {
			return "", fmt.Errorf("%s: %w", path, err)
		}
		model, err := s.prepareDocument(path, base, &doc)
		if err != nil {
			return "", fmt.Errorf("%s: %w", path, err)
		}
		var node yaml.Node
		if err := node.Encode(model); err != nil {
			return "", err
		}
		restoreTags(&doc, &node)
		if err := encoder.Encode(&node); err != nil {
			return "", err
		}
	}
	if err := encoder.Close(); err != nil {
		return "", err
	}
	if err := os.WriteFile(prepared, encoded.Bytes(), 0600); err != nil {
		return "", err
	}
	return prepared, nil
}

func (s *sourceSet) prepareDocument(path, base string, doc *yaml.Node) (map[string]any, error) {
	model := map[string]any{}
	if len(doc.Content) != 0 {
		if err := doc.Decode(&model); err != nil {
			return nil, err
		}
	}
	if model == nil {
		model = map[string]any{}
	}
	resets := detachResets(doc, model, nil)
	services, _ := model["services"].(map[string]any)
	for name, value := range services {
		service, ok := value.(map[string]any)
		if !ok {
			continue
		}
		if raw, ok := service["image"].(string); ok && raw != "" {
			imageKey := keyNode(valueNode(valueNode(doc, "services"), name), "image")
			if imageKey == nil {
				return nil, fmt.Errorf("service %s image has no source location", name)
			}
			resolved, missing, err := interpolate(raw, s.variables)
			if err != nil {
				return nil, fmt.Errorf("service %s image: %w", name, err)
			}
			token := fmt.Sprintf("upkeep-source-%d", len(s.references))
			s.references[token] = &Reference{Raw: raw, Value: resolved, Resolved: len(missing) == 0 && resolved != "", UnresolvedVariables: missing, Location: location(path, imageKey)}
			service["image"] = token
		}
	}
	model, missing, err := s.interpolateModel(model)
	if err != nil {
		return nil, err
	}
	if _, ok := model["version"]; ok {
		s.warnings = append(s.warnings, Warning{Message: "obsolete Compose version is ignored", Location: location(path, keyNode(doc, "version"))})
		delete(model, "version")
	}
	defineDefaultNetwork(model)
	if err := s.modernizeExternal(path, doc, model); err != nil {
		return nil, err
	}
	services, _ = model["services"].(map[string]any)
	for _, value := range services {
		service, _ := value.(map[string]any)
		if build, ok := service["build"].(string); ok {
			if err := requireResolved(build, missing); err != nil {
				return nil, err
			}
		}
		if build, ok := service["build"].(map[string]any); ok {
			for _, field := range []string{"context", "dockerfile"} {
				if text, ok := build[field].(string); ok {
					if err := requireResolved(text, missing); err != nil {
						return nil, err
					}
				}
			}
		}
		if extends, ok := service["extends"].(map[string]any); ok {
			if ref, ok := extends["file"].(string); ok {
				if err := requireResolved(ref, missing); err != nil {
					return nil, err
				}
				if isRemote(ref) {
					return nil, fmt.Errorf("remote extends is unavailable offline: %s", ref)
				}
				target := localPath(base, ref)
				prepared, err := s.prepare(target, filepath.Dir(target))
				if err != nil {
					return nil, err
				}
				extends["file"] = prepared
			}
		}
	}
	if err := s.prepareIncludes(path, base, doc, model, missing); err != nil {
		return nil, err
	}
	attachResets(model, resets)
	model["name"] = "upkeep"
	return model, nil
}

func (s *sourceSet) prepareIncludes(path, base string, doc *yaml.Node, model map[string]any, missing map[string][]string) error {
	includes, ok := model["include"].([]any)
	if !ok {
		return nil
	}
	kept := []any{}
	includeNode := valueNode(doc, "include")
	for i, item := range includes {
		entry, ok := item.(map[string]any)
		if !ok {
			entry = map[string]any{"path": item}
		}
		paths := entry["path"]
		if short, ok := paths.(string); ok {
			paths = []any{short}
		}
		list, _ := paths.([]any)
		groupBase := ""
		if projectDir, ok := entry["project_directory"].(string); ok && projectDir != "" {
			if err := requireResolved(projectDir, missing); err != nil {
				return err
			}
			groupBase = localPath(base, projectDir)
		} else if len(list) > 0 {
			first, _ := list[0].(string)
			groupBase = filepath.Dir(localPath(base, first))
		}
		prepared := []any{}
		for j, item := range list {
			ref, _ := item.(string)
			if err := requireResolved(ref, missing); err != nil {
				return err
			}
			node := includePathNode(includeNode, i, j)
			if isRemote(ref) {
				s.warnings = append(s.warnings, Warning{Message: "remote include is unavailable offline: " + ref, Location: location(path, node)})
				continue
			}
			target := localPath(base, ref)
			content, err := s.readFile(target)
			if errors.Is(err, os.ErrNotExist) {
				s.warnings = append(s.warnings, Warning{Message: "included file is missing: " + target, Location: location(path, node)})
				continue
			}
			if err != nil {
				return err
			}
			copyPath, err := s.prepareContent(target, groupBase, content)
			if err != nil {
				return err
			}
			prepared = append(prepared, copyPath)
		}
		if len(prepared) != 0 {
			entry["path"] = prepared
			entry["project_directory"] = groupBase
			// An explicit empty env file suppresses automatic .env discovery in the original project directory.
			entry["env_file"] = []any{filepath.Join(s.dir, "empty.env")}
			kept = append(kept, entry)
		}
	}
	model["include"] = kept
	return nil
}

// An include list can be an alias, whose own node has no children; fall back to the include key so a
// warning always has a real line.
func includePathNode(include *yaml.Node, entry, path int) *yaml.Node {
	node := resolveAlias(include)
	if node == nil || entry >= len(node.Content) {
		return include
	}
	node = resolveAlias(node.Content[entry])
	if node.Kind == yaml.MappingNode {
		node = resolveAlias(valueNode(node, "path"))
	}
	if node != nil && node.Kind == yaml.SequenceNode && path < len(node.Content) {
		node = resolveAlias(node.Content[path])
	}
	if node == nil {
		return include
	}
	return node
}

func requireResolved(value string, missing map[string][]string) error {
	if names := missing[value]; len(names) != 0 {
		return fmt.Errorf("unresolved variables in source path: %s", strings.Join(names, ", "))
	}
	return nil
}

func (s *sourceSet) interpolateModel(model map[string]any) (map[string]any, map[string][]string, error) {
	missing := map[string][]string{}
	options := loader.ToOptions(&types.ConfigDetails{Environment: types.Mapping(s.variables)}, nil)
	for path, cast := range options.Interpolate.TypeCastMapping {
		options.Interpolate.TypeCastMapping[path] = func(value string) (any, error) {
			switch strings.ToLower(value) {
			case "y", "yes", "on":
				value = "true"
			case "n", "no", "off":
				value = "false"
			}
			return cast(value)
		}
	}
	options.Interpolate.Substitute = func(raw string, _ template.Mapping) (string, error) {
		value, names, err := interpolate(raw, s.variables)
		if len(names) != 0 {
			missing[value] = names
		}
		return value, err
	}
	model, err := interpolation.Interpolate(model, *options.Interpolate)
	if err == nil {
		err = schema.Validate(model)
	}
	return model, missing, err
}

// Convert deprecated external names before canonicalization, which otherwise writes a global log message.
func (s *sourceSet) modernizeExternal(path string, doc *yaml.Node, model map[string]any) error {
	for _, section := range []string{"networks", "volumes", "secrets", "configs"} {
		resources, _ := model[section].(map[string]any)
		for name, value := range resources {
			resource, _ := value.(map[string]any)
			external, ok := resource["external"].(map[string]any)
			if !ok {
				continue
			}
			if externalName, ok := external["name"]; ok {
				if ownName, ok := resource["name"]; ok && ownName != externalName {
					return fmt.Errorf("%s.%s: name and external.name conflict", section, name)
				}
				resource["name"] = externalName
				node := keyNode(valueNode(valueNode(doc, section), name), "external")
				s.warnings = append(s.warnings, Warning{Message: section + "." + name + ": external.name is deprecated", Location: location(path, node)})
			}
			resource["external"] = true
		}
	}
	return nil
}

// Normalization is off, and it is what defines the implicit default network a service may name.
func defineDefaultNetwork(model map[string]any) {
	services, _ := model["services"].(map[string]any)
	for _, value := range services {
		service, _ := value.(map[string]any)
		uses := false
		switch networks := service["networks"].(type) {
		case []any:
			uses = slices.Contains(networks, any("default"))
		case map[string]any:
			_, uses = networks["default"]
		}
		if !uses {
			continue
		}
		networks, _ := model["networks"].(map[string]any)
		if networks == nil {
			networks = map[string]any{}
			model["networks"] = networks
		}
		if _, defined := networks["default"]; !defined {
			networks["default"] = nil
		}
		return
	}
}
