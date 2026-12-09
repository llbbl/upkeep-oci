package compose

import (
	"os"
	"path/filepath"
	"slices"

	"github.com/llbbl/upkeep-oci/internal/output"
	"go.yaml.in/yaml/v4"
)

func location(path string, node *yaml.Node) output.Location {
	line := 0
	if node != nil {
		line = node.Line
	}
	if cwd, err := os.Getwd(); err == nil {
		if rel, err := filepath.Rel(cwd, path); err == nil {
			path = rel
		}
	}
	return output.Location{File: filepath.ToSlash(path), Line: line}
}

func keyNode(node *yaml.Node, key string) *yaml.Node {
	return lookupNode(node, key, true, map[*yaml.Node]bool{})
}

func valueNode(node *yaml.Node, key string) *yaml.Node {
	return lookupNode(node, key, false, map[*yaml.Node]bool{})
}

func lookupNode(node *yaml.Node, key string, wantKey bool, seen map[*yaml.Node]bool) *yaml.Node {
	if node == nil || seen[node] {
		return nil
	}
	seen[node] = true
	if node.Kind == yaml.AliasNode {
		return lookupNode(node.Alias, key, wantKey, seen)
	}
	if node.Kind == yaml.DocumentNode && len(node.Content) != 0 {
		return lookupNode(node.Content[0], key, wantKey, seen)
	}
	if node.Kind == yaml.MappingNode {
		for i := 0; i+1 < len(node.Content); i += 2 {
			if node.Content[i].Value == key {
				if wantKey {
					return node.Content[i]
				}
				return node.Content[i+1]
			}
		}
		for i := 0; i+1 < len(node.Content); i += 2 {
			if node.Content[i].Value == "<<" {
				if found := lookupNode(node.Content[i+1], key, wantKey, seen); found != nil {
					return found
				}
			}
		}
	}
	if node.Kind == yaml.SequenceNode {
		for _, child := range node.Content {
			if found := lookupNode(child, key, wantKey, seen); found != nil {
				return found
			}
		}
	}
	return nil
}

// Encoding a decoded map loses Compose's merge tags, so put them back before the loader merges it.
func restoreTags(source, target *yaml.Node) {
	if source == nil || target == nil {
		return
	}
	if source.Kind == yaml.DocumentNode && len(source.Content) != 0 {
		source = source.Content[0]
	}
	if source.Kind == yaml.AliasNode {
		source = source.Alias
	}
	if source.Tag == "!reset" || source.Tag == "!override" {
		target.Tag = source.Tag
	}
	if target.Kind == yaml.MappingNode {
		for i := 0; i+1 < len(target.Content); i += 2 {
			restoreTags(valueNode(source, target.Content[i].Value), target.Content[i+1])
		}
	}
	if source.Kind == yaml.SequenceNode && target.Kind == yaml.SequenceNode {
		for i := 0; i < len(source.Content) && i < len(target.Content); i++ {
			restoreTags(source.Content[i], target.Content[i])
		}
	}
}

func resolveAlias(node *yaml.Node) *yaml.Node {
	for node != nil && node.Kind == yaml.AliasNode {
		node = node.Alias
	}
	return node
}

type reset struct {
	path  []string
	value any
}

// A value tagged !reset is only a marker for the loader's merge. Take it out before interpolation and
// validation, which would judge the placeholder as data, and put it back unchanged once they are done.
func detachResets(source *yaml.Node, model map[string]any, path []string) []reset {
	var found []reset
	for key, value := range model {
		node := resolveAlias(valueNode(source, key))
		if node == nil {
			continue
		}
		here := append(slices.Clone(path), key)
		if node.Tag == "!reset" {
			delete(model, key)
			found = append(found, reset{here, value})
		} else if child, ok := value.(map[string]any); ok {
			found = append(found, detachResets(node, child, here)...)
		}
	}
	return found
}

func attachResets(model map[string]any, resets []reset) {
	for _, item := range resets {
		parent := model
		for _, key := range item.path[:len(item.path)-1] {
			parent, _ = parent[key].(map[string]any)
		}
		if parent != nil {
			parent[item.path[len(item.path)-1]] = item.value
		}
	}
}
