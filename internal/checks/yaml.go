package checks

import (
	"bytes"
	"errors"
	"io"
	"strings"

	"gopkg.in/yaml.v3"
)

// parseYAML parses a single YAML document into a bounded node tree.
//
// Resource bounds are enforced before and after parsing: input size is capped
// by Inspect, line count and node count are capped here, traversal depth is
// capped at maxYAMLDepth, and individual scalars are capped. Anchors, aliases,
// merge keys, custom tags, and multiple documents are rejected because their
// meaning cannot be reviewed deterministically and GitHub Actions does not
// support anchors.
func parseYAML(content []byte) (*yaml.Node, error) {
	if lineCount(content) > maxLines {
		return nil, errLimit
	}
	decoder := yaml.NewDecoder(bytes.NewReader(content))
	var document yaml.Node
	if err := decoder.Decode(&document); err != nil {
		return nil, errMalformed
	}
	var extra yaml.Node
	if err := decoder.Decode(&extra); err == nil {
		return nil, errUnsupported
	} else if !errors.Is(err, io.EOF) {
		return nil, errMalformed
	}
	if document.Kind != yaml.DocumentNode || len(document.Content) != 1 {
		return nil, errMalformed
	}
	root := document.Content[0]
	if root.Kind != yaml.MappingNode {
		return nil, errUnsupported
	}
	if err := validateYAML(root); err != nil {
		return nil, err
	}
	return root, nil
}

func validateYAML(root *yaml.Node) error {
	type item struct {
		node  *yaml.Node
		depth int
	}
	stack := []item{{node: root}}
	nodes := 0
	for len(stack) > 0 {
		current := stack[len(stack)-1]
		stack = stack[:len(stack)-1]
		node := current.node
		if node == nil {
			return errMalformed
		}
		nodes++
		if nodes > maxYAMLNodes {
			return errLimit
		}
		if current.depth > maxYAMLDepth {
			return errUnsupported
		}
		if node.Kind == yaml.AliasNode || node.Anchor != "" {
			return errUnsupported
		}
		if node.Tag != "" && !supportedYAMLTag(node.Tag) {
			return errUnsupported
		}
		if node.Tag == "!!merge" {
			return errUnsupported
		}
		switch node.Kind {
		case yaml.MappingNode:
			if len(node.Content)%2 != 0 {
				return errMalformed
			}
			seen := make(map[string]struct{}, len(node.Content)/2)
			for i := 0; i < len(node.Content); i += 2 {
				key, value := node.Content[i], node.Content[i+1]
				if key == nil || value == nil || key.Kind != yaml.ScalarNode || key.Value == "" {
					return errUnsupported
				}
				if key.Tag == "!!merge" || key.Value == "<<" {
					return errUnsupported
				}
				if _, duplicate := seen[key.Value]; duplicate {
					return errDuplicateKey
				}
				seen[key.Value] = struct{}{}
				stack = append(stack,
					item{node: key, depth: current.depth + 1},
					item{node: value, depth: current.depth + 1},
				)
			}
		case yaml.SequenceNode:
			for _, child := range node.Content {
				stack = append(stack, item{node: child, depth: current.depth + 1})
			}
		case yaml.ScalarNode:
			if len(node.Value) > maxScalarBytes {
				return errLimit
			}
		default:
			return errUnsupported
		}
	}
	return nil
}

func supportedYAMLTag(tag string) bool {
	switch tag {
	case "!!str", "!!int", "!!bool", "!!null", "!!float", "!!binary", "!!timestamp", "!!map", "!!seq":
		return true
	default:
		return false
	}
}

// splitFrontmatter returns the YAML frontmatter block of a Markdown manifest.
// There is no frontmatter when the first line is not an exact "---" delimiter.
// An opening delimiter without a matching closing delimiter is malformed.
func splitFrontmatter(content []byte) ([]byte, bool, error) {
	if !bytes.HasPrefix(content, []byte("---")) {
		return nil, false, nil
	}
	firstEnd := bytes.IndexByte(content, '\n')
	if firstEnd < 0 {
		return nil, false, nil
	}
	if strings.TrimRight(string(content[:firstEnd]), " 	\r") != "---" {
		return nil, false, nil
	}
	rest := content[firstEnd+1:]
	offset := 0
	for {
		lineEnd := bytes.IndexByte(rest[offset:], '\n')
		end := len(rest)
		if lineEnd >= 0 {
			end = offset + lineEnd
		}
		line := strings.TrimRight(string(rest[offset:end]), " 	\r")
		if line == "---" || line == "..." {
			return rest[:offset], true, nil
		}
		if lineEnd < 0 {
			break
		}
		offset = end + 1
	}
	return nil, true, errMalformed
}

// yamlMapping is a validated mapping node with deterministic key order.
type yamlMapping struct {
	node   *yaml.Node
	values map[string]*yaml.Node
	order  []string
}

func asMapping(node *yaml.Node) (*yamlMapping, error) {
	if node == nil || node.Kind != yaml.MappingNode {
		return nil, errUnsupported
	}
	mapping := &yamlMapping{node: node, values: make(map[string]*yaml.Node, len(node.Content)/2)}
	for i := 0; i < len(node.Content); i += 2 {
		key, value := node.Content[i], node.Content[i+1]
		if key.Kind != yaml.ScalarNode || key.Value == "" {
			return nil, errUnsupported
		}
		mapping.values[key.Value] = value
		mapping.order = append(mapping.order, key.Value)
	}
	return mapping, nil
}

func (m *yamlMapping) get(name string) (*yaml.Node, bool) {
	value, ok := m.values[name]
	return value, ok
}
