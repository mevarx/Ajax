package checks

import (
	"bytes"
	"encoding/json"
	"io"
	"sort"
)

type jsonKind uint8

const (
	jsonObject jsonKind = iota
	jsonArray
	jsonString
	jsonNumber
	jsonBool
	jsonNull
)

type jsonNode struct {
	kind    jsonKind
	line    int
	text    string
	objects map[string]*jsonNode
	order   []string
	array   []*jsonNode
}

func (n *jsonNode) field(name string) (*jsonNode, bool) {
	if n == nil || n.kind != jsonObject {
		return nil, false
	}
	value, ok := n.objects[name]
	return value, ok
}

// decodeJSON parses one JSON value with duplicate-key, depth, and node-count
// enforcement. encoding/json alone silently keeps the last duplicate key, so
// this token-level pass rejects duplicates before any policy check runs.
func decodeJSON(content []byte) (*jsonNode, error) {
	if lineCount(content) > maxLines {
		return nil, errLimit
	}
	decoder := json.NewDecoder(bytes.NewReader(content))
	decoder.UseNumber()
	nodes := 0
	newlines := newlineOffsets(content)
	root, err := decodeJSONValue(decoder, newlines, 0, &nodes)
	if err != nil {
		return nil, err
	}
	if _, err := decoder.Token(); err != io.EOF {
		return nil, errMalformed
	}
	return root, nil
}

func decodeJSONValue(decoder *json.Decoder, newlines []int, depth int, nodes *int) (*jsonNode, error) {
	if depth > maxJSONDepth {
		return nil, errLimit
	}
	*nodes++
	if *nodes > maxJSONNodes {
		return nil, errLimit
	}
	token, err := decoder.Token()
	if err != nil {
		return nil, errMalformed
	}
	line := lineAtOffset(newlines, decoder.InputOffset())
	switch value := token.(type) {
	case json.Delim:
		switch value {
		case '{':
			node := &jsonNode{kind: jsonObject, line: line, objects: make(map[string]*jsonNode)}
			for decoder.More() {
				keyToken, err := decoder.Token()
				if err != nil {
					return nil, errMalformed
				}
				key, ok := keyToken.(string)
				if !ok {
					return nil, errMalformed
				}
				if _, duplicate := node.objects[key]; duplicate {
					return nil, errDuplicateKey
				}
				*nodes++
				if *nodes > maxJSONNodes {
					return nil, errLimit
				}
				child, err := decodeJSONValue(decoder, newlines, depth+1, nodes)
				if err != nil {
					return nil, err
				}
				node.objects[key] = child
				node.order = append(node.order, key)
			}
			closing, err := decoder.Token()
			if err != nil {
				return nil, errMalformed
			}
			if delim, ok := closing.(json.Delim); !ok || delim != '}' {
				return nil, errMalformed
			}
			return node, nil
		case '[':
			node := &jsonNode{kind: jsonArray, line: line}
			for decoder.More() {
				child, err := decodeJSONValue(decoder, newlines, depth+1, nodes)
				if err != nil {
					return nil, err
				}
				node.array = append(node.array, child)
			}
			closing, err := decoder.Token()
			if err != nil {
				return nil, errMalformed
			}
			if delim, ok := closing.(json.Delim); !ok || delim != ']' {
				return nil, errMalformed
			}
			return node, nil
		default:
			return nil, errMalformed
		}
	case string:
		return &jsonNode{kind: jsonString, line: line, text: value}, nil
	case json.Number:
		return &jsonNode{kind: jsonNumber, line: line, text: value.String()}, nil
	case bool:
		return &jsonNode{kind: jsonBool, line: line, text: boolText(value)}, nil
	case nil:
		return &jsonNode{kind: jsonNull, line: line}, nil
	default:
		return nil, errMalformed
	}
}

func boolText(value bool) string {
	if value {
		return "true"
	}
	return "false"
}

func newlineOffsets(content []byte) []int {
	offsets := make([]int, 0, bytes.Count(content, []byte{'\n'}))
	for index, value := range content {
		if value == '\n' {
			offsets = append(offsets, index)
		}
	}
	return offsets
}

func lineAtOffset(newlines []int, offset int64) int {
	if offset < 0 {
		offset = 0
	}
	index := sort.Search(len(newlines), func(i int) bool {
		return int64(newlines[i]) >= offset
	})
	return index + 1
}
