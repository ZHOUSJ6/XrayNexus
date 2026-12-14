// Package xconfig applies edits to spans of the original Xray JSON/JSONC.
// A normalized representation is for inspection only, never used to rewrite
// the source file. Duplicate keys are rejected before any edit.
package xconfig

import (
	"bytes"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"strconv"
	"unicode/utf8"
)

const MaxBytes = 2 << 20

type span struct {
	start, end int
	kind       byte
	members    []member
}
type member struct {
	key   string
	start int
	value *span
}
type Document struct {
	Text string
	JSON json.RawMessage
	root *span
}

func syntax(offset int) error { return fmt.Errorf("JSON 语法无效，字节位置 %d", offset+1) }

// Mask comments with spaces rather than removing bytes, keeping decoder
// offsets identical even for multi-byte UTF-8 strings and CRLF line endings.
func mask(raw string) ([]byte, error) {
	if len(raw) > MaxBytes || !utf8.ValidString(raw) {
		return nil, errors.New("配置需为不超过 2 MiB 的 UTF-8 文本")
	}
	b := []byte(raw)
	quoted := false
	for i := 0; i < len(b); i++ {
		if quoted {
			if b[i] == '\\' {
				i++
			} else if b[i] == '"' {
				quoted = false
			}
			continue
		}
		if b[i] == '"' {
			quoted = true
			continue
		}
		if b[i] == '#' || b[i] == '/' && i+1 < len(b) && b[i+1] == '/' {
			for i < len(b) && b[i] != '\n' && b[i] != '\r' {
				b[i] = ' '
				i++
			}
			continue
		}
		if b[i] == '/' && i+1 < len(b) && b[i+1] == '*' {
			end := bytes.Index(b[i+2:], []byte("*/"))
			if end < 0 {
				return nil, syntax(i)
			}
			end += i + 4
			for ; i < end; i++ {
				if b[i] != '\n' && b[i] != '\r' {
					b[i] = ' '
				}
			}
			i--
		}
	}
	if !json.Valid(b) {
		var check json.RawMessage
		err := json.Unmarshal(b, &check)
		var pos *json.SyntaxError
		if errors.As(err, &pos) {
			return nil, syntax(int(pos.Offset) - 1)
		}
		return nil, syntax(0)
	}
	return b, nil
}

func whitespace(b []byte, i int) int {
	for i < len(b) && (b[i] == ' ' || b[i] == '\t' || b[i] == '\n' || b[i] == '\r') {
		i++
	}
	return i
}
func parseValue(dec *json.Decoder, b []byte, depth int) (*span, error) {
	if depth > 96 {
		return nil, errors.New("配置嵌套过深")
	}
	start := whitespace(b, int(dec.InputOffset()))
	if start < len(b) && (b[start] == ':' || b[start] == ',') {
		start = whitespace(b, start+1)
	}
	tok, err := dec.Token()
	if err != nil {
		return nil, syntax(start)
	}
	v := &span{start: start, kind: b[start]}
	if _, container := tok.(json.Delim); container {
		seen := make(map[string]bool)
		for dec.More() {
			field := whitespace(b, int(dec.InputOffset()))
			if b[field] == ',' {
				field = whitespace(b, field+1)
			}
			key := strconv.Itoa(len(v.members))
			if v.kind == '{' {
				name, err := dec.Token()
				if err != nil {
					return nil, syntax(field)
				}
				key = name.(string)
				if seen[key] {
					return nil, fmt.Errorf("对象包含重复字段，字节位置 %d", field+1)
				}
				seen[key] = true
			}
			child, err := parseValue(dec, b, depth+1)
			if err != nil {
				return nil, err
			}
			v.members = append(v.members, member{key, field, child})
		}
		if _, err := dec.Token(); err != nil {
			return nil, syntax(int(dec.InputOffset()))
		}
	}
	v.end = int(dec.InputOffset())
	return v, nil
}

func Parse(raw string) (*Document, error) {
	b, err := mask(raw)
	if err != nil {
		return nil, err
	}
	dec := json.NewDecoder(bytes.NewReader(b))
	dec.UseNumber()
	root, err := parseValue(dec, b, 0)
	if err != nil {
		return nil, err
	}
	if root.kind != '{' {
		return nil, errors.New("配置顶层需为对象")
	}
	if _, err = dec.Token(); err != io.EOF {
		return nil, syntax(int(dec.InputOffset()))
	}
	return &Document{Text: raw, JSON: b, root: root}, nil
}

type Edit struct {
	Op    string          `json:"op"`
	Path  []string        `json:"path"`
	Value json.RawMessage `json:"value,omitempty"`
}

func index(v *span, key string) int {
	for i, m := range v.members {
		if m.key == key {
			return i
		}
	}
	return -1
}

var badEdit = errors.New("路径不存在或操作不适用于该字段")

// set replaces an existing value or adds an object key. add inserts before
// an array index, and '-' appends. remove never reserializes a sibling.
func (d *Document) Edit(e Edit) (*Document, error) {
	if len(e.Path) == 0 || len(e.Path) > 96 {
		return nil, badEdit
	}
	parent := d.root
	for _, part := range e.Path[:len(e.Path)-1] {
		i := index(parent, part)
		if i < 0 {
			return nil, badEdit
		}
		parent = parent.members[i].value
	}
	if parent.kind != '{' && parent.kind != '[' {
		return nil, badEdit
	}
	key := e.Path[len(e.Path)-1]
	i := index(parent, key)
	replace := func(a, b int, text string) (*Document, error) {
		return Parse(d.Text[:a] + text + d.Text[b:])
	}
	if e.Op == "remove" {
		if i < 0 {
			return nil, badEdit
		}
		m := parent.members[i]
		if len(parent.members) == 1 {
			return replace(m.start, m.value.end, "")
		}
		left, right := m.value.end, m.value.end
		if i == 0 {
			right = parent.members[1].start
		} else {
			left = parent.members[i-1].value.end
			right = m.start
		}
		comma := bytes.IndexByte(d.JSON[left:right], ',')
		if comma < 0 {
			return nil, badEdit
		}
		comma += left
		// Keep comments between the item and the comma intact.
		a, b := m.start, m.value.end
		if comma < a {
			return Parse(d.Text[:comma] + d.Text[comma+1:a] + d.Text[b:])
		}
		return Parse(d.Text[:a] + d.Text[b:comma] + d.Text[comma+1:])
	}
	if !json.Valid(e.Value) {
		return nil, errors.New("字段值需为有效 JSON")
	}
	value := string(e.Value)
	if e.Op == "set" && i >= 0 {
		old := parent.members[i].value
		return replace(old.start, old.end, value)
	}
	if parent.kind == '{' && e.Op == "set" {
		encoded, _ := json.Marshal(key)
		value = string(encoded) + ":" + value
	} else if parent.kind == '[' && e.Op == "add" {
		if i >= 0 {
			pos := parent.members[i].start
			return replace(pos, pos, value+",")
		}
		if key != "-" && key != strconv.Itoa(len(parent.members)) {
			return nil, badEdit
		}
	} else {
		return nil, badEdit
	}
	if len(parent.members) > 0 {
		value = "," + value
	}
	return replace(parent.end-1, parent.end-1, value)
}
