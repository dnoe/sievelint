package jsonpath

import (
	"bytes"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"strconv"
	"strings"
)

const (
	MaxExprLen   = 512
	MaxSegments  = 16
	MaxTermCount = 8
	MaxJSONDepth = 32
	MaxValueLen  = 1024
)

var (
	ErrInvalidExpr = errors.New("invalid jsonpath expression")
	ErrNotFound    = errors.New("jsonpath value not found")
)

type StepKind int

const (
	StepField StepKind = iota
	StepIndex
)

type Step struct {
	Kind  StepKind
	Field string
	Index int
}

// CompiledPath is a parsed single JSONPath sequence (where Steps may be empty for bare "$").
type CompiledPath struct {
	Raw   string
	Steps []Step
}

// Validate checks whether expr is a well-formed bounded JSONPath expression (single or '+' composite).
func Validate(expr string) error {
	_, err := parseComposite(expr)
	return err
}

// CompileSingle parses a single JSONPath expression. When allowRoot is true, bare "$" is accepted.
func CompileSingle(expr string, allowRoot bool) (CompiledPath, error) {
	trimmed := strings.TrimSpace(expr)
	if trimmed == "" || len(trimmed) > MaxExprLen {
		return CompiledPath{}, fmt.Errorf("%w: empty or too long", ErrInvalidExpr)
	}
	if allowRoot && trimmed == "$" {
		return CompiledPath{Raw: "$"}, nil
	}
	steps, err := parseSingle(trimmed)
	if err != nil {
		return CompiledPath{}, err
	}
	return CompiledPath{Raw: trimmed, Steps: steps}, nil
}

// Eval evaluates a compiled path against a pre-decoded JSON value.
func (p CompiledPath) Eval(doc any) (any, bool) {
	if len(p.Steps) == 0 {
		return doc, true
	}
	return evalSteps(doc, p.Steps)
}

func parseComposite(expr string) ([][]Step, error) {
	trimmed := strings.TrimSpace(expr)
	if trimmed == "" || len(trimmed) > MaxExprLen {
		return nil, fmt.Errorf("%w: empty or too long", ErrInvalidExpr)
	}
	parts := strings.Split(trimmed, "+")
	if len(parts) > MaxTermCount {
		return nil, fmt.Errorf("%w: too many composite terms", ErrInvalidExpr)
	}
	out := make([][]Step, 0, len(parts))
	for _, p := range parts {
		steps, err := parseSingle(strings.TrimSpace(p))
		if err != nil {
			return nil, err
		}
		out = append(out, steps)
	}
	return out, nil
}

func parseSingle(term string) ([]Step, error) {
	if !strings.HasPrefix(term, "$") {
		return nil, fmt.Errorf("%w: term %q must start with '$'", ErrInvalidExpr, term)
	}
	rest := term[1:]
	if rest == "" {
		return nil, fmt.Errorf("%w: bare '$' is not allowed", ErrInvalidExpr)
	}
	var steps []Step
	for len(rest) > 0 {
		if len(steps) >= MaxSegments {
			return nil, fmt.Errorf("%w: too many path segments", ErrInvalidExpr)
		}
		switch rest[0] {
		case '.':
			rest = rest[1:]
			if rest == "" || rest[0] == '.' || rest[0] == '[' {
				return nil, fmt.Errorf("%w: empty field name in %q", ErrInvalidExpr, term)
			}
			end := strings.IndexAny(rest, ".[")
			var name string
			if end < 0 {
				name = rest
				rest = ""
			} else {
				name = rest[:end]
				rest = rest[end:]
			}
			steps = append(steps, Step{Kind: StepField, Field: name})
		case '[':
			closeIdx := strings.IndexByte(rest, ']')
			if closeIdx <= 1 {
				return nil, fmt.Errorf("%w: invalid bracket in %q", ErrInvalidExpr, term)
			}
			inside := strings.TrimSpace(rest[1:closeIdx])
			rest = rest[closeIdx+1:]
			if (strings.HasPrefix(inside, "'") && strings.HasSuffix(inside, "'") && len(inside) >= 2) ||
				(strings.HasPrefix(inside, "\"") && strings.HasSuffix(inside, "\"") && len(inside) >= 2) {
				steps = append(steps, Step{Kind: StepField, Field: inside[1 : len(inside)-1]})
				continue
			}
			idx, err := strconv.Atoi(inside)
			if err != nil || idx < 0 {
				return nil, fmt.Errorf("%w: invalid array index %q", ErrInvalidExpr, inside)
			}
			steps = append(steps, Step{Kind: StepIndex, Index: idx})
		default:
			return nil, fmt.Errorf("%w: unexpected character %q in %q", ErrInvalidExpr, rest[0], term)
		}
	}
	if len(steps) == 0 {
		return nil, fmt.Errorf("%w: empty path", ErrInvalidExpr)
	}
	return steps, nil
}

// Extract evaluates a single or composite (`$.a+$.b`) JSONPath expression against raw JSON bytes.
func Extract(expr string, payload []byte) (string, error) {
	doc, err := DecodeStrict(payload)
	if err != nil {
		return "", err
	}
	return ExtractDoc(expr, doc)
}

// ExtractDoc evaluates a single or composite (`$.a+$.b`) JSONPath expression against a pre-decoded document.
func ExtractDoc(expr string, doc any) (string, error) {
	terms, err := parseComposite(expr)
	if err != nil {
		return "", err
	}
	vals := make([]string, 0, len(terms))
	for _, steps := range terms {
		v, ok := evalSteps(doc, steps)
		if !ok {
			return "", ErrNotFound
		}
		s, err := canonicalScalar(v)
		if err != nil {
			return "", err
		}
		if s == "" {
			return "", ErrNotFound
		}
		vals = append(vals, s)
	}
	joined := strings.Join(vals, "\x1f")
	if len(joined) > MaxValueLen {
		sum := sha256.Sum256([]byte(joined))
		return "sha256:" + hex.EncodeToString(sum[:]), nil
	}
	return joined, nil
}

// Eval evaluates a single JSONPath expression against a pre-decoded JSON value.
func Eval(doc any, expr string) (any, bool) {
	cp, err := CompileSingle(expr, true)
	if err != nil {
		return nil, false
	}
	return cp.Eval(doc)
}

// HashKey computes the lowercase hex SHA-256 of a canonical key string.
func HashKey(key string) string {
	sum := sha256.Sum256([]byte(key))
	return hex.EncodeToString(sum[:])
}

// DecodeStrict strictly decodes a single JSON document with UseNumber() and MaxJSONDepth guard.
func DecodeStrict(payload []byte) (any, error) {
	dec := json.NewDecoder(bytes.NewReader(payload))
	dec.UseNumber()
	v, err := decodeValue(dec, 0)
	if err != nil {
		return nil, err
	}
	var extra any
	if err := dec.Decode(&extra); err != io.EOF {
		return nil, errors.New("trailing data after JSON document")
	}
	return v, nil
}

func decodeValue(dec *json.Decoder, depth int) (any, error) {
	if depth > MaxJSONDepth {
		return nil, errors.New("JSON nesting depth exceeded")
	}
	tok, err := dec.Token()
	if err != nil {
		return nil, err
	}
	d, ok := tok.(json.Delim)
	if !ok {
		return tok, nil
	}
	switch d {
	case '{':
		obj := make(map[string]any)
		for dec.More() {
			kTok, err := dec.Token()
			if err != nil {
				return nil, err
			}
			k, ok := kTok.(string)
			if !ok {
				return nil, errors.New("expected JSON object key")
			}
			val, err := decodeValue(dec, depth+1)
			if err != nil {
				return nil, err
			}
			obj[k] = val
		}
		if _, err := dec.Token(); err != nil {
			return nil, err
		}
		return obj, nil
	case '[':
		var arr []any
		for dec.More() {
			val, err := decodeValue(dec, depth+1)
			if err != nil {
				return nil, err
			}
			arr = append(arr, val)
		}
		if _, err := dec.Token(); err != nil {
			return nil, err
		}
		return arr, nil
	default:
		return nil, fmt.Errorf("unexpected delimiter %v", d)
	}
}

func evalSteps(cur any, steps []Step) (any, bool) {
	for _, st := range steps {
		switch st.Kind {
		case StepField:
			m, ok := cur.(map[string]any)
			if !ok {
				return nil, false
			}
			v, exists := m[st.Field]
			if !exists {
				return nil, false
			}
			cur = v
		case StepIndex:
			arr, ok := cur.([]any)
			if !ok || st.Index < 0 || st.Index >= len(arr) {
				return nil, false
			}
			cur = arr[st.Index]
		}
	}
	return cur, true
}

func canonicalScalar(v any) (string, error) {
	switch x := v.(type) {
	case nil:
		return "", ErrNotFound
	case string:
		return x, nil
	case bool:
		if x {
			return "true", nil
		}
		return "false", nil
	case json.Number:
		return x.String(), nil
	default:
		return "", fmt.Errorf("%w: non-scalar value", ErrNotFound)
	}
}

// SanitizeHeaderDedupeKey normalizes composite 0x1f separators to ':' and strips control bytes for X-Hook-Dedupe-Key.
func SanitizeHeaderDedupeKey(s string) string {
	return strings.Map(func(r rune) rune {
		if r == '\x1f' {
			return ':'
		}
		if r < 0x20 || r == 0x7f {
			return -1
		}
		return r
	}, s)
}
