package filter

import (
	"bytes"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"strings"
)

const (
	ModeFilterOut = "filter_out"
	ModeAllowOnly = "allow_only"

	ActionForward = "forward"
	ActionDrop    = "drop"

	DefaultDenyRuleID   = "_default_deny"
	DefaultDenyRuleName = "default_deny (no allow_only rule matched)"

	MaxRules           = 64
	MaxASTDepth        = 8
	MaxTotalPredicates = 128
	MaxRegexLen        = 256
	MaxSetValues       = 256
	MaxRuleNameLen     = 128
	MaxRulesJSONBytes  = 128 * 1024
)

var (
	ErrInvalidProgram = errors.New("invalid filter configuration")
)

// Rule defines one named filter rule evaluated in order.
type Rule struct {
	ID          string `json:"id"`
	Name        string `json:"name"`
	Enabled     *bool  `json:"enabled,omitempty"`
	Description string `json:"description,omitempty"`
	Match       Expr   `json:"match"`
}

// IsEnabled reports whether the rule is active (defaults to true when omitted).
func (r Rule) IsEnabled() bool {
	if r.Enabled == nil {
		return true
	}
	return *r.Enabled
}

// Expr is a composable boolean AST node or leaf predicate.
type Expr struct {
	All []Expr `json:"all,omitempty"`
	Any []Expr `json:"any,omitempty"`
	Not *Expr  `json:"not,omitempty"`

	Path    string `json:"path,omitempty"`
	Op      string `json:"op,omitempty"`
	Value   any    `json:"value,omitempty"`
	Values  []any  `json:"values,omitempty"`
	Min     any    `json:"min,omitempty"`
	Max     any    `json:"max,omitempty"`
	Pattern string `json:"pattern,omitempty"`
	SubExpr *Expr  `json:"sub_expr,omitempty"`
}

// MarshalJSON preserves falsy scalar operands (false, "", 0) that Go's interface
// omitempty would otherwise drop on Value, Min, and Max.
func (e Expr) MarshalJSON() ([]byte, error) {
	var valPtr, minPtr, maxPtr *any
	if e.Value != nil {
		v := e.Value
		valPtr = &v
	}
	if e.Min != nil {
		v := e.Min
		minPtr = &v
	}
	if e.Max != nil {
		v := e.Max
		maxPtr = &v
	}
	type exprWire struct {
		All     []Expr `json:"all,omitempty"`
		Any     []Expr `json:"any,omitempty"`
		Not     *Expr  `json:"not,omitempty"`
		Path    string `json:"path,omitempty"`
		Op      string `json:"op,omitempty"`
		Value   *any   `json:"value,omitempty"`
		Values  []any  `json:"values,omitempty"`
		Min     *any   `json:"min,omitempty"`
		Max     *any   `json:"max,omitempty"`
		Pattern string `json:"pattern,omitempty"`
		SubExpr *Expr  `json:"sub_expr,omitempty"`
	}
	return json.Marshal(exprWire{
		All:     e.All,
		Any:     e.Any,
		Not:     e.Not,
		Path:    e.Path,
		Op:      e.Op,
		Value:   valPtr,
		Values:  e.Values,
		Min:     minPtr,
		Max:     maxPtr,
		Pattern: e.Pattern,
		SubExpr: e.SubExpr,
	})
}

// GCSMetadata carries resolved GCS object attributes when GCS chasing runs before filter evaluation.
type GCSMetadata struct {
	Size        int64
	ContentType string
	CRC32C      string
	MD5         string
	Hash        string
}

// EvalInput supplies the decoded JSON document plus HTTP metadata for rule evaluation.
type EvalInput struct {
	Doc          any
	Headers      http.Header
	PayloadBytes int64
	ContentType  string
	GCSMeta      *GCSMetadata
	Trace        bool
}

// RuleTrace records per-rule evaluation outcomes during dry-run/playground tests.
type RuleTrace struct {
	RuleID   string `json:"rule_id"`
	RuleName string `json:"rule_name"`
	Enabled  bool   `json:"enabled"`
	Matched  bool   `json:"matched"`
}

// EvalResult describes whether an event should be forwarded or dropped and why.
type EvalResult struct {
	Action          string      `json:"action"`
	MatchedRuleID   string      `json:"matched_rule_id,omitempty"`
	MatchedRuleName string      `json:"matched_rule,omitempty"`
	Trace           []RuleTrace `json:"trace,omitempty"`
}

// NormalizeMode validates and normalizes a route filter mode.
func NormalizeMode(raw string) (string, error) {
	m := strings.ToLower(strings.TrimSpace(raw))
	switch m {
	case "", ModeFilterOut:
		return ModeFilterOut, nil
	case ModeAllowOnly:
		return ModeAllowOnly, nil
	default:
		return "", fmt.Errorf("%w: unsupported mode %q (expected filter_out or allow_only)", ErrInvalidProgram, raw)
	}
}

// DecodeRulesJSON strictly parses a JSON array of Rules preserving all numbers as json.Number.
func DecodeRulesJSON(raw []byte) ([]Rule, error) {
	trimmed := bytes.TrimSpace(raw)
	if len(trimmed) == 0 {
		return nil, fmt.Errorf("%w: empty rules JSON (expected JSON array)", ErrInvalidProgram)
	}
	if len(trimmed) > MaxRulesJSONBytes {
		return nil, fmt.Errorf("%w: rules JSON exceeds %d bytes", ErrInvalidProgram, MaxRulesJSONBytes)
	}
	// Validate strict JSON syntax, nesting depth (MaxASTDepth+16=24), duplicate keys, and top-level array type.
	if err := checkNoDuplicateJSONKeys(trimmed); err != nil {
		return nil, err
	}
	if trimmed[0] != '[' {
		return nil, fmt.Errorf("%w: rules JSON must be a JSON array", ErrInvalidProgram)
	}
	dec := json.NewDecoder(bytes.NewReader(trimmed))
	dec.UseNumber()
	dec.DisallowUnknownFields()
	var rules []Rule
	if err := dec.Decode(&rules); err != nil {
		return nil, fmt.Errorf("%w: invalid rules JSON: %v", ErrInvalidProgram, err)
	}
	var extra any
	if err := dec.Decode(&extra); err != io.EOF {
		return nil, fmt.Errorf("%w: trailing data in rules JSON", ErrInvalidProgram)
	}
	if rules == nil {
		rules = []Rule{}
	}
	return rules, nil
}

func checkNoDuplicateJSONKeys(raw []byte) error {
	dec := json.NewDecoder(bytes.NewReader(raw))
	dec.UseNumber()
	if err := scanTokenNoDupKeys(dec, 0); err != nil {
		return err
	}
	if _, err := dec.Token(); err != io.EOF {
		return fmt.Errorf("%w: trailing data in rules JSON", ErrInvalidProgram)
	}
	return nil
}

func scanTokenNoDupKeys(dec *json.Decoder, depth int) error {
	if depth > MaxASTDepth+16 {
		return fmt.Errorf("%w: rules JSON nesting too deep", ErrInvalidProgram)
	}
	tok, err := dec.Token()
	if err != nil {
		return fmt.Errorf("%w: invalid rules JSON: %v", ErrInvalidProgram, err)
	}
	delim, ok := tok.(json.Delim)
	if !ok {
		return nil
	}
	switch delim {
	case '{':
		seen := make(map[string]struct{})
		for dec.More() {
			kTok, err := dec.Token()
			if err != nil {
				return fmt.Errorf("%w: invalid rules JSON: %v", ErrInvalidProgram, err)
			}
			key, ok := kTok.(string)
			if !ok {
				return fmt.Errorf("%w: invalid object key in rules JSON", ErrInvalidProgram)
			}
			if _, dup := seen[key]; dup {
				return fmt.Errorf("%w: duplicate JSON key %q in rules JSON", ErrInvalidProgram, key)
			}
			seen[key] = struct{}{}
			if err := scanTokenNoDupKeys(dec, depth+1); err != nil {
				return err
			}
		}
		if _, err := dec.Token(); err != nil {
			return fmt.Errorf("%w: invalid rules JSON: %v", ErrInvalidProgram, err)
		}
	case '[':
		for dec.More() {
			if err := scanTokenNoDupKeys(dec, depth+1); err != nil {
				return err
			}
		}
		if _, err := dec.Token(); err != nil {
			return fmt.Errorf("%w: invalid rules JSON: %v", ErrInvalidProgram, err)
		}
	}
	return nil
}
