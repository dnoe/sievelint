package filter

import (
	"errors"
	"strings"
	"testing"
)

func TestFilterDepthCap24AndRegexNonStringValue(t *testing.T) {
	// Depth 24 (MaxASTDepth + 16) is allowed by scanner (fails only on invalid rule body later if needed);
	// depth 25 must be rejected by DecodeRulesJSON matching sievehook.
	wrap := func(n int) string {
		return strings.Repeat("[", n) + "1" + strings.Repeat("]", n)
	}
	if _, err := DecodeRulesJSON([]byte(wrap(25))); !errors.Is(err, ErrInvalidProgram) || !strings.Contains(err.Error(), "nesting too deep") {
		t.Fatalf("expected depth 25 rejected as nesting too deep, got %v", err)
	}
	if _, err := DecodeRulesJSON([]byte(wrap(24))); err == nil {
		// Depth 24 parses JSON array cleanly, then fails decoding []Rule because element is array not object.
	} else if strings.Contains(err.Error(), "nesting too deep") {
		t.Fatalf("expected depth 24 NOT rejected as nesting too deep, got %v", err)
	}

	// Non-string Value on regex operator must be rejected.
	for _, raw := range []string{
		`[{"id":"r1","match":{"path":"$.a","op":"regex","value":123}}]`,
		`[{"id":"r1","match":{"path":"$.a","op":"regex","value":true}}]`,
		`[{"id":"r1","match":{"path":"$.a","op":"regex","value":[]}}]`,
		`[{"id":"r1","match":{"path":"$.a","op":"regex","value":{}}}]`,
		`[{"id":"r1","match":{"path":"$.a","op":"regex","pattern":"a","value":"b"}}]`,
		`[{"id":"r1","match":{"path":"$.a","op":"regex","value":""}}]`,
	} {
		if _, err := CompileRulesJSON(ModeFilterOut, []byte(raw)); err == nil {
			t.Fatalf("expected regex rule %s to be rejected", raw)
		}
	}
}
