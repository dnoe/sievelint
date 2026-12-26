package filter

import (
	"encoding/json"
	"strings"
	"testing"
)

func TestGoldenFilterParityVectors(t *testing.T) {
	// Canonical vectors shared with sievehook/internal/filter.
	for _, tc := range []struct {
		expr Expr
		want string
	}{
		{Expr{Path: "$.active", Op: "eq", Value: false}, `"value":false`},
		{Expr{Path: "$.count", Op: "eq", Value: 0}, `"value":0`},
		{Expr{Path: "$.note", Op: "eq", Value: ""}, `"value":""`},
		{Expr{Path: "$.amount", Op: "between", Min: 0, Max: 100}, `"min":0`},
	} {
		b, err := json.Marshal(tc.expr)
		if err != nil {
			t.Fatalf("Marshal(%+v): %v", tc.expr, err)
		}
		if !strings.Contains(string(b), tc.want) {
			t.Fatalf("Marshal(%+v) = %s, want %s", tc.expr, b, tc.want)
		}
	}
	prog, err := CompileRulesJSON(ModeFilterOut, []byte(`[{"id":"sz","match":{"path":"$gcs.size","op":"eq","value":0}}]`))
	if err != nil {
		t.Fatal(err)
	}
	if res := prog.Evaluate(EvalInput{Doc: map[string]any{}, GCSMeta: &GCSMetadata{Size: -1}}); res.Action != ActionForward {
		t.Fatalf("expected Size=-1 absent -> forward, got %+v", res)
	}
	if res := prog.Evaluate(EvalInput{Doc: map[string]any{}, GCSMeta: &GCSMetadata{Size: 0}}); res.Action != ActionDrop {
		t.Fatalf("expected Size=0 match -> drop, got %+v", res)
	}
}
