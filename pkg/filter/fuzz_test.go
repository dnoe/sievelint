package filter

import (
	"encoding/json"
	"net/http"
	"testing"

	"github.com/dnoe/sievelint/pkg/jsonpath"
)

func FuzzFilterCompileAndEval(f *testing.F) {
	f.Add(`[{"id":"r1","match":{"all":[{"path":"$.livemode","op":"eq","value":false},{"path":"$.amount","op":"lte","value":0.50}]}}]`, `{"livemode":false,"amount":0.500}`, "filter_out", "19.99", "19.990")
	f.Add(`[{"id":"r2","match":{"any":[{"path":"$header.X-GitHub-Event","op":"ieq","value":"PING"},{"path":"$.email","op":"regex","pattern":"^qa.*@example\\.com$"}]}}]`, `{"email":"qa1@example.com"}`, "allow_only", "1e2", "100")
	f.Add(`[{"id":"r3","match":{"path":"$.items","op":"array_any","sub_expr":{"path":"$.qty","op":"gt","value":5}}}]`, `{"items":[{"qty":10}]}`, "filter_out", "-0.005", "0")

	f.Fuzz(func(t *testing.T, rulesRaw, payloadRaw, mode, decA, decB string) {
		if len(rulesRaw) > 32*1024 || len(payloadRaw) > 32*1024 || len(mode) > 32 || len(decA) > 128 || len(decB) > 128 {
			return
		}
		_, _ = parseExactDecimal(decA)
		_, _ = parseExactDecimal(json.Number(decB))
		_ = valuesEqual(decA, decB)

		prog, err := CompileRulesJSON(mode, []byte(rulesRaw))
		if err != nil {
			return
		}
		doc, derr := jsonpath.DecodeStrict([]byte(payloadRaw))
		if derr != nil {
			doc = map[string]any{"raw": payloadRaw}
		}
		hdrs := http.Header{
			"Content-Type":   {"application/json"},
			"X-GitHub-Event": {"ping"},
		}
		in := EvalInput{
			Doc:          doc,
			Headers:      hdrs,
			PayloadBytes: int64(len(payloadRaw)),
			ContentType:  "application/json",
			Trace:        true,
		}
		r1 := prog.Evaluate(in)
		r2 := prog.Evaluate(in)
		if r1.Action != r2.Action || r1.MatchedRuleID != r2.MatchedRuleID || r1.MatchedRuleName != r2.MatchedRuleName {
			t.Fatalf("non-deterministic Filter Evaluate: %+v vs %+v", r1, r2)
		}
	})
}
