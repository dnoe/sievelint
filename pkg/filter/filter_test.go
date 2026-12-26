package filter

import (
	"encoding/json"
	"net/http"
	"strings"
	"testing"

	"github.com/dnoe/sievelint/pkg/jsonpath"
)

func evalJSON(t *testing.T, mode, rulesJSON, payload string, hdrs http.Header) EvalResult {
	t.Helper()
	prog, err := CompileRulesJSON(mode, []byte(rulesJSON))
	if err != nil {
		t.Fatalf("CompileRulesJSON failed: %v", err)
	}
	doc, err := jsonpath.DecodeStrict([]byte(payload))
	if err != nil {
		t.Fatalf("DecodeStrict failed: %v", err)
	}
	ct := ""
	if hdrs != nil {
		ct = hdrs.Get("Content-Type")
	}
	return prog.Evaluate(EvalInput{
		Doc:          doc,
		Headers:      hdrs,
		PayloadBytes: int64(len(payload)),
		ContentType:  ct,
		Trace:        true,
	})
}

func TestFilterOperatorsAndBooleanNesting(t *testing.T) {
	rules := `[
		{
			"id": "r_test_env",
			"name": "drop sandbox livemode=false",
			"match": {
				"all": [
					{"path": "$.livemode", "op": "eq", "value": false},
					{"path": "$.type", "op": "prefix", "value": "invoice."}
				]
			}
		},
		{
			"id": "r_zero_amount",
			"name": "drop micro-amounts <= 0.50",
			"match": {
				"any": [
					{"path": "$.data.object.amount", "op": "lte", "value": 0.50},
					{"path": "$.data.object.currency", "op": "not_in", "values": ["usd", "eur", "gbp"]}
				]
			}
		},
		{
			"id": "r_bot_header",
			"name": "drop ping header",
			"match": {"path": "$header.X-GitHub-Event", "op": "ieq", "value": "PING"}
		},
		{
			"id": "r_regex_tag",
			"name": "drop qa emails",
			"match": {"path": "$.customer.email", "op": "regex", "pattern": "\\+qa[0-9]*@example\\.com$"}
		},
		{
			"id": "r_big_payload",
			"name": "drop large heartbeat",
			"match": {
				"all": [
					{"path": "$meta.payload_bytes", "op": "between", "min": 100, "max": 5000},
					{"path": "$.kind", "op": "eq", "value": "heartbeat"}
				]
			}
		}
	]`

	// Should match rule 1 (livemode false + invoice.*)
	res := evalJSON(t, ModeFilterOut, rules, `{"livemode":false,"type":"invoice.created"}`, nil)
	if res.Action != ActionDrop || res.MatchedRuleID != "r_test_env" {
		t.Fatalf("expected r_test_env drop, got %+v", res)
	}

	// Exact decimal comparison: 0.500 == 0.50 drops, 0.51 forwards
	res = evalJSON(t, ModeFilterOut, rules, `{"livemode":true,"type":"charge.succeeded","data":{"object":{"amount":0.500,"currency":"usd"}}}`, nil)
	if res.Action != ActionDrop || res.MatchedRuleID != "r_zero_amount" {
		t.Fatalf("expected r_zero_amount drop, got %+v", res)
	}
	res = evalJSON(t, ModeFilterOut, rules, `{"livemode":true,"type":"charge.succeeded","data":{"object":{"amount":0.51,"currency":"usd"}}}`, nil)
	if res.Action != ActionForward {
		t.Fatalf("expected forward, got %+v", res)
	}

	// Currency not_in
	res = evalJSON(t, ModeFilterOut, rules, `{"livemode":true,"type":"charge.succeeded","data":{"object":{"amount":100,"currency":"jpy"}}}`, nil)
	if res.Action != ActionDrop || res.MatchedRuleID != "r_zero_amount" {
		t.Fatalf("expected currency not_in drop, got %+v", res)
	}

	// Header ieq
	hdr := http.Header{}
	hdr.Set("x-github-event", "ping")
	res = evalJSON(t, ModeFilterOut, rules, `{"zen":"hello"}`, hdr)
	if res.Action != ActionDrop || res.MatchedRuleID != "r_bot_header" {
		t.Fatalf("expected r_bot_header drop, got %+v", res)
	}

	// Regex match
	res = evalJSON(t, ModeFilterOut, rules, `{"customer":{"email":"alice+qa42@example.com"}}`, nil)
	if res.Action != ActionDrop || res.MatchedRuleID != "r_regex_tag" {
		t.Fatalf("expected r_regex_tag drop, got %+v", res)
	}

	// Payload bytes between
	bigPad := strings.Repeat("x", 120)
	res = evalJSON(t, ModeFilterOut, rules, `{"kind":"heartbeat","pad":"`+bigPad+`"}`, nil)
	if res.Action != ActionDrop || res.MatchedRuleID != "r_big_payload" {
		t.Fatalf("expected r_big_payload drop, got %+v", res)
	}
}

func TestStructuralLengthArrayAndNotOperators(t *testing.T) {
	rules := `[
		{
			"id": "r_all_zero_items",
			"name": "drop all-zero line items",
			"match": {
				"all": [
					{"path": "$.items", "op": "array_all", "sub_expr": {"path": "$.qty", "op": "eq", "value": 0}},
					{"not": {"path": "$.force_send", "op": "eq", "value": true}}
				]
			}
		},
		{
			"id": "r_any_test_tag",
			"name": "drop tagged sandbox",
			"match": {"path": "$.tags", "op": "array_any", "sub_expr": {"path": "$", "op": "icontains", "value": "SANDBOX"}}
		},
		{
			"id": "r_empty_notes",
			"name": "drop missing or empty metadata",
			"match": {
				"any": [
					{"path": "$.meta", "op": "is_empty"},
					{"path": "$.deleted_at", "op": "not_null"},
					{"path": "$.events", "op": "len_eq", "value": 0}
				]
			}
		},
		{
			"id": "r_contains_num",
			"name": "drop flag 99",
			"match": {"path": "$.flags", "op": "contains", "value": 99}
		},
		{
			"id": "r_type_mismatch",
			"name": "drop numeric id",
			"match": {"path": "$.id", "op": "type_is", "value": "null"}
		}
	]`

	res := evalJSON(t, ModeFilterOut, rules, `{"items":[{"qty":0},{"qty":0.0}],"meta":{"ok":1},"deleted_at":null,"events":[1]}`, nil)
	if res.Action != ActionDrop || res.MatchedRuleID != "r_all_zero_items" {
		t.Fatalf("expected r_all_zero_items drop, got %+v", res)
	}

	res = evalJSON(t, ModeFilterOut, rules, `{"force_send":true,"items":[{"qty":0}],"tags":["prod","QA-Sandbox"],"meta":{"ok":1},"deleted_at":null,"events":[1]}`, nil)
	if res.Action != ActionDrop || res.MatchedRuleID != "r_any_test_tag" {
		t.Fatalf("expected r_any_test_tag drop, got %+v", res)
	}

	res = evalJSON(t, ModeFilterOut, rules, `{"tags":["prod"],"meta":{},"deleted_at":null,"events":[1]}`, nil)
	if res.Action != ActionDrop || res.MatchedRuleID != "r_empty_notes" {
		t.Fatalf("expected r_empty_notes drop, got %+v", res)
	}

	res = evalJSON(t, ModeFilterOut, rules, `{"tags":["prod"],"meta":{"ok":1},"deleted_at":null,"events":[1],"flags":[1,99]}`, nil)
	if res.Action != ActionDrop || res.MatchedRuleID != "r_contains_num" {
		t.Fatalf("expected r_contains_num drop, got %+v", res)
	}

	res = evalJSON(t, ModeFilterOut, rules, `{"id":null,"tags":["prod"],"meta":{"ok":1},"deleted_at":null,"events":[1],"flags":[1]}`, nil)
	if res.Action != ActionDrop || res.MatchedRuleID != "r_type_mismatch" {
		t.Fatalf("expected r_type_mismatch drop, got %+v", res)
	}
}

func TestAllowOnlyMode(t *testing.T) {
	rules := `[{"id":"only_paid","name":"allow paid","match":{"path":"$.event","op":"in","values":["invoice.paid","charge.succeeded"]}}]`

	res := evalJSON(t, ModeAllowOnly, rules, `{"event":"invoice.paid"}`, nil)
	if res.Action != ActionForward || res.MatchedRuleID != "only_paid" {
		t.Fatalf("expected forward, got %+v", res)
	}

	res = evalJSON(t, ModeAllowOnly, rules, `{"event":"customer.updated"}`, nil)
	if res.Action != ActionDrop || res.MatchedRuleID != DefaultDenyRuleID {
		t.Fatalf("expected default deny drop, got %+v", res)
	}
}

func TestDecimalGuardsAndComplexityLimits(t *testing.T) {
	// Huge exponent rejected both at compile time and safe at eval time.
	badExp := `[{"id":"bad","name":"bad exp","match":{"path":"$.v","op":"gt","value":1e9999}}]`
	if _, err := CompileRulesJSON(ModeFilterOut, []byte(badExp)); err == nil {
		t.Fatal("expected huge exponent compile error")
	}

	// Huge exponent in payload fails gracefully without panic or OOM.
	okRule := `[{"id":"gt10","name":"gt 10","match":{"path":"$.v","op":"gt","value":10}}]`
	res := evalJSON(t, ModeFilterOut, okRule, `{"v":1e9999}`, nil)
	if res.Action != ActionForward {
		t.Fatalf("expected out-of-bounds payload exponent to not crash or match, got %+v", res)
	}

	// Exact decimal 19.99 == 19.990
	if !valuesEqual(json.Number("19.99"), json.Number("19.990")) {
		t.Fatal("expected 19.99 == 19.990")
	}
	if valuesEqual("19.99", json.Number("19.99")) {
		t.Fatal("expected string and number not equal")
	}

	// Depth > MaxASTDepth rejected.
	e := Expr{Path: "$.a", Op: "exists"}
	for i := 0; i < MaxASTDepth+1; i++ {
		next := e
		e = Expr{Not: &next}
	}
	if _, err := Compile(ModeFilterOut, []Rule{{ID: "deep", Match: e}}); err == nil {
		t.Fatal("expected AST depth error")
	}
}

func TestGCSMetadataPredicates(t *testing.T) {
	noGCSProg, err := CompileRulesJSON(ModeFilterOut, []byte(`[{"id":"r1","match":{"path":"$.ok","op":"eq","value":false}}]`))
	if err != nil {
		t.Fatal(err)
	}
	if noGCSProg.UsesGCSMetadata() {
		t.Fatal("expected UsesGCSMetadata() == false")
	}

	gcsRules := `[
		{"id":"drop_empty_file","name":"Drop 0-byte GCS uploads","match":{"path":"$gcs.size","op":"eq","value":0}},
		{"id":"drop_bin","name":"Drop non-csv","match":{"path":"$gcs.content_type","op":"neq","value":"text/csv"}}
	]`
	prog, err := CompileRulesJSON(ModeFilterOut, []byte(gcsRules))
	if err != nil {
		t.Fatal(err)
	}
	if !prog.UsesGCSMetadata() {
		t.Fatal("expected UsesGCSMetadata() == true")
	}
	doc, _ := jsonpath.DecodeStrict([]byte(`{"file":"gs://bkt/a.csv"}`))

	res0 := prog.Evaluate(EvalInput{Doc: doc, GCSMeta: &GCSMetadata{Size: 0, ContentType: "text/csv"}})
	if res0.Action != ActionDrop || res0.MatchedRuleID != "drop_empty_file" {
		t.Fatalf("expected 0-byte drop, got %+v", res0)
	}
	res1 := prog.Evaluate(EvalInput{Doc: doc, GCSMeta: &GCSMetadata{Size: 128, ContentType: "application/octet-stream"}})
	if res1.Action != ActionDrop || res1.MatchedRuleID != "drop_bin" {
		t.Fatalf("expected content_type drop, got %+v", res1)
	}
	resOK := prog.Evaluate(EvalInput{Doc: doc, GCSMeta: &GCSMetadata{Size: 128, ContentType: "text/csv"}})
	if resOK.Action != ActionForward {
		t.Fatalf("expected forward, got %+v", resOK)
	}
}

func TestEqNeqScalarValidation(t *testing.T) {
	badCases := []string{
		`[{"id":"bad_arr","match":{"path":"$.v","op":"eq","value":[1]}}]`,
		`[{"id":"bad_obj","match":{"path":"$.v","op":"neq","value":{"a":1}}}]`,
		`[{"id":"bad_exp","match":{"path":"$.v","op":"neq","value":1e9999}}]`,
		`[{"id":"bad_pat_eq","match":{"path":"$.v","op":"eq","pattern":"x"}}]`,
		`[{"id":"bad_pat_neq","match":{"path":"$.v","op":"neq","pattern":"x"}}]`,
	}
	for _, raw := range badCases {
		if _, err := CompileRulesJSON(ModeFilterOut, []byte(raw)); err == nil {
			t.Fatalf("expected compile error for %s", raw)
		}
	}
}

func TestHardeningExp400UnknownFieldsUnaryAndMultiHeaders(t *testing.T) {
	// maxDecimalExp = 400 accepts 1e400 and 1e-400, rejects 1e401.
	res400 := evalJSON(t, ModeFilterOut, `[{"id":"exp400","match":{"path":"$.v","op":"gt","value":1e400}}]`, `{"v":2e400}`, nil)
	if res400.Action != ActionDrop || res400.MatchedRuleID != "exp400" {
		t.Fatalf("expected 2e400 > 1e400 drop, got %+v", res400)
	}
	resNeg400 := evalJSON(t, ModeFilterOut, `[{"id":"expneg400","match":{"path":"$.v","op":"lt","value":1e-400}}]`, `{"v":1e-401}`, nil)
	if resNeg400.Action != ActionForward {
		t.Fatalf("expected out-of-bounds payload 1e-401 to fail comparison cleanly, got %+v", resNeg400)
	}
	if _, err := CompileRulesJSON(ModeFilterOut, []byte(`[{"id":"exp401","match":{"path":"$.v","op":"gt","value":1e401}}]`)); err == nil {
		t.Fatal("expected 1e401 compile error")
	}

	// Unknown JSON fields rejected by DisallowUnknownFields.
	if _, err := CompileRulesJSON(ModeFilterOut, []byte(`[{"id":"u","bogus":true,"match":{"path":"$.a","op":"exists"}}]`)); err == nil {
		t.Fatal("expected unknown rule field error")
	}
	if _, err := CompileRulesJSON(ModeFilterOut, []byte(`[{"id":"u","match":{"path":"$.a","op":"exists","bogus":1}}]`)); err == nil {
		t.Fatal("expected unknown expr field error")
	}

	// Unary ops reject value, values, min, max, pattern, sub_expr.
	unaryBad := []string{
		`[{"id":"b1","match":{"path":"$.a","op":"exists","value":false}}]`,
		`[{"id":"b2","match":{"path":"$.a","op":"missing","values":["x"]}}]`,
		`[{"id":"b3","match":{"path":"$.a","op":"is_null","min":1}}]`,
		`[{"id":"b4","match":{"path":"$.a","op":"not_null","max":2}}]`,
		`[{"id":"b5","match":{"path":"$.a","op":"is_empty","pattern":"abc"}}]`,
		`[{"id":"b6","match":{"path":"$.a","op":"exists","sub_expr":{"path":"$.b","op":"exists"}}}]`,
	}
	for _, raw := range unaryBad {
		if _, err := CompileRulesJSON(ModeFilterOut, []byte(raw)); err == nil {
			t.Fatalf("expected unary op validation error for %s", raw)
		}
	}

	// Multi-value $header.* joins with ", ".
	hdr := http.Header{}
	hdr.Add("X-Forwarded-Tag", "alpha")
	hdr.Add("X-Forwarded-Tag", "beta")
	resHdr := evalJSON(t, ModeFilterOut, `[{"id":"mh","match":{"path":"$header.X-Forwarded-Tag","op":"eq","value":"alpha, beta"}}]`, `{}`, hdr)
	if resHdr.Action != ActionDrop || resHdr.MatchedRuleID != "mh" {
		t.Fatalf("expected multi-value header join drop, got %+v", resHdr)
	}
}

func TestStrictASTDecodeAndGCSSizeAbsent(t *testing.T) {
	// Empty, whitespace-only, null, non-array, and duplicate-key rules JSON rejected.
	for _, bad := range []string{
		``,
		`   `,
		`null`,
		`{}`,
		`[{"id":"a","id":"b","match":{"path":"$.x","op":"exists"}}]`,
		`[{"id":"a","match":{"path":"$.x","op":"eq","value":1,"value":2}}]`,
	} {
		if _, err := DecodeRulesJSON([]byte(bad)); err == nil {
			t.Fatalf("expected DecodeRulesJSON error for %q", bad)
		}
	}

	// Valid empty array [] compiles cleanly.
	progEmpty, err := CompileRulesJSON(ModeFilterOut, []byte(`[]`))
	if err != nil {
		t.Fatalf("expected [] to compile cleanly, got %v", err)
	}
	if res := progEmpty.Evaluate(EvalInput{Doc: map[string]any{}}); res.Action != ActionForward {
		t.Fatalf("expected forward on empty filter_out rules, got %+v", res)
	}

	// Conflicting operands and empty all/any siblings rejected.
	badAST := []string{
		`[{"id":"a","match":{"all":[]}}]`,
		`[{"id":"a","match":{"any":[]}}]`,
		`[{"id":"a","match":{"all":[],"path":"$.x","op":"exists"}}]`,
		`[{"id":"a","match":{"all":[{"path":"$.x","op":"exists"}],"value":1}}]`,
		`[{"id":"a","match":{"not":{"path":"$.x","op":"exists"},"pattern":"^a"}}]`,
		`[{"id":"a","match":{"path":"$.v","op":"gt","value":10,"max":100}}]`,
		`[{"id":"a","match":{"path":"$.v","op":"eq","value":"a","values":["a","b"]}}]`,
		`[{"id":"a","match":{"path":"$.v","op":"in","values":["a"],"value":"a"}}]`,
		`[{"id":"a","match":{"path":"$.v","op":"between","min":1,"max":2,"value":1}}]`,
		`[{"id":"a","match":{"path":"$.s","op":"regex","pattern":"^a","value":"^b"}}]`,
		`[{"id":"a","match":{"path":"$.arr","op":"array_any","sub_expr":{"path":"$","op":"exists"},"value":1}}]`,
	}
	for _, raw := range badAST {
		if _, err := CompileRulesJSON(ModeFilterOut, []byte(raw)); err == nil {
			t.Fatalf("expected compile error for %s", raw)
		}
	}

	// GCSMetadata.Size == -1 means absent; Size == 0 means 0 bytes.
	progGCS, err := CompileRulesJSON(ModeFilterOut, []byte(`[{"id":"sz0","match":{"path":"$gcs.size","op":"eq","value":0}}]`))
	if err != nil {
		t.Fatal(err)
	}
	if res := progGCS.Evaluate(EvalInput{Doc: map[string]any{}, GCSMeta: &GCSMetadata{Size: -1, ContentType: "text/csv"}}); res.Action != ActionForward {
		t.Fatalf("expected negative GCS size to be treated as absent, got %+v", res)
	}
	if res := progGCS.Evaluate(EvalInput{Doc: map[string]any{}, GCSMeta: &GCSMetadata{Size: 0, ContentType: "text/csv"}}); res.Action != ActionDrop {
		t.Fatalf("expected GCS size 0 to match eq 0, got %+v", res)
	}

	// Precompiled in/not_in with mixed string, exact number, bool, and null values.
	inRules := `[{"id":"mixed_in","match":{"path":"$.v","op":"in","values":["ok",19.99,true,null]}}]`
	for _, tc := range []struct {
		payload string
		want    string
	}{
		{`{"v":"ok"}`, ActionDrop},
		{`{"v":19.990}`, ActionDrop},
		{`{"v":true}`, ActionDrop},
		{`{"v":null}`, ActionDrop},
		{`{"v":"19.99"}`, ActionForward},
		{`{"v":false}`, ActionForward},
	} {
		res := evalJSON(t, ModeFilterOut, inRules, tc.payload, nil)
		if res.Action != tc.want {
			t.Fatalf("payload %s: got %s, want %s", tc.payload, res.Action, tc.want)
		}
	}

	// Expr.MarshalJSON preserves falsy scalar operands (false, 0, "") and ParseExactDecimal is exported.
	for _, tc := range []struct {
		expr Expr
		want string
	}{
		{Expr{Path: "$.ok", Op: "eq", Value: false}, `"value":false`},
		{Expr{Path: "$.n", Op: "eq", Value: 0}, `"value":0`},
		{Expr{Path: "$.s", Op: "eq", Value: ""}, `"value":""`},
		{Expr{Path: "$.n", Op: "between", Min: 0, Max: 10}, `"min":0`},
	} {
		b, err := json.Marshal(tc.expr)
		if err != nil {
			t.Fatalf("MarshalJSON(%+v): %v", tc.expr, err)
		}
		if !strings.Contains(string(b), tc.want) {
			t.Fatalf("MarshalJSON got %s, want substring %s", b, tc.want)
		}
	}
	if r, err := ParseExactDecimal("19.99"); err != nil || r.RatString() != "1999/100" {
		t.Fatalf("ParseExactDecimal failed: r=%v err=%v", r, err)
	}
}
