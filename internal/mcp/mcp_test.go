package mcp

import (
	"bytes"
	"encoding/json"
	"fmt"
	"strings"
	"testing"
	"time"

	"github.com/dnoe/sievelint/pkg/sig"
)

func TestMCPInitializeAndTools(t *testing.T) {
	reqs := strings.Join([]string{
		`{"jsonrpc":"2.0","id":1,"method":"initialize"}`,
		`{"jsonrpc":"2.0","id":2,"method":"tools/list"}`,
		`{"jsonrpc":"2.0","id":3,"method":"tools/call","params":{"name":"lint_rules","arguments":{"mode":"filter_out","rules":"[{\"id\":\"drop-small\",\"name\":\"Drop < 10\",\"match\":{\"path\":\"$.amount\",\"op\":\"lt\",\"value\":10.00}}]"}}}`,
		`{"jsonrpc":"2.0","id":4,"method":"tools/call","params":{"name":"eval_filter","arguments":{"mode":"filter_out","rules":"[{\"id\":\"drop-zero\",\"name\":\"Drop $0\",\"match\":{\"path\":\"$.amount\",\"op\":\"eq\",\"value\":0.00}}]","payload":"{\"amount\":0.000}"}}}`,
		`{"jsonrpc":"2.0","id":5,"method":"tools/call","params":{"name":"dedupe_test","arguments":{"expr":"$.po_number+$.vendor_id","payload":"{\"po_number\":\"PO-1\",\"vendor_id\":\"V-9\"}"}}}`,
	}, "\n") + "\n"

	var out bytes.Buffer
	if err := Serve(strings.NewReader(reqs), &out, "0.1.0"); err != nil {
		t.Fatalf("Serve failed: %v", err)
	}
	lines := strings.Split(strings.TrimSpace(out.String()), "\n")
	if len(lines) != 5 {
		t.Fatalf("expected 5 responses, got %d:\n%s", len(lines), out.String())
	}
	extractText := func(line string) string {
		var env struct {
			Error  *rpcError `json:"error"`
			Result struct {
				Content []struct {
					Text string `json:"text"`
				} `json:"content"`
			} `json:"result"`
		}
		if err := json.Unmarshal([]byte(line), &env); err != nil {
			t.Fatalf("invalid JSON %s: %v", line, err)
		}
		if env.Error != nil {
			t.Fatalf("unexpected rpc error: %+v", env.Error)
		}
		if len(env.Result.Content) == 0 {
			t.Fatalf("missing content in %s", line)
		}
		return env.Result.Content[0].Text
	}
	checkRPC := func(line string) {
		var env struct {
			Error *rpcError `json:"error"`
		}
		if err := json.Unmarshal([]byte(line), &env); err != nil {
			t.Fatalf("invalid JSON %s: %v", line, err)
		}
		if env.Error != nil {
			t.Fatalf("unexpected rpc error: %+v", env.Error)
		}
	}
	checkRPC(lines[0])
	checkRPC(lines[1])
	if txt := extractText(lines[2]); !strings.Contains(txt, `"rule_count": 1`) {
		t.Fatalf("expected lint_rules rule_count=1, got %s", txt)
	}
	if txt := extractText(lines[3]); !strings.Contains(txt, `"action": "drop"`) {
		t.Fatalf("expected eval_filter action=drop, got %s", txt)
	}
	if txt := extractText(lines[4]); !strings.Contains(txt, `PO-1:V-9`) {
		t.Fatalf("expected dedupe_test header_key PO-1:V-9, got %s", txt)
	}
}

func TestMCPArrayRulesEmptyRejectionAndReplayDefault(t *testing.T) {
	secret := "whsec_mcp_test"
	payload := `{"ok":true}`
	_, staleSig, err := sig.SignHeader(sig.PresetSieveHook, secret, time.Now().Add(-10*time.Minute).Unix(), []byte(payload))
	if err != nil {
		t.Fatal(err)
	}
	_, freshSig, err := sig.SignHeader(sig.PresetSieveHook, secret, time.Now().Unix(), []byte(payload))
	if err != nil {
		t.Fatal(err)
	}

	reqs := strings.Join([]string{
		`{"jsonrpc":"2.0","method":"initialized"}`,
		`{"jsonrpc":"2.0","id":10,"method":"tools/call","params":{"name":"lint_rules","arguments":{"mode":"filter_out","rules":[{"id":"r1","match":{"path":"$.amount","op":"eq","value":0}}]}}}`,
		`{"jsonrpc":"2.0","id":11,"method":"tools/call","params":{"name":"eval_filter","arguments":{"mode":"filter_out","rules":[{"id":"r1","match":{"path":"$.ok","op":"eq","value":true}}],"payload":{"ok":true}}}}`,
		`{"jsonrpc":"2.0","id":12,"method":"tools/call","params":{"name":"lint_rules","arguments":{"rules":[]}}}`,
		`{"jsonrpc":"2.0","id":13,"method":"tools/call","params":{"name":"eval_filter","arguments":{"rules":"","payload":"{}"}}}`,
		fmt.Sprintf(`{"jsonrpc":"2.0","id":14,"method":"tools/call","params":{"name":"verify_signature","arguments":{"preset":"sievehook","secret":%q,"signature":%q,"payload":%q}}}`, secret, staleSig, payload),
		fmt.Sprintf(`{"jsonrpc":"2.0","id":15,"method":"tools/call","params":{"name":"verify_signature","arguments":{"preset":"sievehook","secret":%q,"signature":%q,"payload":%q,"max_age_sec":0}}}`, secret, staleSig, payload),
		fmt.Sprintf(`{"jsonrpc":"2.0","id":16,"method":"tools/call","params":{"name":"verify_signature","arguments":{"preset":"sievehook","secret":%q,"signature":%q,"payload":%q}}}`, secret, freshSig, payload),
	}, "\n") + "\n"

	var out bytes.Buffer
	if err := Serve(strings.NewReader(reqs), &out, "0.1.0"); err != nil {
		t.Fatalf("Serve failed: %v", err)
	}
	lines := strings.Split(strings.TrimSpace(out.String()), "\n")
	if len(lines) != 7 {
		t.Fatalf("expected 7 responses (1 notification ignored), got %d:\n%s", len(lines), out.String())
	}

	parseTool := func(line string) (string, bool) {
		var env struct {
			Result struct {
				IsError bool `json:"isError"`
				Content []struct {
					Text string `json:"text"`
				} `json:"content"`
			} `json:"result"`
		}
		if err := json.Unmarshal([]byte(line), &env); err != nil {
			t.Fatalf("unmarshal %s: %v", line, err)
		}
		if len(env.Result.Content) == 0 {
			t.Fatalf("missing content in %s", line)
		}
		return env.Result.Content[0].Text, env.Result.IsError
	}

	if txt, isErr := parseTool(lines[0]); isErr || !strings.Contains(txt, `"rule_count": 1`) {
		t.Fatalf("native array lint_rules failed isErr=%t txt=%s", isErr, txt)
	}
	if txt, isErr := parseTool(lines[1]); isErr || !strings.Contains(txt, `"action": "drop"`) {
		t.Fatalf("native array eval_filter failed isErr=%t txt=%s", isErr, txt)
	}
	if _, isErr := parseTool(lines[2]); !isErr {
		t.Fatalf("expected empty array rules to error")
	}
	if _, isErr := parseTool(lines[3]); !isErr {
		t.Fatalf("expected empty string rules to error")
	}
	if txt, isErr := parseTool(lines[4]); !isErr {
		t.Fatalf("expected stale signature to fail default max_age_sec, got %s", txt)
	}
	if txt, isErr := parseTool(lines[5]); isErr || !strings.Contains(txt, `"valid": true`) {
		t.Fatalf("expected max_age_sec=0 override to accept signature, got isErr=%t txt=%s", isErr, txt)
	}
	if txt, isErr := parseTool(lines[6]); isErr || !strings.Contains(txt, `"valid": true`) {
		t.Fatalf("expected fresh signature to succeed, got isErr=%t txt=%s", isErr, txt)
	}
}

func TestMCPJSONRPCComplianceAndGCSMetadata(t *testing.T) {
	reqs := strings.Join([]string{
		`{bad json`,
		`{"jsonrpc":"1.0","id":1,"method":"ping"}`,
		`{"jsonrpc":"2.0","id":2,"method":""}`,
		`{"jsonrpc":"2.0","id":null,"method":"ping"}`,
		`{"jsonrpc":"2.0","method":"notifications/initialized"}`,
		`{"jsonrpc":"2.0","id":3,"method":"ping"}`,
		`{"jsonrpc":"2.0","id":4,"method":"tools/call","params":{"name":"eval_filter","arguments":{"rules":[{"id":"no-ct","match":{"path":"$meta.content_type","op":"missing"}}],"payload":"{\"ok\":true}"}}}`,
		`{"jsonrpc":"2.0","id":5,"method":"tools/call","params":{"name":"eval_filter","arguments":{"rules":[{"id":"big-gcs","match":{"path":"$gcs.size","op":"eq","value":1024}}],"payload":"{}","gcs_metadata":{"size":"1024"}}}}`,
		`{"jsonrpc":"2.0","id":6,"method":"tools/call","params":{"name":"eval_filter","arguments":{"rules":[{"id":"big-gcs","match":{"path":"$gcs.size","op":"eq","value":1024}}],"payload":"{}","gcs_metadata":{"size":"-5"}}}}`,
	}, "\n") + "\n"

	var out bytes.Buffer
	if err := Serve(strings.NewReader(reqs), &out, "0.1.2"); err != nil {
		t.Fatalf("Serve failed: %v", err)
	}
	lines := strings.Split(strings.TrimSpace(out.String()), "\n")
	if len(lines) != 8 {
		t.Fatalf("expected 8 responses (notification skipped), got %d:\n%s", len(lines), out.String())
	}

	var r0, r1, r2, r3, r4 map[string]any
	_ = json.Unmarshal([]byte(lines[0]), &r0)
	if r0["id"] != nil || !strings.Contains(lines[0], `"id":null`) || int(r0["error"].(map[string]any)["code"].(float64)) != -32700 {
		t.Fatalf("expected -32700 with id:null on parse error, got %s", lines[0])
	}
	_ = json.Unmarshal([]byte(lines[1]), &r1)
	if int(r1["error"].(map[string]any)["code"].(float64)) != -32600 {
		t.Fatalf("expected -32600 for jsonrpc 1.0, got %s", lines[1])
	}
	_ = json.Unmarshal([]byte(lines[2]), &r2)
	if int(r2["error"].(map[string]any)["code"].(float64)) != -32600 {
		t.Fatalf("expected -32600 for empty method, got %s", lines[2])
	}
	_ = json.Unmarshal([]byte(lines[3]), &r3)
	if int(r3["error"].(map[string]any)["code"].(float64)) != -32600 {
		t.Fatalf("expected -32600 for explicit id:null, got %s", lines[3])
	}
	_ = json.Unmarshal([]byte(lines[4]), &r4)
	if !strings.Contains(lines[4], `"result":{}`) {
		t.Fatalf("expected ping result:{}, got %s", lines[4])
	}
	if !strings.Contains(lines[5], `\"action\": \"drop\"`) {
		t.Fatalf("expected missing $meta.content_type to drop when absent, got %s", lines[5])
	}
	if !strings.Contains(lines[6], `\"action\": \"drop\"`) {
		t.Fatalf("expected string gcs_metadata.size=\"1024\" to match, got %s", lines[6])
	}
	if !strings.Contains(lines[7], `"isError":true`) {
		t.Fatalf("expected negative gcs_metadata.size to return tool error, got %s", lines[7])
	}
}
