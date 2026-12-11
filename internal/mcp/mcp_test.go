package mcp

import (
	"bytes"
	"encoding/json"
	"strings"
	"testing"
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
