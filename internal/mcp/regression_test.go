package mcp

import (
	"bytes"
	"encoding/json"
	"strings"
	"testing"
)

func TestMCPStrictStringArgsAndGCSMetadataDecode(t *testing.T) {
	reqs := strings.Join([]string{
		`{"jsonrpc":"2.0","id":1,"method":"tools/call","params":{"name":"verify_signature","arguments":{"preset":"sievehook","secret":"sec","signature":"t=1,v1=aa","payload":123}}}`,
		`{"jsonrpc":"2.0","id":2,"method":"tools/call","params":{"name":"sign_webhook","arguments":{"preset":"sievehook","secret":"sec","payload":{"a":1}}}}`,
		`{"jsonrpc":"2.0","id":3,"method":"tools/call","params":{"name":"sign_webhook","arguments":{"preset":"hmac_linear","secret":"sec","payload":null}}}`,
		`{"jsonrpc":"2.0","id":4,"method":"tools/call","params":{"name":"verify_signature","arguments":{"preset":99,"secret":"sec","signature":"aa","payload":"{}"}}}`,
	}, "\n") + "\n"

	var out bytes.Buffer
	if err := Serve(strings.NewReader(reqs), &out, "0.2.1"); err != nil {
		t.Fatalf("Serve: %v", err)
	}
	lines := strings.Split(strings.TrimSpace(out.String()), "\n")
	if len(lines) != 4 {
		t.Fatalf("expected 4 responses, got %d:\n%s", len(lines), out.String())
	}
	for i, line := range lines {
		var env struct {
			Result struct {
				IsError bool `json:"isError"`
			} `json:"result"`
		}
		if err := json.Unmarshal([]byte(line), &env); err != nil {
			t.Fatalf("line %d unmarshal: %v", i, err)
		}
		if !env.Result.IsError {
			t.Fatalf("line %d expected isError=true, got %s", i, line)
		}
	}

	// parseGCSMetadataArg must reject duplicate keys, trailing data, and non-string metadata fields.
	for _, bad := range []string{
		`{"size":1,"size":2}`,
		`{"size":1} {"extra":true}`,
		`{"content_type":123}`,
		`{"hash":true}`,
		`[1,2,3]`,
	} {
		if _, err := parseGCSMetadataArg(json.RawMessage(bad)); err == nil {
			t.Fatalf("expected parseGCSMetadataArg(%s) to fail", bad)
		}
	}
	gm, err := parseGCSMetadataArg(json.RawMessage(`{"size":42,"content_type":"application/json"}`))
	if err != nil || gm == nil || gm.Size != 42 || gm.ContentType != "application/json" {
		t.Fatalf("valid parseGCSMetadataArg failed: gm=%+v err=%v", gm, err)
	}
}
