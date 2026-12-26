package mcp

import (
	"bytes"
	"encoding/json"
	"strings"
	"testing"
)

func TestServeSurvivesOversizedLine(t *testing.T) {
	// Send one >4 MiB line followed by a valid ping request; server must return error and stay alive.
	var in bytes.Buffer
	in.WriteString(`{"jsonrpc":"2.0","id":1,"method":"ping","pad":"`)
	in.WriteString(strings.Repeat("a", maxMCPLineBytes+1024))
	in.WriteString("\"}\n")
	in.WriteString(`{"jsonrpc":"2.0","id":2,"method":"ping"}` + "\n")

	var out bytes.Buffer
	if err := Serve(&in, &out, "0.2.2"); err != nil {
		t.Fatalf("Serve aborted on oversized line: %v", err)
	}
	lines := strings.Split(strings.TrimSpace(out.String()), "\n")
	if len(lines) != 2 {
		t.Fatalf("expected 2 JSON-RPC responses, got %d: %q", len(lines), out.String())
	}
	var r1, r2 rpcResp
	if err := json.Unmarshal([]byte(lines[0]), &r1); err != nil || r1.Error == nil {
		t.Fatalf("expected JSON-RPC error for oversized line, got %q err=%v", lines[0], err)
	}
	if err := json.Unmarshal([]byte(lines[1]), &r2); err != nil || r2.Error != nil || string(r2.ID) != "2" {
		t.Fatalf("expected valid ping response after oversized line, got %q err=%v", lines[1], err)
	}
}
