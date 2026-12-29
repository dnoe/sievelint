package jsonpath

import (
	"crypto/sha256"
	"encoding/hex"
	"strings"
	"testing"
)

func TestEscapeSingleKeySHA256PrefixSeparation(t *testing.T) {
	fake := "sha256:" + strings.Repeat("a", 64)
	escaped := EscapeSingleKey(fake)
	if escaped == fake || !strings.HasPrefix(escaped, singleEscapePrefix+"sha256:") {
		t.Fatalf("expected sha256: key escaped with singleEscapePrefix, got %q", escaped)
	}
	// Extract single key starting with "sha256:" must stay domain-separated from overflow hashes.
	got, err := Extract("$.k", []byte(`{"k":"`+fake+`"}`))
	if err != nil {
		t.Fatalf("Extract fake sha256: %v", err)
	}
	if got == fake || !strings.HasPrefix(got, singleEscapePrefix) {
		t.Fatalf("expected extracted sha256: literal escaped, got %q", got)
	}
	// AppendComposite trims singleEscapePrefix once without double-escaping.
	comp := AppendComposite(got, "extra")
	parts, ok := decodeLengthPrefixedComposite(comp)
	if !ok || len(parts) != 2 || parts[0] != fake || parts[1] != "extra" {
		t.Fatalf("unexpected composite parts after AppendComposite: ok=%v parts=%q", ok, parts)
	}
	// Genuine overflow hash still returns raw "sha256:<hex>".
	big := strings.Repeat("z", MaxValueLen+10)
	over, err := Extract("$.k", []byte(`{"k":"`+big+`"}`))
	if err != nil {
		t.Fatalf("Extract overflow: %v", err)
	}
	wantSum := sha256.Sum256([]byte(big))
	if over != "sha256:"+hex.EncodeToString(wantSum[:]) {
		t.Fatalf("unexpected overflow hash: %q", over)
	}
}
