package jsonpath

import (
	"errors"
	"strings"
	"testing"
)

func TestExtractCompositeAndHash(t *testing.T) {
	payload := []byte(`{"po_number":"PO-42","vendor_id":"ACME","lines":[{"sku":"A1"}]}`)
	key, err := Extract("$.po_number+$.vendor_id+$.lines[0].sku", payload)
	if err != nil {
		t.Fatalf("Extract failed: %v", err)
	}
	if headerKey := SanitizeHeaderDedupeKey(key); headerKey != "PO-42:ACME:A1" {
		t.Fatalf("SanitizeHeaderDedupeKey = %q, want PO-42:ACME:A1", headerKey)
	}
	h := HashKey(key)
	if len(h) != 64 {
		t.Fatalf("expected 64-char sha256 hex, got %d (%q)", len(h), h)
	}
}

func TestValidateAndErrors(t *testing.T) {
	if err := Validate("$.data.object.id"); err != nil {
		t.Fatalf("unexpected Validate error: %v", err)
	}
	if err := Validate("data.object.id"); err == nil {
		t.Fatal("expected Validate error for missing $.")
	}
	_, err := Extract("$.missing", []byte(`{"other":1}`))
	if !errors.Is(err, ErrNotFound) {
		t.Fatalf("expected ErrNotFound, got %v", err)
	}
	deep := strings.Repeat("[", 40) + "1" + strings.Repeat("]", 40)
	if _, err := DecodeStrict([]byte(deep)); err == nil {
		t.Fatal("expected max depth error")
	}
}
